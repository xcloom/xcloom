//! Simulator input gestures, keyboard entry, app installation, and launch actions.

use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use xcloom_core::simctl_runner::{SimctlCommand, DEFAULT_CONTROL_TIMEOUT};

use crate::boot::{list_simulators, resolve_target_device, resolve_target_udid};
use crate::native_bridge::{simctl_button_fallback, simctl_pasteboard_fallback};
use crate::tree::{discover_axe_binary, invalidate_tree_cache, load_tree_cache_for_display};
use crate::ui_capture::{capture_parsed_ui_tree, capture_ui_tree_for_display};
use crate::{
    daemon, display, hit_test, is_ref_selector, normalize_sim_button, resolve_hid_keycode,
    selector, settle_after_action, tree, type_verify, wait_until_screen_settles, SimDisplayTarget,
    SimulatorDevice, UiTreeFilterOptions, UiTreeSnapshot, DEFAULT_TREE_CACHE_TTL,
    SWIPE_SETTLE_MAX_WAIT_MS,
};

/// Resolve the target of a tap or type: `@eN` refs from the cached tree (`load_cached`), other
/// selectors from a live tree (`capture_live`), each checked for cover with `hit` (see
/// [`selector::resolve_action_target`]).
pub(crate) fn resolve_point_with_cache_policy<FLoad, FCapture, H>(
    selector_str: &str,
    opts: selector::SelectOptions,
    load_cached: FLoad,
    capture_live: FCapture,
    hit: H,
) -> Result<selector::Resolved>
where
    FLoad: FnOnce() -> Result<UiTreeSnapshot>,
    FCapture: FnOnce() -> Result<tree::ParsedAxTree>,
    H: Fn(f64, f64) -> Result<serde_json::Value> + Sync,
{
    let trimmed = selector_str.trim();
    if let Some((x, y)) = tree::parse_coordinate_selector(trimmed) {
        return Ok(selector::Resolved {
            point: (x, y),
            node: None,
            unchecked: None,
        });
    }
    if is_ref_selector(trimmed) {
        let snap = load_cached().with_context(|| {
            format!(
                "ref '{trimmed}' expired (>{}s) or missing; rerun `xcloom sim tree` or `xcloom sim snapshot`",
                DEFAULT_TREE_CACHE_TTL.as_secs()
            )
        })?;
        selector::resolve_action_target(
            trimmed,
            &selector::ActionTree::Cached(snap),
            opts,
            hit,
            capture_live,
        )
    } else {
        let parsed = capture_live()?;
        selector::resolve_action_target(
            trimmed,
            &selector::ActionTree::Live(parsed),
            opts,
            hit,
            || bail!("unused"),
        )
    }
}

fn resolve_live_or_cached_point_on_display(
    udid: &str,
    selector_str: &str,
    display: Option<SimDisplayTarget>,
    opts: selector::SelectOptions,
) -> Result<selector::Resolved> {
    let tester = hit_test::HitTester::for_display(udid, display, None);
    let resolved = resolve_point_with_cache_policy(
        selector_str,
        opts,
        || load_tree_cache_for_display(udid, display),
        || {
            capture_parsed_ui_tree(udid, display, UiTreeFilterOptions::default())
                .map(|(parsed, _)| parsed)
        },
        |x, y| tester.hit(x, y),
    )?;
    // Refuse before anything is sent when this display's transform is not calibrated.
    if tree::parse_coordinate_selector(selector_str).is_none() {
        display::live::require_trusted_for_selector(udid, display)?;
    }
    Ok(resolved)
}

/// Time between touch-down and touch-up for `sim tap`, close to a finger tap. A zero-length
/// press can be dropped by controls that react on touch-down highlight (Liquid Glass buttons).
pub const TAP_PRESS_DWELL_SECS: f64 = 0.08;

pub(crate) fn sim_tap_no_settle(udid: &str, target: &str) -> Result<String> {
    sim_tap_no_settle_on_display(udid, target, None)
}

pub(crate) fn sim_tap_no_settle_on_display(
    udid: &str,
    target: &str,
    display: Option<SimDisplayTarget>,
) -> Result<String> {
    sim_tap_resolved(udid, target, display, selector::SelectOptions::default()).map(|(m, _)| m)
}

/// Tap `target` and return the message and the element it resolved to.
pub(crate) fn sim_tap_resolved(
    udid: &str,
    target: &str,
    display: Option<SimDisplayTarget>,
    opts: selector::SelectOptions,
) -> Result<(String, Option<tree::UiElementNode>)> {
    let resolved = resolve_live_or_cached_point_on_display(udid, target, display, opts)?;
    let msg = sim_tap_point(udid, &resolved, display)?;
    Ok((msg, resolved.node))
}

fn sim_tap_point(
    udid: &str,
    resolved: &selector::Resolved,
    display: Option<SimDisplayTarget>,
) -> Result<String> {
    let (x, y) = resolved.point;
    let desc = resolved.describe();
    let dwell_ms = (TAP_PRESS_DWELL_SECS * 1000.0).round() as u64;
    match daemon::native_tap_on_display(udid, x, y, dwell_ms, display) {
        Ok(_) => {
            invalidate_tree_cache(udid);
            Ok(format!("tapped {desc} on {udid}"))
        }
        Err(err) => {
            daemon::invalidate_shared_native_hid(udid);
            if !daemon::should_fallback_to_axe(&err) {
                invalidate_tree_cache(udid);
                return Err(err);
            }
            let Some(axe) = discover_axe_binary() else {
                return Err(err);
            };
            let out = Command::new(&axe)
                .args([
                    "touch",
                    "-x",
                    &format!("{x:.1}"),
                    "-y",
                    &format!("{y:.1}"),
                    "--down",
                    "--up",
                    "--delay",
                    &format!("{TAP_PRESS_DWELL_SECS:.2}"),
                    "--udid",
                    udid,
                ])
                .output()?;
            if !out.status.success() {
                bail!(
                    "axe tap failed on {udid}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            invalidate_tree_cache(udid);
            Ok(format!("tapped {desc} on {udid}"))
        }
    }
}

pub fn sim_tap(udid_or_name: &str, target: &str, settle_after: bool) -> Result<String> {
    sim_tap_with(
        udid_or_name,
        target,
        None,
        selector::SelectOptions::default(),
        settle_after,
    )
}

/// [`sim_tap`] on `display`, choosing among several matches as `opts` says.
pub fn sim_tap_with(
    udid_or_name: &str,
    target: &str,
    display: Option<SimDisplayTarget>,
    opts: selector::SelectOptions,
    settle_after: bool,
) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let (msg, _) = sim_tap_resolved(&udid, target, display, opts)?;
    if settle_after {
        let _ = wait_until_screen_settles(&udid, 1500);
    }
    Ok(msg)
}

pub(crate) fn sim_type_text_with_axe(udid: &str, axe: Option<&Path>, text: &str) -> Result<String> {
    let Some(axe) = axe else {
        return simctl_pasteboard_fallback(udid, text);
    };
    let out = Command::new(axe)
        .args(["type", text, "--udid", udid])
        .output()
        .with_context(|| format!("running {}", axe.display()))?;
    if !out.status.success() {
        bail!(
            "axe type failed on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    invalidate_tree_cache(udid);
    Ok(format!("typed {} chars into {udid}", text.chars().count()))
}

/// Tap `target` (unless it is empty or `focused`), type `text`, and read the field back (see
/// [`type_text_verified`]).
pub fn sim_type_text(udid_or_name: &str, target: Option<&str>, text: &str) -> Result<String> {
    sim_type_text_on_display(udid_or_name, target, text, None)
}

pub(crate) fn sim_type_text_on_display(
    udid_or_name: &str,
    target: Option<&str>,
    text: &str,
    display: Option<SimDisplayTarget>,
) -> Result<String> {
    sim_type_text_with(
        udid_or_name,
        target,
        text,
        display,
        selector::SelectOptions::default(),
    )
}

/// Tap `target` (unless it is empty or `focused`), choosing among several matches as `opts`
/// says, type `text`, and read the field back (see [`type_text_verified`]).
pub fn sim_type_text_with(
    udid_or_name: &str,
    target: Option<&str>,
    text: &str,
    display: Option<SimDisplayTarget>,
    opts: selector::SelectOptions,
) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let field = target.filter(|s| !s.is_empty() && *s != "focused");
    let target = match field {
        Some(sel) => {
            // The element the tap resolved to identifies the field to read back.
            let (_, node) = sim_tap_resolved(&udid, sel, display, opts)?;
            let _ = wait_until_screen_settles(&udid, 1500);
            Some(type_verify::TypeTarget::from_tapped(sel, node))
        }
        None => None,
    };
    type_text_verified(&udid, display, target.as_ref(), text)
}

/// The keyboard the simulator types through, read from its preferences without changing them:
/// the recorded input mode (`zh_Hans-Pinyin@sw=Pinyin-Simplified;...`), else, on a simulator
/// that has not used a keyboard yet, its first preferred language.
fn simulator_keyboard_input_mode(udid: &str) -> Option<type_verify::KeyboardMode> {
    use type_verify::KeyboardMode;
    let read = |domain: &str, key: &str| -> Option<String> {
        let mut cmd = SimctlCommand::spawn(udid, "defaults");
        cmd.args(["read", domain, key])
            .timeout(DEFAULT_CONTROL_TIMEOUT);
        let out = cmd.output().ok()?;
        if !out.status.success() {
            return None;
        }
        type_verify::first_defaults_array_item(&String::from_utf8_lossy(&out.stdout))
    };
    read("com.apple.keyboard.preferences", "KeyboardsCurrentAndNext")
        .or_else(|| read(".GlobalPreferences", "AppleKeyboards"))
        .map(KeyboardMode::Recorded)
        .or_else(|| read(".GlobalPreferences", "AppleLanguages").map(KeyboardMode::LanguageDefault))
}

/// Type `text` into whatever holds keyboard focus on `udid` using a custom typing closure and
/// confirm via the UI tree that it landed.
pub(crate) fn type_text_verified_with<F>(
    udid: &str,
    display: Option<SimDisplayTarget>,
    target: Option<&type_verify::TypeTarget>,
    text: &str,
    type_fn: F,
) -> Result<(String, String)>
where
    F: FnOnce(&str, &str) -> Result<(String, String)>,
{
    let mode = simulator_keyboard_input_mode(udid);
    if let Some(msg) = type_verify::composing_input_mode_refusal(mode.as_ref(), text) {
        bail!("{msg}");
    }
    let pre = capture_ui_tree_for_display(udid, display).ok();
    let (driver, typed) = type_fn(udid, text)?;
    // Accessibility values can trail the key events by a frame or two.
    let mut last_err = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            thread::sleep(Duration::from_millis(250));
        }
        let post = capture_ui_tree_for_display(udid, display)?;
        match type_verify::verify_typed_text(pre.as_ref(), &post, target, text, mode.as_ref()) {
            Ok(detail) => return Ok((driver, format!("{typed}; {detail}"))),
            Err(e) => last_err = e,
        }
    }
    bail!("{last_err}")
}

/// Type `text` into whatever holds keyboard focus on `udid` and confirm it landed: text fields are
/// read before and after, and the command fails unless a field (the one `target` names, when
/// given) now holds the text. Latin text is refused up front when the keyboard input mode is an
/// input method that would compose it.
pub(crate) fn type_text_verified(
    udid: &str,
    display: Option<SimDisplayTarget>,
    target: Option<&type_verify::TypeTarget>,
    text: &str,
) -> Result<String> {
    let (_, detail) =
        type_text_verified_with(
            udid,
            display,
            target,
            text,
            |u, txt| match daemon::native_type_text(u, txt) {
                Ok(detail) => {
                    invalidate_tree_cache(u);
                    Ok(("native_hid".to_string(), detail))
                }
                Err(err) => {
                    daemon::invalidate_shared_native_hid(u);
                    if !daemon::should_fallback_to_axe(&err) {
                        invalidate_tree_cache(u);
                        return Err(err);
                    }
                    let Some(axe) = discover_axe_binary() else {
                        return Err(err);
                    };
                    let detail = sim_type_text_with_axe(u, Some(axe.as_path()), txt)?;
                    Ok(("axe".to_string(), detail))
                }
            },
        )?;
    Ok(detail)
}

pub(crate) fn sim_swipe_no_settle(udid: &str, direction: &str, distance: f64) -> Result<String> {
    sim_swipe_no_settle_on_display(udid, direction, distance, None)
}

pub(crate) fn sim_swipe_no_settle_on_display(
    udid: &str,
    direction: &str,
    distance: f64,
    display: Option<SimDisplayTarget>,
) -> Result<String> {
    let default_vp = resolve_target_device(udid, false)
        .map(|d| {
            d.platform_family
                .default_viewport_for_display(&d.device_type_id, display)
        })
        .unwrap_or((393.0, 852.0));
    let (vw, vh) = load_tree_cache_for_display(udid, display)
        .or_else(|_| capture_ui_tree_for_display(udid, display))
        .map(|s| (s.viewport_width, s.viewport_height))
        .unwrap_or(default_vp);
    let (cx, cy) = (vw * 0.5, vh * 0.5);
    let max_v = (vh * 0.38).max(60.0);
    let max_h = (vw * 0.38).max(60.0);
    let half_v = (distance * 0.5).min(max_v);
    let half_h = (distance * 0.5).min(max_h);
    let (sx, sy, ex, ey) = match direction.trim().to_ascii_lowercase().as_str() {
        "up" => (cx, cy + half_v, cx, (cy - half_v).max(20.0)),
        "down" => (
            cx,
            (cy - half_v).max(32.0),
            cx,
            (cy + half_v).min(vh - 20.0),
        ),
        "left" => (cx + half_h, cy, (cx - half_h).max(16.0), cy),
        "right" => (
            (cx - half_h).max(16.0),
            cy,
            (cx + half_h).min(vw - 16.0),
            cy,
        ),
        other => bail!("unsupported swipe direction '{other}' (expected up, down, left, right)"),
    };
    match daemon::native_drag_on_display(udid, &[(sx, sy), (ex, ey)], 450, display) {
        Ok(_) => {
            invalidate_tree_cache(udid);
            Ok(format!(
                "swiped {direction} ({sx:.0},{sy:.0} -> {ex:.0},{ey:.0}) on {udid}"
            ))
        }
        Err(err) => {
            daemon::invalidate_shared_native_hid(udid);
            if !daemon::should_fallback_to_axe(&err) {
                invalidate_tree_cache(udid);
                return Err(err);
            }
            let Some(axe) = discover_axe_binary() else {
                return Err(err);
            };
            let out = Command::new(&axe)
                .args([
                    "swipe",
                    "--start-x",
                    &format!("{sx:.0}"),
                    "--start-y",
                    &format!("{sy:.0}"),
                    "--end-x",
                    &format!("{ex:.0}"),
                    "--end-y",
                    &format!("{ey:.0}"),
                    "--duration",
                    "0.45",
                    "--udid",
                    udid,
                ])
                .output()?;
            if !out.status.success() {
                bail!(
                    "axe swipe failed on {udid}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            invalidate_tree_cache(udid);
            Ok(format!(
                "swiped {direction} ({sx:.0},{sy:.0} -> {ex:.0},{ey:.0}) on {udid}"
            ))
        }
    }
}

pub fn sim_swipe(udid_or_name: &str, direction: &str, distance: f64) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let msg = sim_swipe_no_settle(&udid, direction, distance)?;
    let _ = settle_after_action(&udid, None, true, SWIPE_SETTLE_MAX_WAIT_MS);
    Ok(msg)
}

pub(crate) fn sim_press_button_with_axe(
    udid: &str,
    axe: Option<&Path>,
    button: &str,
) -> Result<String> {
    let normalized = normalize_sim_button(button)?;
    let Some(axe) = axe else {
        return simctl_button_fallback(udid, normalized);
    };
    let out = Command::new(axe)
        .args(["button", normalized, "--udid", udid])
        .output()
        .context("running axe button")?;
    if !out.status.success() {
        bail!(
            "axe button '{normalized}' failed on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    invalidate_tree_cache(udid);
    Ok(format!("pressed hardware button '{normalized}' on {udid}"))
}

pub(crate) fn sim_press_button_axe_fallback(udid: &str, button: &str) -> Result<String> {
    let axe = discover_axe_binary();
    sim_press_button_with_axe(udid, axe.as_deref(), button)
}

pub(crate) fn sim_press_button_no_settle(udid: &str, button: &str) -> Result<String> {
    if button.trim().eq_ignore_ascii_case("menu") {
        return sim_press_key_no_settle(udid, "menu");
    }
    let normalized = normalize_sim_button(button)?;
    match crate::daemon::native_press_button(udid, normalized) {
        Ok(detail) => {
            invalidate_tree_cache(udid);
            Ok(detail)
        }
        Err(err) => {
            if !crate::daemon::should_fallback_to_axe(&err) {
                invalidate_tree_cache(udid);
                return Err(err);
            }
            sim_press_button_axe_fallback(udid, normalized)
        }
    }
}

/// Press a simulator hardware button (`home`, `lock`, `side-button`, `siri`, `apple-pay`)
/// across iPhone, iPad, Apple Watch, Apple TV, and Apple Vision Pro!
pub fn sim_press_button(udid_or_name: &str, button: &str) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let msg = sim_press_button_no_settle(&udid, button)?;
    let _ = wait_until_screen_settles(&udid, 1200);
    Ok(msg)
}

pub(crate) fn sim_press_key_axe_fallback(udid: &str, key_name: &str) -> Result<String> {
    let keycode = resolve_hid_keycode(key_name)?;
    let axe = discover_axe_binary().ok_or_else(|| {
        anyhow::anyhow!(
            "Simulator HID key injection (`{key_name}` -> HID {keycode}) requires `axe` (`brew install cameroncooke/axe/axe`)"
        )
    })?;
    let out = Command::new(&axe)
        .args(["key", &keycode.to_string(), "--udid", udid])
        .output()
        .context("running axe key")?;
    if !out.status.success() {
        bail!(
            "axe key {keycode} ('{key_name}') failed on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    invalidate_tree_cache(udid);
    Ok(format!(
        "pressed key '{}' (HID {}) on {udid}",
        key_name.trim(),
        keycode
    ))
}

pub(crate) fn sim_press_key_no_settle(udid: &str, key_name: &str) -> Result<String> {
    let keycode = resolve_hid_keycode(key_name)?;
    match crate::daemon::native_press_key(udid, keycode) {
        Ok(detail) => {
            invalidate_tree_cache(udid);
            Ok(detail)
        }
        Err(err) => {
            if !crate::daemon::should_fallback_to_axe(&err) {
                invalidate_tree_cache(udid);
                return Err(err);
            }
            sim_press_key_axe_fallback(udid, key_name)
        }
    }
}

/// Press a symbolic key (`up`, `down`, `left`, `right`, `select`, `menu`, `enter`, `escape`,
/// `tab`, `backspace`, `space`, `a`..`z`, `0`..`9`, or raw HID keycode) — essential for
/// **tvOS Siri Remote / Focus Engine**, **watchOS**, and **iPadOS** hardware keyboard navigation!
pub fn sim_press_key(udid_or_name: &str, key_name: &str) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let msg = sim_press_key_no_settle(&udid, key_name)?;
    let _ = wait_until_screen_settles(&udid, 1000);
    Ok(msg)
}

pub fn sim_open_url(udid_or_name: &str, url: &str) -> Result<String> {
    if !cfg!(target_os = "macos") {
        bail!("xcrun simctl openurl requires macOS");
    }
    let udid = resolve_target_udid(udid_or_name, true)?;
    let out = SimctlCommand::openurl(&udid, url).output()?;
    if !out.status.success() {
        bail!(
            "simctl openurl failed on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    invalidate_tree_cache(&udid);
    Ok(format!("opened {url} on {udid}"))
}

/// The resolved simulator and the path accepted by simctl.
#[derive(Debug, serde::Serialize)]
pub struct SimInstallReport {
    pub ok: bool,
    pub udid: String,
    pub app_path: std::path::PathBuf,
}

impl std::fmt::Display for SimInstallReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "installed {} onto {}",
            self.app_path.display(),
            self.udid
        )
    }
}

pub fn sim_install_app(udid_or_name: &str, app_path: &Path) -> Result<String> {
    Ok(sim_install_app_report(udid_or_name, app_path)?.to_string())
}

pub fn sim_install_app_report(udid_or_name: &str, app_path: &Path) -> Result<SimInstallReport> {
    if !cfg!(target_os = "macos") {
        bail!("xcrun simctl install requires macOS");
    }
    let udid = resolve_target_udid(udid_or_name, true)?;
    let out = SimctlCommand::install(&udid, app_path).output()?;
    if !out.status.success() {
        bail!(
            "simctl install failed on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(SimInstallReport {
        ok: true,
        udid,
        app_path: app_path.to_owned(),
    })
}

/// Terminates an app a command installed and ran on a simulator, on [`SimAppRunGuard::finish`]
/// or drop, and leaves the app installed.
///
/// `simctl uninstall` followed at once by `simctl shutdown` deletes the app bundle but keeps its
/// registration: after the next boot `simctl listapps` still lists the app and `simctl launch`
/// fails with "No such process" until it is installed again. Commands that shut the simulator
/// down right after their run (`xcloom matrix`, `xcloom run --smoke`) therefore keep the app
/// installed, which leaves a launchable app behind.
pub struct SimAppRunGuard {
    udid: String,
    bundle_id: String,
    active: bool,
}

impl SimAppRunGuard {
    pub fn new(udid: String, bundle_id: String) -> Self {
        Self {
            udid,
            bundle_id,
            active: true,
        }
    }

    /// Terminate the app now (once).
    pub fn finish(&mut self) {
        if !std::mem::replace(&mut self.active, false) {
            return;
        }
        if let Err(err) = SimctlCommand::terminate(&self.udid, &self.bundle_id).output() {
            eprintln!(
                "xcloom: warning: simctl terminate {} failed: {err}",
                self.bundle_id
            );
        }
    }
}

impl Drop for SimAppRunGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

pub(crate) const TRANSIENT_LAUNCH_ESRCH_BACKOFF_MS: &[u64] = &[200, 400, 800];
/// Pause after terminating a running app so RunningBoard/FrontBoard finish tearing it down
/// before the next `simctl launch` or container mutation.
pub(crate) const TERMINATE_SETTLE_MS: u64 = 150;

/// Returns `true` when `xcrun simctl launch` failed with a transient `NSPOSIXErrorDomain code=3`
/// (`ESRCH` / `No such process`) race immediately after process termination, install, or CoW
/// restore. Never matches invalid/missing bundle IDs, uninstalled apps, or other hard errors.
pub(crate) fn is_transient_simctl_launch_esrch(stderr: &str) -> bool {
    let low = stderr.to_ascii_lowercase();
    if low.contains("no such file")
        || low.contains("not installed")
        || low.contains("invalid argument")
        || low.contains("not found")
    {
        return false;
    }
    let has_posix_code_3 =
        low.contains("nsposixerrordomain") && (low.contains("code=3") || low.contains("code = 3"));
    let has_esrch = low.contains("esrch") || low.contains("no such process");
    has_posix_code_3 || has_esrch
}

/// Execute `attempt_fn` with bounded retries ONLY on transient `NSPOSIXErrorDomain code=3`
/// (`ESRCH`) launch errors. Any non-ESRCH error returns immediately on the first attempt.
pub(crate) fn retry_transient_simctl_launch<T, F, S>(
    backoff_ms: &[u64],
    mut attempt_fn: F,
    mut sleep_fn: S,
) -> Result<T>
where
    F: FnMut(usize) -> std::result::Result<T, String>,
    S: FnMut(Duration),
{
    let total_attempts = backoff_ms.len() + 1;
    for attempt in 0..total_attempts {
        match attempt_fn(attempt) {
            Ok(v) => return Ok(v),
            Err(stderr) => {
                if attempt < backoff_ms.len() && is_transient_simctl_launch_esrch(&stderr) {
                    sleep_fn(Duration::from_millis(backoff_ms[attempt]));
                    continue;
                }
                bail!("{stderr}");
            }
        }
    }
    unreachable!("retry loop always returns on final attempt")
}

/// Returns `true` when `simctl terminate` stderr only says the app was not running.
pub(crate) fn is_simctl_terminate_not_running(stderr: &str) -> bool {
    let low = stderr.to_ascii_lowercase();
    low.contains("no matching processes")
        || low.contains("found nothing to terminate")
        || low.contains("not running")
        || (low.contains("nsposixerrordomain")
            && (low.contains("code=3") || low.contains("code = 3")))
}

/// Terminate `bundle_id` if running, returning `true` when a running process was actually
/// terminated (so callers can let RunningBoard/FrontBoard settle briefly before relaunch) and
/// `false` when it was not running. Any other `simctl terminate` failure is an error.
pub(crate) fn terminate_sim_app_if_running(udid: &str, bundle_id: &str) -> Result<bool> {
    if !cfg!(target_os = "macos") {
        bail!("xcrun simctl terminate requires macOS");
    }
    let out = SimctlCommand::terminate(udid, bundle_id)
        .output()
        .with_context(|| format!("running xcrun simctl terminate {udid} {bundle_id}"))?;
    if out.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if is_simctl_terminate_not_running(&stderr) {
        return Ok(false);
    }
    bail!(
        "simctl terminate {bundle_id} failed on {udid} ({}): {}",
        out.status,
        stderr.trim()
    )
}

/// `xcrun simctl launch`; `env` pairs are set on `simctl` itself, so `SIMCTL_CHILD_<NAME>` reaches
/// the app as `<NAME>` (how `libXCLoomHotAgent.dylib` is inserted). Optionally terminates any
/// running instance first and retries transient `NSPOSIXErrorDomain code=3` (ESRCH) launch errors.
pub fn sim_launch_app_with_terminate(
    udid: &str,
    bundle_id: &str,
    args: &[String],
    env: &[(String, String)],
    terminate_existing: bool,
) -> Result<String> {
    if !cfg!(target_os = "macos") {
        bail!("xcrun simctl launch requires macOS");
    }
    if terminate_existing && terminate_sim_app_if_running(udid, bundle_id).unwrap_or(false) {
        thread::sleep(Duration::from_millis(TERMINATE_SETTLE_MS));
    }
    let stdout = retry_transient_simctl_launch(
        TRANSIENT_LAUNCH_ESRCH_BACKOFF_MS,
        |_attempt| {
            let mut cmd = SimctlCommand::launch(udid, bundle_id);
            cmd.args(args).envs(env.iter().map(|(k, v)| (k, v)));
            let out = cmd
                .output()
                .map_err(|e| format!("running xcrun simctl launch {bundle_id} on {udid}: {e}"))?;
            if out.status.success() {
                Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
            } else {
                Err(format!(
                    "simctl launch {bundle_id} failed on {udid}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        },
        thread::sleep,
    )?;
    invalidate_tree_cache(udid);
    Ok(stdout)
}

pub(crate) fn sim_launch_app_no_settle(
    udid: &str,
    bundle_id: &str,
    args: &[String],
) -> Result<String> {
    sim_launch_app_with_terminate(udid, bundle_id, args, &[], true)
}

pub fn sim_launch_app(udid_or_name: &str, bundle_id: &str, args: &[String]) -> Result<String> {
    sim_launch_app_with_env(udid_or_name, bundle_id, args, &[])
}

/// [`sim_launch_app`] with `simctl` environment pairs (`SIMCTL_CHILD_*` reach the app).
pub fn sim_launch_app_with_env(
    udid_or_name: &str,
    bundle_id: &str,
    args: &[String],
    env: &[(String, String)],
) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let res = sim_launch_app_with_terminate(&udid, bundle_id, args, env, true)?;
    let _ = wait_until_screen_settles(&udid, 2000);
    Ok(res)
}

/// A single match from the captured tree. Keep label and value out of the receipt.
#[derive(Debug, serde::Serialize)]
pub struct SimWaitReport {
    pub ok: bool,
    pub udid: String,
    pub ref_id: String,
    pub role: String,
    pub x: f64,
    pub y: f64,
    pub elapsed_ms: u128,
}

impl SimWaitReport {
    pub(crate) fn matched(udid: String, node: tree::UiElementNode, elapsed: Duration) -> Self {
        let (x, y) = node.center_point();
        Self {
            ok: true,
            udid,
            ref_id: node.ref_id,
            role: node.role,
            x,
            y,
            elapsed_ms: elapsed.as_millis(),
        }
    }
}

impl std::fmt::Display for SimWaitReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "found [{}] {} at ({:.0},{:.0}) after {} ms",
            self.ref_id, self.role, self.x, self.y, self.elapsed_ms
        )
    }
}

pub fn sim_wait_for_selector_on_display(
    udid_or_name: &str,
    display: Option<SimDisplayTarget>,
    selector: &str,
    timeout_ms: u64,
) -> Result<String> {
    Ok(sim_wait_for_selector_report(udid_or_name, display, selector, timeout_ms)?.to_string())
}

pub fn sim_wait_for_selector_report(
    udid_or_name: &str,
    display: Option<SimDisplayTarget>,
    selector: &str,
    timeout_ms: u64,
) -> Result<SimWaitReport> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let t0 = Instant::now();
    let deadline = Duration::from_millis(timeout_ms.max(200));
    loop {
        if let Ok(snap) = capture_ui_tree_for_display(&udid, display)
            && let Some(node) = selector::first_match(selector, &snap)
        {
            return Ok(SimWaitReport::matched(udid, node, t0.elapsed()));
        }
        if t0.elapsed() >= deadline {
            bail!("timed out after {timeout_ms} ms waiting for selector '{selector}' on {udid}");
        }
        thread::sleep(Duration::from_millis(200));
    }
}

pub fn sim_wait_for_selector(
    udid_or_name: &str,
    selector: &str,
    timeout_ms: u64,
) -> Result<String> {
    sim_wait_for_selector_on_display(udid_or_name, None, selector, timeout_ms)
}

/// Parse an `"X,Y"` screen coordinate in points (must be finite and `>= 0`).
pub fn parse_xy_point(raw: &str) -> Result<(f64, f64)> {
    let trimmed = raw.trim();
    let Some((xs, ys)) = trimmed.split_once(',') else {
        bail!("invalid coordinate '{raw}': expected 'X,Y' in points (e.g. 200,720)");
    };
    if ys.contains(',') {
        bail!("invalid coordinate '{raw}': expected 'X,Y' with a single comma");
    }
    let x: f64 = xs
        .trim()
        .parse()
        .with_context(|| format!("invalid x coordinate in '{raw}'"))?;
    let y: f64 = ys
        .trim()
        .parse()
        .with_context(|| format!("invalid y coordinate in '{raw}'"))?;
    if !x.is_finite() || !y.is_finite() || x < 0.0 || y < 0.0 {
        bail!("invalid coordinate '{raw}': x and y must be finite numbers >= 0");
    }
    Ok((x, y))
}

pub fn list_sim_devices(only_booted: bool) -> Result<Vec<SimulatorDevice>> {
    list_simulators(only_booted)
}
