//! Screen settle, frame-diff, SpringBoard detection, and AX-layout stability tracking.

use super::display_io::{
    capture_settle_frame_from_source, capture_simctl_image_bytes, CaptureSource,
};
use super::launch_wait::SPRINGBOARD_LABELS;
use crate::display::SimDisplayTarget;
use crate::png_diff::{decode_png_rgba, encode_png_rgba, RgbaImage};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Gap between frames compared by the settle and change waits.
pub(super) const SETTLE_POLL_MS: u64 = 120;
/// Minimum post-capture sleep floor when `simctl io screenshot` itself exceeds `SETTLE_POLL_MS`,
/// avoiding tight CPU/simctl polling on slow fades while keeping captures responsive.
pub(super) const MIN_POLL_SLEEP_MS: u64 = 80;
/// How long the screen must stay unchanged after a tap, key or button press.
pub const ACTION_SETTLE_QUIET_MS: u64 = 120;
/// How long the screen must stay unchanged after a swipe. Scroll deceleration ends with
/// sub-point movement; a tap that lands while a scroll view is still decelerating only stops
/// the scroll and never reaches the control under it.
pub const SWIPE_SETTLE_QUIET_MS: u64 = 450;
/// Upper bound on waiting for a swipe's deceleration to finish.
pub const SWIPE_SETTLE_MAX_WAIT_MS: u64 = 5000;

/// After a launch, how long the screen must stay unchanged. SpringBoard draws the Dynamic Island
/// pill into the framebuffer for a few hundred ms while the launch transition ends; a shorter
/// window can settle inside it, so captures would sometimes show the pill and sometimes not.
pub const LAUNCH_SETTLE_QUIET_MS: u64 = 800;
/// Rows of the frame checked for app content: below the status bar, above the home indicator.
const CONTENT_BAND: (f64, f64) = (0.10, 0.90);
/// A frame whose content band is at least this share one colour has nothing drawn by the app yet.
/// Measured: plain launch screen 1.0; iPhone Duo folded cover launch screen, whose time and Wi-Fi
/// status sit inside the band, 0.9975; a list screen 0.95. A lone spinner or one short line of
/// text on a plain background also measures above it.
const NEAR_UNIFORM_SHARE: f64 = 0.995;

/// Per-channel delta tolerance and mismatch percentage defining pixel-quiet equivalence.
const SETTLE_CHANNEL_TOL: u8 = 3;
const SETTLE_MAX_MISMATCH_PCT: f64 = 0.05;
/// Coarse spatial grid (`12x24 = 288` cells) tracking which screen regions change between frames.
const GRID_COLS: usize = 12;
const GRID_ROWS: usize = 24;
/// Top status-bar / Dynamic Island band (`row < 3` -> first 36 cells of the `12x24` grid).
const TOP_STATUS_BAND_ROWS: usize = 3;
const TOP_BAND_MASK_WORD0: u64 = (1u64 << (TOP_STATUS_BAND_ROWS * GRID_COLS)) - 1;
/// Maximum number of `12x24` grid cells allowed to animate continuously under
/// [`ScreenSettleMode::SteadyAnimation`] (`100 / 288 = 34.7%`), guaranteeing >= 65% of the screen
/// remains strictly pixel-identical over the animated quiet window.
const MAX_LOCALIZED_ANIM_CELLS: u32 = 100;
/// Minimum quiet window for localized [`ScreenSettleMode::SteadyAnimation`] (never shorter than
/// the caller's `quiet_ms`).
const MIN_STEADY_ANIM_QUIET_MS: u64 = 240;
/// Minimum consecutive non-expanding frame intervals after the localized animation envelope
/// stabilizes before declaring [`ScreenSettleMode::SteadyAnimation`].
const MIN_STEADY_ANIM_INTERVALS: u32 = 2;
/// Minimum post-anchor hold duration for [`ScreenSettleMode::LayoutStable`] so 350–500ms
/// UIKit/SwiftUI sheet/spring transitions whose model-layer AX frames snap early cannot settle
/// mid-flight.
const MIN_LAYOUT_STABLE_QUIET_MS: u64 = 360;
/// Post-transition floor after the first gated frame on tap/action (`AnyFrame`) before animated
/// fallback or AX layout probing may engage, keeping normal 350–500ms transitions on `PixelQuiet`
/// with zero AX probes.
const MIN_ANIMATED_ELAPSED_ACTION_MS: u64 = 600;
/// Post-content floor after the first gated frame on launch (`AppContent`) before animated
/// fallback or AX layout probing may engage.
pub(super) const MIN_ANIMATED_ELAPSED_LAUNCH_MS: u64 = 1100;
/// Backoff cooldown after a non-timeout AX probe failure (`axe` error / unparseable JSON).
const AX_PROBE_ERROR_COOLDOWN_MS: u64 = 400;
/// Minimum remaining settle budget required to spawn a confirming AX probe.
const MIN_AX_PROBE_BUDGET_MS: u64 = 50;
const MAX_AX_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_AX_STDERR_BYTES: usize = 64 * 1024;

/// 288-bit spatial cell bitmask over the `12x24` frame grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct CellMask([u64; 5]);

impl CellMask {
    const EMPTY: Self = Self([0; 5]);

    #[inline]
    fn set(&mut self, cell: usize) {
        self.0[cell / 64] |= 1u64 << (cell % 64);
    }

    #[inline]
    fn union(self, other: Self) -> Self {
        Self([
            self.0[0] | other.0[0],
            self.0[1] | other.0[1],
            self.0[2] | other.0[2],
            self.0[3] | other.0[3],
            self.0[4] | other.0[4],
        ])
    }

    #[inline]
    fn is_subset_of(self, superset: Self) -> bool {
        (self.0[0] & !superset.0[0]) == 0
            && (self.0[1] & !superset.0[1]) == 0
            && (self.0[2] & !superset.0[2]) == 0
            && (self.0[3] & !superset.0[3]) == 0
            && (self.0[4] & !superset.0[4]) == 0
    }

    #[inline]
    fn count_ones(self) -> u32 {
        self.0.iter().map(|w| w.count_ones()).sum()
    }

    /// `true` when every dirty cell lies strictly inside the top status-bar / Dynamic Island band
    /// (`row < 3` of the `12x24` grid).
    #[inline]
    fn is_top_status_band_only(self) -> bool {
        let non_empty = self.0.iter().any(|&w| w != 0);
        non_empty
            && (self.0[0] & !TOP_BAND_MASK_WORD0) == 0
            && self.0[1] == 0
            && self.0[2] == 0
            && self.0[3] == 0
            && self.0[4] == 0
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct FramePairDiff {
    pixels_match: bool,
    dirty_mask: CellMask,
}

/// Compare two already-decoded RGBA8 images in a single pass, returning exact pixel-quiet
/// equivalence (`<= 0.05%` pixels exceeding per-channel delta `3`) and the `12x24` dirty-cell mask.
/// Identical scanlines short-circuit via slice equality (`memcmp`), and full-screen motion exits
/// early once both the pixel-mismatch budget and the localized-cell cap are exceeded.
pub(super) fn diff_rgba_for_settle(a: &RgbaImage, b: &RgbaImage) -> Option<FramePairDiff> {
    if a.width != b.width || a.height != b.height || a.width == 0 || a.height == 0 {
        return None;
    }
    let w = a.width as usize;
    let h = a.height as usize;
    let stride = w.checked_mul(4)?;
    let expected = h.checked_mul(stride)?;
    if a.pixels.len() < expected || b.pixels.len() < expected {
        return None;
    }

    let total_pixels = (w as u64) * (h as u64);
    let early_exit_mismatches =
        ((total_pixels as f64) * (SETTLE_MAX_MISMATCH_PCT / 100.0)).ceil() as u64 + 1;
    let mut mismatched = 0u64;
    let mut dirty_mask = CellMask::EMPTY;
    for y in 0..h {
        let row_a = &a.pixels[y * stride..(y + 1) * stride];
        let row_b = &b.pixels[y * stride..(y + 1) * stride];
        if row_a == row_b {
            continue;
        }
        let gy_base = ((y * GRID_ROWS) / h) * GRID_COLS;
        for x in 0..w {
            let p = x * 4;
            let dmax = row_a[p]
                .abs_diff(row_b[p])
                .max(row_a[p + 1].abs_diff(row_b[p + 1]))
                .max(row_a[p + 2].abs_diff(row_b[p + 2]))
                .max(row_a[p + 3].abs_diff(row_b[p + 3]));
            if dmax > SETTLE_CHANNEL_TOL {
                mismatched += 1;
                let gx = (x * GRID_COLS) / w;
                dirty_mask.set(gy_base + gx);
            }
        }
        if mismatched > early_exit_mismatches && dirty_mask.count_ones() > MAX_LOCALIZED_ANIM_CELLS
        {
            return Some(FramePairDiff {
                pixels_match: false,
                dirty_mask,
            });
        }
    }

    let mismatch_pct = (mismatched as f64 / total_pixels as f64) * 100.0;
    Some(FramePairDiff {
        pixels_match: mismatch_pct <= SETTLE_MAX_MISMATCH_PCT,
        dirty_mask,
    })
}

/// Frame held in RGBA8 inside [`SettleTracker`] so gate checks, reference comparisons, and
/// consecutive frame diffs never re-inflate PNG bytes. When captured directly as RGBA8 (via
/// native CoreSimulator `IOSurface`), `png` stays `None` during polling and is PNG-encoded ONCE
/// for the final settled frame.
pub(super) struct DecodedFrame {
    png: Option<Vec<u8>>,
    rgba: Option<RgbaImage>,
    near_uniform: bool,
}

impl DecodedFrame {
    pub(super) fn from_png(png: Vec<u8>, check_uniform: bool) -> Self {
        let rgba = decode_png_rgba(&png).ok();
        let near_uniform = if check_uniform {
            rgba.as_ref().is_none_or(|img| {
                img.dominant_color_share(CONTENT_BAND.0, CONTENT_BAND.1) >= NEAR_UNIFORM_SHARE
            })
        } else {
            false
        };
        Self {
            png: Some(png),
            rgba,
            near_uniform,
        }
    }

    pub(super) fn from_rgba(rgba: RgbaImage, check_uniform: bool) -> Self {
        let near_uniform = if check_uniform {
            rgba.dominant_color_share(CONTENT_BAND.0, CONTENT_BAND.1) >= NEAR_UNIFORM_SHARE
        } else {
            false
        };
        Self {
            png: None,
            rgba: Some(rgba),
            near_uniform,
        }
    }

    fn into_png(self) -> Result<Vec<u8>> {
        if let Some(png) = self.png {
            if png.is_empty() {
                bail!("settled frame carried empty PNG buffer");
            }
            return Ok(png);
        }
        let img = self
            .rgba
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("settled frame missing decoded RGBA image"))?;
        encode_png_rgba(img)
    }

    fn to_png_bytes(&self) -> Result<Vec<u8>> {
        if let Some(ref png) = self.png {
            if png.is_empty() {
                bail!("settled frame carried empty PNG buffer");
            }
            return Ok(png.clone());
        }
        let img = self
            .rgba
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("settled frame missing decoded RGBA image"))?;
        encode_png_rgba(img)
    }

    fn diff(&self, other: &Self) -> Option<FramePairDiff> {
        match (&self.rgba, &other.rgba) {
            (Some(a), Some(b)) => diff_rgba_for_settle(a, b),
            _ => None,
        }
    }

    pub(super) fn matches(&self, other: &Self) -> bool {
        self.diff(other).is_some_and(|d| d.pixels_match)
    }
}

/// `true` when the frame between the status bar and the home indicator is one solid colour (a
/// plain launch screen or a blank window). Undecodable frames count as blank.
pub fn is_near_uniform_frame(png: &[u8]) -> bool {
    decode_png_rgba(png).map_or(true, |img| {
        img.dominant_color_share(CONTENT_BAND.0, CONTENT_BAND.1) >= NEAR_UNIFORM_SHARE
    })
}

/// How [`classify_frame_content`] judged a captured frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameContentVerdict {
    /// The content band is not one solid colour.
    Drawn,
    /// The frame is near-uniform, but the accessibility tree shows rendered app UI: a sparse or
    /// empty-state screen (one short label or a lone spinner on a plain background).
    UniformWithAppUi,
    /// The frame is near-uniform and the caller declared a solid-colour screen as expected
    /// (`allow_blank`). The accessibility tree is not consulted.
    UniformAllowed,
    /// The frame is near-uniform and the accessibility tree shows no rendered app UI.
    Blank,
}

impl FrameContentVerdict {
    /// `true` when the app is known to have drawn content (pixels or confirmed AX UI).
    pub fn content_drawn(self) -> bool {
        matches!(self, Self::Drawn | Self::UniformWithAppUi)
    }

    /// `true` unless the frame is blank and nothing vouches for it.
    pub fn accepted(self) -> bool {
        !matches!(self, Self::Blank)
    }
}

/// Classify a captured frame. A near-uniform frame (see [`is_near_uniform_frame`]) is accepted
/// when `allow_blank` is set, or when `app_ui_ready` (evaluated lazily, only for near-uniform
/// frames without `allow_blank`) confirms rendered app UI via [`is_app_ui_ready_tree`].
pub fn classify_frame_content(
    near_uniform: bool,
    allow_blank: bool,
    app_ui_ready: impl FnOnce() -> bool,
) -> FrameContentVerdict {
    if !near_uniform {
        FrameContentVerdict::Drawn
    } else if allow_blank {
        FrameContentVerdict::UniformAllowed
    } else if app_ui_ready() {
        FrameContentVerdict::UniformWithAppUi
    } else {
        FrameContentVerdict::Blank
    }
}

/// Collapse runs of ASCII digits into `#` so live clocks (`12:34`), counters (`59 fps`), and
/// progress percentages (`42%`) do not break layout-stability matching while distinct screen
/// labels (`Home` vs `Settings`) remain distinct.
pub(super) fn normalize_volatile_digits(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_digits = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_digit() {
            if !in_digits {
                out.push('#');
                in_digits = true;
            }
        } else {
            in_digits = false;
            out.push(ch);
        }
    }
    out
}

/// Day-period markers that localized status-bar clocks put before the time (`上午10:54`,
/// `下午3:20`, `午前9:41`, `오후 3:20`).
const CLOCK_DAY_PERIOD_PREFIXES: &[&str] = &[
    "上午", "下午", "中午", "凌晨", "早上", "晚上", "午前", "午後", "오전", "오후",
];
/// Day-period markers that follow the time (`10:54 AM`, `10:54 p.m.`).
const CLOCK_DAY_PERIOD_SUFFIXES: &[&str] = &["a.m.", "p.m.", "am", "pm"];

/// Returns `true` when `s` is a status-bar / lock-screen clock string such as `"9:41"`, `"10:54"`,
/// `"10:54 AM"`, `"上午10:54"` or `"午後3:20"`, which SpringBoard can expose as the first title
/// text or window label.
pub(super) fn looks_like_clock_title(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 12 {
        return false;
    }
    let mut core = trimmed;
    for prefix in CLOCK_DAY_PERIOD_PREFIXES {
        if let Some(rest) = core.strip_prefix(prefix) {
            core = rest.trim_start();
            break;
        }
    }
    let lower = core.to_ascii_lowercase();
    for suffix in CLOCK_DAY_PERIOD_SUFFIXES {
        if lower.ends_with(suffix) {
            core = core[..core.len() - suffix.len()].trim_end();
            break;
        }
    }
    let Some((hh, mm)) = core.split_once(':') else {
        return false;
    };
    (1..=2).contains(&hh.len())
        && mm.len() == 2
        && hh.bytes().all(|b| b.is_ascii_digit())
        && mm.bytes().all(|b| b.is_ascii_digit())
}

/// Localized labels SpringBoard gives its `Application` root (`Home Screen`).
const SPRINGBOARD_ROOT_LABELS: &[&str] = &[
    "springboard",
    "home screen",
    "主屏幕",
    "主畫面",
    "ホーム画面",
    "home-bildschirm",
    "홈 화면",
];

fn is_springboard_root_label(label: &str) -> bool {
    let low = label.trim().to_lowercase();
    SPRINGBOARD_ROOT_LABELS.contains(&low.as_str()) || looks_like_clock_title(label)
}

/// Returns `true` when `snap` exposes a foreground `Application` root belonging to an app other
/// than SpringBoard (e.g. Settings / Safari / a user app).
fn has_non_springboard_app_root(snap: &crate::tree::UiTreeSnapshot) -> bool {
    snap.elements.iter().any(|el| {
        if !el.role.eq_ignore_ascii_case("Application") {
            return false;
        }
        let label = el.label.trim();
        let id = el.identifier.trim();
        if label.is_empty() && id.is_empty() {
            return false;
        }
        if id.to_ascii_lowercase().contains("springboard") {
            return false;
        }
        if id.is_empty() && is_springboard_root_label(label) {
            return false;
        }
        !label.eq_ignore_ascii_case("SpringBoard")
    })
}

/// Number of `Icon`-role elements labelled like a stock Home Screen app (`Settings`, `设置`,
/// `設定`, `Einstellungen`). Apps do not expose the `Icon` role, so a `Button` named `Messages`
/// or `Camera` inside an app never counts.
fn springboard_icon_hits(snap: &crate::tree::UiTreeSnapshot) -> usize {
    snap.elements
        .iter()
        .filter(|el| el.role.eq_ignore_ascii_case("Icon"))
        .filter(|el| {
            let l = el.label.trim().to_lowercase();
            !l.is_empty() && SPRINGBOARD_LABELS.contains(&l.as_str())
        })
        .count()
}

/// Search labels on SpringBoard's bottom Spotlight pill / button.
const SPRINGBOARD_SEARCH_LABELS: &[&str] = &[
    "search",
    "spotlight",
    "搜索",
    "搜尋",
    "検索",
    "suchen",
    "검색",
];

/// Dock or Spotlight search chrome that sits on the Home Screen.
fn has_springboard_shell_chrome(snap: &crate::tree::UiTreeSnapshot) -> bool {
    snap.elements.iter().any(|el| {
        let id_trim = el.identifier.trim();
        let lbl_low = el.label.trim().to_lowercase();
        id_trim.eq_ignore_ascii_case("Dock")
            || id_trim.eq_ignore_ascii_case("SpotlightSearchField")
            || (matches!(el.role.as_str(), "Button" | "Slider")
                && SPRINGBOARD_SEARCH_LABELS.contains(&lbl_low.as_str())
                && snap.viewport_height > 0.0
                && el.y > snap.viewport_height * 0.65)
    })
}

/// A status-bar clock (`10:54`, `上午10:54`) in the top band of the screen.
fn has_status_band_clock(snap: &crate::tree::UiTreeSnapshot) -> bool {
    snap.elements.iter().any(|el| {
        el.role.eq_ignore_ascii_case("StaticText")
            && looks_like_clock_title(&el.label)
            && el.y >= 0.0
            && el.y < 60.0
    })
}

/// Canonical SpringBoard Home Screen detector across English, localized, and iOS 26/27+
/// accessibility trees:
/// 1. Strong SpringBoard-exclusive markers win even when a localized SpringBoard exposes a
///    localized `Application` root label: an `Application` root labelled `SpringBoard`, any
///    identifier containing `springboard`, the identifier `Home screen icons`, or the identifier
///    `spotlight-pill`. Labels alone never count here, so an app element merely titled
///    `Home screen icons` does not match.
/// 2. Any real non-SpringBoard `Application` root blocks the weaker heuristics so user apps with
///    `"Settings"` / `"Photos"` / `"Dock"` tabs never false-positive.
/// 3. Without such a root (e.g. pruned iOS 27.3 trees), it takes at least one `Icon`-role element
///    labelled like a stock app (`Fitness`, `Watch`, `设置`, `設定`, `Einstellungen`) together with
///    Dock / Spotlight search chrome or a status-bar clock (`10:54`, `上午10:54`). A real app's
///    `Messages` / `Camera` / `Watch` buttons are not `Icon` elements and never match.
pub fn is_springboard_ax_root(snap: &crate::tree::UiTreeSnapshot) -> bool {
    if snap.elements.is_empty() {
        return false;
    }
    // Strong SpringBoard-exclusive identifiers take priority even when a localized SpringBoard
    // exposes a localized `AXApplication` root label (e.g. `"主屏幕"` / `"Home Screen"`).
    if snap.elements.iter().any(|el| {
        let id_trim = el.identifier.trim();
        let id_low = id_trim.to_ascii_lowercase();
        let is_sb_app = el.role.eq_ignore_ascii_case("Application")
            && el.label.trim().eq_ignore_ascii_case("SpringBoard");
        is_sb_app
            || id_low.contains("springboard")
            || id_trim.eq_ignore_ascii_case("Home screen icons")
            || id_trim.eq_ignore_ascii_case("spotlight-pill")
    }) {
        return true;
    }
    if has_non_springboard_app_root(snap) {
        return false;
    }
    springboard_icon_hits(snap) >= 1
        && (has_springboard_shell_chrome(snap) || has_status_band_clock(snap))
}

/// `true` when the AX tree exposes a visible loading indicator (`ActivityIndicator` or
/// `ProgressIndicator`).
fn snapshot_has_loading_indicator(snap: &crate::tree::UiTreeSnapshot) -> bool {
    snap.elements.iter().any(|el| {
        let role_low = el.role.to_ascii_lowercase();
        (role_low == "activityindicator" || role_low == "progressindicator")
            && crate::tree::is_sane_ax_frame(el.x, el.y, el.width, el.height)
    })
}

fn snapshot_has_real_app_ui(snap: &crate::tree::UiTreeSnapshot) -> bool {
    snap.elements.iter().any(|el| {
        let role_low = el.role.to_ascii_lowercase();
        if matches!(
            role_low.as_str(),
            "application"
                | "window"
                | "group"
                | "scrollview"
                | "other"
                | "layoutarea"
                | "generic"
                | ""
        ) {
            return false;
        }
        if role_low.contains("statusbar")
            || el.identifier.to_ascii_lowercase().contains("statusbar")
        {
            return false;
        }
        if !el.is_interactive_control()
            && role_low == "statictext"
            && el.height > 0.0
            && (el.y + el.height) <= 52.0
        {
            return false;
        }
        el.is_interactive_control()
            || !el.label.trim().is_empty()
            || !el.value.trim().is_empty()
            || !el.identifier.trim().is_empty()
            || matches!(
                role_low.as_str(),
                "statictext"
                    | "heading"
                    | "image"
                    | "navigationbar"
                    | "tabbar"
                    | "toolbar"
                    | "webarea"
                    | "table"
                    | "collectionview"
                    | "list"
            )
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AxLayoutItem {
    role: String,
    identifier: String,
    normalized_label: String,
    normalized_value: String,
    enabled: bool,
    selected: bool,
    focused: bool,
    qx: i32,
    qy: i32,
    qw: i32,
    qh: i32,
}

/// Structural layout fingerprint extracted from an accessibility tree: control roles, identifiers,
/// digit-normalized labels/values, control states (`enabled`/`selected`/`focused`), and
/// 2pt-quantized bounding frames (excluding status-bar chrome). Two matching non-empty signatures
/// separated by `layout_quiet` prove the UI view hierarchy has stopped transitioning or scrolling
/// even behind a full-screen 3D/Metal canvas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxLayoutSignature {
    items: Vec<AxLayoutItem>,
}

impl AxLayoutSignature {
    pub fn from_snapshot(snap: &crate::tree::UiTreeSnapshot, gate: SettleGate) -> Option<Self> {
        if snap.elements.is_empty() || is_springboard_ax_root(snap) {
            return None;
        }
        if matches!(gate, SettleGate::AppContent { .. })
            && (snapshot_has_loading_indicator(snap) || !snapshot_has_real_app_ui(snap))
        {
            return None;
        }
        let mut items = Vec::with_capacity(snap.elements.len());
        for el in &snap.elements {
            let role_low = el.role.to_ascii_lowercase();
            if matches!(role_low.as_str(), "application" | "window" | "") {
                continue;
            }
            if role_low.contains("statusbar")
                || el.identifier.to_ascii_lowercase().contains("statusbar")
            {
                continue;
            }
            // Ignore status-bar clock/carrier text in top 52pt band unless interactive.
            if !el.is_interactive_control()
                && role_low == "statictext"
                && el.height > 0.0
                && (el.y + el.height) <= 52.0
            {
                continue;
            }
            if !crate::tree::is_sane_ax_frame(el.x, el.y, el.width, el.height) {
                continue;
            }
            items.push(AxLayoutItem {
                role: el.role.clone(),
                identifier: el.identifier.trim().to_string(),
                normalized_label: normalize_volatile_digits(&el.label),
                normalized_value: normalize_volatile_digits(&el.value),
                enabled: el.enabled,
                selected: el.selected,
                focused: el.focused,
                qx: (el.x / 2.0).round() as i32,
                qy: (el.y / 2.0).round() as i32,
                qw: (el.width / 2.0).round() as i32,
                qh: (el.height / 2.0).round() as i32,
            });
        }
        if items.is_empty() {
            return None;
        }
        Some(Self { items })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AxProbeOutcome {
    Signature(AxLayoutSignature),
    NotReady { has_loading_indicator: bool },
    Error,
    TimedOut,
}

pub(super) fn analyze_ax_snapshot(
    snap: &crate::tree::UiTreeSnapshot,
    gate: SettleGate,
) -> AxProbeOutcome {
    if matches!(gate, SettleGate::AppContent { .. }) && snapshot_has_loading_indicator(snap) {
        return AxProbeOutcome::NotReady {
            has_loading_indicator: true,
        };
    }
    match AxLayoutSignature::from_snapshot(snap, gate) {
        Some(sig) => AxProbeOutcome::Signature(sig),
        None => AxProbeOutcome::NotReady {
            has_loading_indicator: false,
        },
    }
}

pub(super) fn read_bounded_stream<R: Read>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = reader.by_ref().take(cap as u64).read_to_end(&mut buf);
    let mut discard = [0u8; 4096];
    while let Ok(n) = reader.read(&mut discard) {
        if n == 0 {
            break;
        }
    }
    buf
}

#[derive(Debug)]
pub(super) enum CommandTimeoutOutcome {
    Output {
        status: std::process::ExitStatus,
        stdout: Vec<u8>,
    },
    TimedOut,
    SpawnError,
}

/// Run a child process with a hard wall-clock timeout. Concurrent reader threads prevent pipe-full
/// deadlocks and are detached (dropped) on timeout after `SIGKILL` to the child's process group so
/// a hung `axe describe-ui` or grandchild can never stall past the remaining settle deadline.
pub(super) fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
) -> CommandTimeoutOutcome {
    if timeout.is_zero() {
        return CommandTimeoutOutcome::TimedOut;
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    cmd.process_group(0);

    let Ok(mut child) = cmd.spawn() else {
        return CommandTimeoutOutcome::SpawnError;
    };
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return CommandTimeoutOutcome::SpawnError;
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return CommandTimeoutOutcome::SpawnError;
    };

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let out_handle = thread::spawn(move || {
        let _ = out_tx.send(read_bounded_stream(stdout_pipe, MAX_AX_STDOUT_BYTES));
    });
    let err_handle = thread::spawn(move || {
        let _ = read_bounded_stream(stderr_pipe, MAX_AX_STDERR_BYTES);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(out_handle);
                drop(err_handle);
                return CommandTimeoutOutcome::SpawnError;
            }
        }
        let now = Instant::now();
        if now >= deadline {
            #[cfg(unix)]
            {
                let pgid = child.id() as libc::pid_t;
                if pgid > 0 {
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            drop(child);
            drop(out_handle);
            drop(err_handle);
            return CommandTimeoutOutcome::TimedOut;
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(10));
        crate::lease::wait_briefly(step);
    };

    let drain_budget = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(50));
    let stdout = out_rx.recv_timeout(drain_budget).unwrap_or_default();
    drop(out_handle);
    drop(err_handle);
    CommandTimeoutOutcome::Output { status, stdout }
}

/// Fast, bounded, side-effect-free AX layout probe using native CoreSimulator accessibility first
/// (zero `axe` subprocesses, skipping `simctl list` resolution and never mutating the `@eN` ref
/// cache), falling back to `axe describe-ui` only when explicitly present on PATH and native AX
/// is unavailable.
fn probe_ax_layout_signature(
    axe_bin: Option<&Path>,
    udid: &str,
    display: Option<SimDisplayTarget>,
    gate: SettleGate,
    timeout: Duration,
) -> AxProbeOutcome {
    let timeout_ms = timeout.as_millis().clamp(200, 15_000) as u64;
    if let Ok(raw_json) = crate::ax::describe_ui_json(udid, display, timeout_ms)
        && let Ok(snap) = crate::tree::parse_ax_json_to_snapshot(udid, &raw_json)
    {
        return analyze_ax_snapshot(&snap, gate);
    }
    if let Some((hier, _)) =
        crate::view_inspector::fetch_active_in_app_hierarchy_blocking(udid, None)
    {
        let (snap, _) = crate::view_inspector::merge_ax_and_inspector_snapshot(
            udid,
            None,
            Some(&hier),
            crate::tree::UiTreeFilterOptions::default(),
        );
        return analyze_ax_snapshot(&snap, gate);
    }
    let Some(axe_bin) = axe_bin else {
        return AxProbeOutcome::Error;
    };
    let mut cmd = Command::new(axe_bin);
    cmd.args(["describe-ui", "--udid", udid]);
    match run_command_with_timeout(&mut cmd, timeout) {
        CommandTimeoutOutcome::TimedOut => AxProbeOutcome::TimedOut,
        CommandTimeoutOutcome::SpawnError => AxProbeOutcome::Error,
        CommandTimeoutOutcome::Output { status, stdout } => {
            if !status.success() {
                return AxProbeOutcome::Error;
            }
            match crate::tree::parse_ax_json_to_snapshot(udid, &String::from_utf8_lossy(&stdout)) {
                Ok(snap) => analyze_ax_snapshot(&snap, gate),
                Err(_) => AxProbeOutcome::Error,
            }
        }
    }
}

/// What a frame must show before it may start the quiet window of [`wait_for_screen_settle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettleGate {
    /// Any frame (UI actions, plain screenshots).
    #[default]
    AnyFrame,
    /// App-drawn content: not a near-uniform frame. With `differ_from_first`, the frame must also
    /// differ from the first frame captured, which after a launch is the home screen, the launch
    /// transition, or the launch screen.
    AppContent { differ_from_first: bool },
}

/// Controls whether [`wait_for_screen_settle`] requires strict pixel stability or may fall back to
/// localized steady-animation / stable-AX-layout convergence on continuously animated apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettlePolicy {
    /// Require strict pixel equivalence (`PixelQuiet`). Used for swipes so decelerating inset
    /// scroll views or horizontal carousels (`<= 35%` of screen area) never settle mid-fling.
    StrictPixelQuiet,
    /// Prefer `PixelQuiet`, and after the post-transition floor allow localized `SteadyAnimation`
    /// or `LayoutStable` convergence on animated screens.
    #[default]
    AllowAnimatedFallback,
}

/// How [`wait_for_screen_settle`] concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenSettleMode {
    /// Consecutive gated frames matched pixel-for-pixel (`<= 0.05%` diff) for the quiet window.
    #[default]
    PixelQuiet,
    /// Pixels kept changing inside a stable, bounded localized region (`<= 35%` of screen cells)
    /// while >= 65% of the screen stayed pixel-identical across the quiet window.
    SteadyAnimation,
    /// Wide or full-screen animation (e.g. 3D Metal canvas, shader shimmer, video hero) kept
    /// pixels moving while the non-empty accessibility layout stayed identical across the quiet
    /// window.
    LayoutStable,
    /// `max_wait_ms` expired before the screen converged.
    TimedOut,
}

/// Result of [`wait_for_screen_settle`].
#[derive(Debug, Clone)]
pub struct ScreenSettle {
    /// Last captured frame (PNG).
    pub png: Vec<u8>,
    pub waited_ms: u64,
    /// `false` when `max_wait_ms` ran out while the screen was still changing or, with an
    /// [`SettleGate::AppContent`] gate, before the app drew content.
    pub settled: bool,
    /// `false` when an [`SettleGate::AppContent`] gate was set and the returned frame (`png`)
    /// does not pass it, even if an earlier frame did. Always `true` for
    /// [`SettleGate::AnyFrame`].
    pub content_drawn: bool,
    /// Strategy that concluded the settle wait.
    pub settle_mode: ScreenSettleMode,
}

/// Returns `true` when AX layout probing may be used for `(udid, display, policy)`.
/// Disabled for `StrictPixelQuiet`, non-primary iPhone Duo displays (`axe describe-ui` targets the
/// primary display only), and unresolved symbolic device identifiers.
pub(super) fn ax_layout_allowed_for_target(
    udid: &str,
    display: Option<SimDisplayTarget>,
    policy: SettlePolicy,
) -> bool {
    policy == SettlePolicy::AllowAnimatedFallback
        && !crate::display::is_non_primary(display)
        && crate::udid::SimUdid::parse(udid).is_ok()
}

/// Frame-by-frame settle decision, kept apart from capture so it can be tested on fixed frames.
pub(super) struct SettleTracker {
    gate: SettleGate,
    policy: SettlePolicy,
    quiet: Duration,
    ax_available: bool,
    ax_disabled: bool,
    ax_backoff_until: Option<Instant>,
    pub(super) first: Option<Arc<DecodedFrame>>,
    pub(super) prev: Option<(Arc<DecodedFrame>, Instant, bool)>,
    pub(super) pixel_stable_since: Option<Instant>,
    pub(super) anim_envelope: Option<CellMask>,
    anim_stable_since: Option<Instant>,
    anim_contained_intervals: u32,
    pub(super) steady_anim_pending_ax_check: bool,
    ax_verified_no_loading_for_anim: bool,
    pub(super) first_gated_at: Option<Instant>,
    pub(super) non_matching_gated_pairs: u32,
    pub(super) ax_anchor: Option<(AxLayoutSignature, Instant)>,
    ax_last_probed_at: Option<Instant>,
    pub(super) content_drawn: bool,
    settled_mode: Option<ScreenSettleMode>,
    #[cfg(test)]
    pub(super) decode_count: usize,
}

impl SettleTracker {
    #[cfg(test)]
    pub(super) fn new(gate: SettleGate, quiet: Duration) -> Self {
        Self::with_policy(
            gate,
            quiet,
            None,
            SettlePolicy::AllowAnimatedFallback,
            false,
        )
    }

    #[cfg(test)]
    pub(super) fn with_initial_reference(
        gate: SettleGate,
        quiet: Duration,
        initial_reference: Option<Vec<u8>>,
    ) -> Self {
        Self::with_policy(
            gate,
            quiet,
            initial_reference,
            SettlePolicy::AllowAnimatedFallback,
            false,
        )
    }

    pub(super) fn with_policy(
        gate: SettleGate,
        quiet: Duration,
        initial_reference: Option<Vec<u8>>,
        policy: SettlePolicy,
        ax_available: bool,
    ) -> Self {
        let keep_first = matches!(
            gate,
            SettleGate::AppContent {
                differ_from_first: true
            }
        );
        let check_uniform = matches!(gate, SettleGate::AppContent { .. });
        let first_png = if keep_first { initial_reference } else { None };
        #[cfg(test)]
        let initial_decodes = usize::from(first_png.is_some());
        let first = first_png.map(|png| Arc::new(DecodedFrame::from_png(png, check_uniform)));
        Self {
            gate,
            policy,
            quiet,
            ax_available: ax_available && policy == SettlePolicy::AllowAnimatedFallback,
            ax_disabled: false,
            ax_backoff_until: None,
            first,
            prev: None,
            pixel_stable_since: None,
            anim_envelope: None,
            anim_stable_since: None,
            anim_contained_intervals: 0,
            steady_anim_pending_ax_check: false,
            ax_verified_no_loading_for_anim: false,
            first_gated_at: None,
            non_matching_gated_pairs: 0,
            ax_anchor: None,
            ax_last_probed_at: None,
            content_drawn: matches!(gate, SettleGate::AnyFrame),
            settled_mode: None,
            #[cfg(test)]
            decode_count: initial_decodes,
        }
    }

    #[cfg(test)]
    pub(super) fn decode_count(&self) -> usize {
        self.decode_count
    }

    #[cfg(test)]
    fn decode_frame(&mut self, png: Vec<u8>) -> DecodedFrame {
        self.decode_count += 1;
        let check_uniform = matches!(self.gate, SettleGate::AppContent { .. });
        DecodedFrame::from_png(png, check_uniform)
    }

    fn ax_probing_enabled(&self) -> bool {
        self.policy == SettlePolicy::AllowAnimatedFallback && self.ax_available && !self.ax_disabled
    }

    fn steady_quiet(&self) -> Duration {
        self.quiet
            .max(Duration::from_millis(MIN_STEADY_ANIM_QUIET_MS))
    }

    fn layout_quiet(&self) -> Duration {
        self.quiet
            .max(Duration::from_millis(MIN_LAYOUT_STABLE_QUIET_MS))
    }

    fn animated_floor(&self) -> Duration {
        match self.gate {
            SettleGate::AnyFrame => Duration::from_millis(MIN_ANIMATED_ELAPSED_ACTION_MS),
            SettleGate::AppContent { .. } => Duration::from_millis(MIN_ANIMATED_ELAPSED_LAUNCH_MS),
        }
    }

    fn reset_animation_state(&mut self) {
        self.anim_envelope = None;
        self.anim_stable_since = None;
        self.anim_contained_intervals = 0;
        self.steady_anim_pending_ax_check = false;
        self.ax_verified_no_loading_for_anim = false;
    }

    fn reset_all_stability(&mut self) {
        self.pixel_stable_since = None;
        self.reset_animation_state();
        self.non_matching_gated_pairs = 0;
        self.ax_anchor = None;
    }

    fn passes_gate(&self, frame: &DecodedFrame) -> bool {
        match self.gate {
            SettleGate::AnyFrame => true,
            SettleGate::AppContent { differ_from_first } => {
                !frame.near_uniform
                    && (!differ_from_first
                        || self
                            .first
                            .as_deref()
                            .is_some_and(|first| !first.matches(frame)))
            }
        }
    }

    fn update_frame(&mut self, decoded: Arc<DecodedFrame>, at: Instant, gated: bool) {
        if matches!(
            self.gate,
            SettleGate::AppContent {
                differ_from_first: true
            }
        ) && self.first.is_none()
        {
            self.first = Some(Arc::clone(&decoded));
        }
        self.prev = Some((decoded, at, gated));
    }

    fn try_finish_steady_animation(&mut self, at: Instant) -> bool {
        if self.policy != SettlePolicy::AllowAnimatedFallback {
            return false;
        }
        if self.anim_contained_intervals < MIN_STEADY_ANIM_INTERVALS {
            return false;
        }
        if !self
            .first_gated_at
            .is_some_and(|t| at.duration_since(t) >= self.animated_floor())
        {
            return false;
        }
        if !self
            .anim_stable_since
            .is_some_and(|s| at.duration_since(s) >= self.steady_quiet())
        {
            return false;
        }
        if matches!(self.gate, SettleGate::AppContent { .. })
            && self
                .anim_envelope
                .is_none_or(CellMask::is_top_status_band_only)
        {
            return false;
        }
        if matches!(self.gate, SettleGate::AppContent { .. })
            && self.ax_probing_enabled()
            && !self.ax_verified_no_loading_for_anim
        {
            self.steady_anim_pending_ax_check = true;
            return false;
        }
        self.settled_mode = Some(ScreenSettleMode::SteadyAnimation);
        true
    }

    /// Feed the next PNG-encoded frame; returns `true` once gated frames converge via `PixelQuiet`
    /// or localized `SteadyAnimation`.
    #[cfg(test)]
    pub(super) fn push(&mut self, frame: Vec<u8>, at: Instant) -> bool {
        let decoded = self.decode_frame(frame);
        self.push_decoded(decoded, at)
    }

    /// Feed a raw [`RgbaImage`] directly without PNG encoding or decoding.
    #[cfg(test)]
    pub(super) fn push_rgba(&mut self, rgba: RgbaImage, at: Instant) -> bool {
        let check_uniform = matches!(self.gate, SettleGate::AppContent { .. });
        self.push_decoded(DecodedFrame::from_rgba(rgba, check_uniform), at)
    }

    /// Feed an already-prepared [`DecodedFrame`]; returns `true` once gated frames converge via
    /// `PixelQuiet` or localized `SteadyAnimation`.
    fn push_decoded(&mut self, frame: DecodedFrame, at: Instant) -> bool {
        let decoded = Arc::new(frame);
        let gated = self.passes_gate(&decoded);
        self.content_drawn |= gated;

        if !gated {
            self.reset_all_stability();
            self.first_gated_at = None;
            self.update_frame(decoded, at, false);
            return false;
        }

        if self.first_gated_at.is_none() {
            self.first_gated_at = Some(at);
        }

        let mut settled = false;
        let allow_animated = self.policy == SettlePolicy::AllowAnimatedFallback;

        if let Some((prev, prev_at, true)) = &self.prev {
            let prev_at = *prev_at;
            match prev.diff(&decoded) {
                Some(diff) if diff.pixels_match => {
                    let since = *self.pixel_stable_since.get_or_insert(prev_at);
                    if at.duration_since(since) >= self.quiet {
                        self.settled_mode = Some(ScreenSettleMode::PixelQuiet);
                        settled = true;
                    } else if allow_animated && self.anim_stable_since.is_some() {
                        // Preserve localized animation stability across periodic quiet gaps
                        // (e.g., a 2Hz blinking cursor during an 800ms launch quiet window).
                        self.anim_contained_intervals =
                            self.anim_contained_intervals.saturating_add(1);
                        if self.try_finish_steady_animation(at) {
                            settled = true;
                        }
                    }
                }
                Some(diff) => {
                    self.pixel_stable_since = None;
                    if !allow_animated {
                        self.reset_animation_state();
                    } else {
                        let dirty = diff.dirty_mask;
                        let launch_top_pill_only =
                            matches!(self.gate, SettleGate::AppContent { .. })
                                && dirty.is_top_status_band_only();
                        if launch_top_pill_only {
                            // Top status-bar / Dynamic Island launch pill fading out: wait for
                            // `PixelQuiet` rather than settling mid-fade via `SteadyAnimation`.
                            self.reset_animation_state();
                        } else {
                            self.non_matching_gated_pairs =
                                self.non_matching_gated_pairs.saturating_add(1);
                            if dirty.count_ones() > MAX_LOCALIZED_ANIM_CELLS {
                                self.reset_animation_state();
                            } else {
                                match self.anim_envelope {
                                    None => {
                                        self.anim_envelope = Some(dirty);
                                        self.anim_stable_since = Some(at);
                                        self.anim_contained_intervals = 0;
                                    }
                                    Some(env) if dirty.is_subset_of(env) => {
                                        self.anim_contained_intervals =
                                            self.anim_contained_intervals.saturating_add(1);
                                        if self.try_finish_steady_animation(at) {
                                            settled = true;
                                        }
                                    }
                                    Some(env) => {
                                        let expanded = env.union(dirty);
                                        if expanded.count_ones() <= MAX_LOCALIZED_ANIM_CELLS {
                                            self.anim_envelope = Some(expanded);
                                            self.anim_stable_since = Some(at);
                                            self.anim_contained_intervals = 0;
                                            self.steady_anim_pending_ax_check = false;
                                            self.ax_verified_no_loading_for_anim = false;
                                        } else {
                                            self.reset_animation_state();
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                None => {
                    // Resolution or decode change mid-settle (e.g. Duo fold/unfold): restart all
                    // stability windows and the post-transition floor for the new geometry.
                    self.reset_all_stability();
                    self.first_gated_at = Some(at);
                }
            }
        } else {
            self.pixel_stable_since = None;
            self.reset_animation_state();
        }

        self.update_frame(decoded, at, true);
        settled
    }

    /// Returns `true` when the caller should run an AX layout probe (only on animated screens
    /// after the post-transition floor, with circuit-breaker/backoff and remaining-budget checks).
    pub(super) fn needs_layout_probe(&self, at: Instant, remaining_budget: Duration) -> bool {
        if self.settled_mode.is_some()
            || !self.ax_probing_enabled()
            || !self.content_drawn
            || self.non_matching_gated_pairs == 0
        {
            return false;
        }
        if !self.prev.as_ref().is_some_and(|(_, _, gated)| *gated) {
            return false;
        }
        if !self
            .first_gated_at
            .is_some_and(|t| at.duration_since(t) >= self.animated_floor())
        {
            return false;
        }
        if self.ax_backoff_until.is_some_and(|until| at < until) {
            return false;
        }
        if remaining_budget < Duration::from_millis(MIN_AX_PROBE_BUDGET_MS) {
            return false;
        }
        if self.steady_anim_pending_ax_check {
            return self.ax_last_probed_at.is_none_or(|last| {
                at.duration_since(last) >= Duration::from_millis(SETTLE_POLL_MS)
            });
        }
        let layout_quiet = self.layout_quiet();
        match &self.ax_anchor {
            Some((_, anchor_at)) => at.duration_since(*anchor_at) >= layout_quiet,
            None => {
                if remaining_budget < layout_quiet {
                    return false;
                }
                self.ax_last_probed_at.is_none_or(|last| {
                    at.duration_since(last) >= Duration::from_millis(SETTLE_POLL_MS)
                })
            }
        }
    }

    /// Feed a probed AX outcome; handles timeout circuit-breaker, error backoff, loading-indicator
    /// rejection, pending `SteadyAnimation` verification, and `LayoutStable` convergence.
    pub(super) fn push_layout_probe(&mut self, outcome: AxProbeOutcome, at: Instant) -> bool {
        if self.policy != SettlePolicy::AllowAnimatedFallback {
            return false;
        }
        self.ax_last_probed_at = Some(at);
        match outcome {
            AxProbeOutcome::TimedOut => {
                self.ax_disabled = true;
                self.ax_anchor = None;
                self.steady_anim_pending_ax_check = false;
                false
            }
            AxProbeOutcome::Error => {
                self.ax_backoff_until =
                    Some(at + Duration::from_millis(AX_PROBE_ERROR_COOLDOWN_MS));
                self.ax_anchor = None;
                self.steady_anim_pending_ax_check = false;
                false
            }
            AxProbeOutcome::NotReady {
                has_loading_indicator,
            } => {
                self.ax_anchor = None;
                if has_loading_indicator {
                    self.reset_animation_state();
                } else {
                    self.steady_anim_pending_ax_check = false;
                }
                false
            }
            AxProbeOutcome::Signature(cur_sig) => {
                self.ax_backoff_until = None;
                if self.steady_anim_pending_ax_check {
                    if self
                        .ax_anchor
                        .as_ref()
                        .is_some_and(|(prev_sig, _)| *prev_sig != cur_sig)
                    {
                        self.reset_animation_state();
                        self.ax_anchor = Some((cur_sig, at));
                        return false;
                    }
                    self.ax_verified_no_loading_for_anim = true;
                    self.steady_anim_pending_ax_check = false;
                    self.settled_mode = Some(ScreenSettleMode::SteadyAnimation);
                    return true;
                }
                let layout_quiet = self.layout_quiet();
                match &self.ax_anchor {
                    Some((prev_sig, anchor_at)) if *prev_sig == cur_sig => {
                        if at.duration_since(*anchor_at) >= layout_quiet {
                            self.settled_mode = Some(ScreenSettleMode::LayoutStable);
                            return true;
                        }
                        false
                    }
                    Some(_) => {
                        // Control hierarchy moved (navigation, sheet, scroll): reset localized
                        // pixel stability as well so we wait for the new layout to settle cleanly.
                        self.reset_animation_state();
                        self.ax_anchor = Some((cur_sig, at));
                        false
                    }
                    None => {
                        self.ax_anchor = Some((cur_sig, at));
                        false
                    }
                }
            }
        }
    }

    /// Reset all frame-to-frame comparison baselines when falling back mid-settle from
    /// `CaptureSource::NativeSurface` to `CaptureSource::SimctlPng`, ensuring we never diff a
    /// raw `IOSurface` frame against a `simctl` PNG frame.
    pub(super) fn reset_for_source_switch(&mut self) {
        self.first = None;
        self.prev = None;
        self.first_gated_at = None;
        self.reset_all_stability();
    }

    pub(super) fn finish(mut self, t0: Instant, settled: bool) -> Result<ScreenSettle> {
        // Release `self.first` before unwrapping `self.prev` so we never clone when both point to
        // the same frame, and fail closed if final PNG encoding fails (never emit 0-byte PNGs).
        self.first = None;
        let content_drawn = self.drawn(self.prev.as_ref().is_some_and(|(f, _, _)| f.near_uniform));
        let png = match self.prev {
            Some((arc, _, _)) => match Arc::try_unwrap(arc) {
                Ok(d) => d.into_png()?,
                Err(a) => a.to_png_bytes()?,
            },
            None => bail!("screen settle finished without any captured frame"),
        };
        let settle_mode = if settled {
            self.settled_mode.unwrap_or(ScreenSettleMode::PixelQuiet)
        } else {
            ScreenSettleMode::TimedOut
        };
        Ok(ScreenSettle {
            png,
            waited_ms: t0.elapsed().as_millis() as u64,
            settled,
            content_drawn,
            settle_mode,
        })
    }

    /// Like [`Self::finish`] with a final PNG captured after the loop; with an
    /// [`SettleGate::AppContent`] gate that PNG must itself not be blank.
    pub(super) fn finish_with_final_png(
        self,
        t0: Instant,
        settled: bool,
        final_png: Vec<u8>,
    ) -> Result<ScreenSettle> {
        if final_png.is_empty() {
            bail!("final settled PNG capture is empty");
        }
        let settle_mode = if settled {
            self.settled_mode.unwrap_or(ScreenSettleMode::PixelQuiet)
        } else {
            ScreenSettleMode::TimedOut
        };
        let content_drawn = self.drawn(
            matches!(self.gate, SettleGate::AppContent { .. }) && is_near_uniform_frame(&final_png),
        );
        Ok(ScreenSettle {
            png: final_png,
            waited_ms: t0.elapsed().as_millis() as u64,
            settled,
            content_drawn,
            settle_mode,
        })
    }

    /// `content_drawn` for the frame that is returned: some frame passed the gate (the app drew
    /// over its launch screen and the screen before it) and the returned frame, whose pixels the
    /// caller writes out, is not blank itself.
    fn drawn(&self, returned_near_uniform: bool) -> bool {
        self.content_drawn && !returned_near_uniform
    }

    fn take_last_frame(mut self) -> Option<Arc<DecodedFrame>> {
        self.first = None;
        self.prev.map(|(arc, _, _)| arc)
    }
}

pub(super) fn compute_poll_sleep(
    capture_elapsed: Duration,
    remaining_budget: Duration,
) -> Duration {
    let target = Duration::from_millis(SETTLE_POLL_MS);
    let min_gap = Duration::from_millis(MIN_POLL_SLEEP_MS);
    let desired = target.saturating_sub(capture_elapsed / 2).max(min_gap);
    desired.min(remaining_budget)
}

/// Poll `simctl io screenshot` until consecutive frames that pass `gate` stay within 0.05% of
/// each other for `quiet_ms`, converge via localized steady animation or stable AX control
/// layout, or `max_wait_ms` passes.
pub fn wait_for_screen_settle(
    udid: &str,
    display: Option<SimDisplayTarget>,
    quiet_ms: u64,
    max_wait_ms: u64,
    gate: SettleGate,
) -> Result<ScreenSettle> {
    wait_for_screen_settle_with_policy(
        udid,
        display,
        quiet_ms,
        max_wait_ms,
        gate,
        None,
        SettlePolicy::AllowAnimatedFallback,
    )
}

/// Like [`wait_for_screen_settle`], optionally seeding the `differ_from_first` reference frame
/// with a pre-launch capture so frames captured after UI readiness waits still qualify even when
/// the app has already drawn its first screen.
pub fn wait_for_screen_settle_with_reference(
    udid: &str,
    display: Option<SimDisplayTarget>,
    quiet_ms: u64,
    max_wait_ms: u64,
    gate: SettleGate,
    initial_reference: Option<Vec<u8>>,
) -> Result<ScreenSettle> {
    wait_for_screen_settle_with_policy(
        udid,
        display,
        quiet_ms,
        max_wait_ms,
        gate,
        initial_reference,
        SettlePolicy::AllowAnimatedFallback,
    )
}

/// Like [`wait_for_screen_settle_with_reference`], with an explicit [`SettlePolicy`].
pub fn wait_for_screen_settle_with_policy(
    udid: &str,
    display: Option<SimDisplayTarget>,
    quiet_ms: u64,
    max_wait_ms: u64,
    gate: SettleGate,
    initial_reference: Option<Vec<u8>>,
    policy: SettlePolicy,
) -> Result<ScreenSettle> {
    let check_uniform = matches!(gate, SettleGate::AppContent { .. });
    // An externally supplied PNG reference came from `simctl` (Dynamic Island suppressed, sRGB).
    // Keep polling on `SimctlPng` in that case so we never diff a native IOSurface frame against
    // an external `simctl` PNG reference.
    let seeded = initial_reference.map(|png| {
        (
            Arc::new(DecodedFrame::from_png(png, check_uniform)),
            CaptureSource::SimctlPng,
        )
    });
    let (res, _) = wait_for_screen_settle_internal(
        udid,
        display,
        quiet_ms,
        max_wait_ms,
        gate,
        seeded,
        policy,
        true,
    )?;
    Ok(res)
}

pub(super) type SourcedFrame = (Arc<DecodedFrame>, CaptureSource);

/// Internal settle driver shared by public `wait_for_screen_settle*` APIs and
/// `capture_sim_screenshot` (which reuses the same-source `DecodedFrame` from its pre-launch
/// Home settle so `--launch` runs 100% of intermediate settle polls on native `IOSurface` without
/// ever mixing sources).
///
/// When `need_final_simctl_png` is `true` and the loop settled via `CaptureSource::NativeSurface`,
/// takes ONE final output PNG via direct `simctl` so the returned PNG has 0.00% bit-exact Apple
/// parity (Dynamic Island suppressed, sRGB-converted, exact Duo `primary-1` rotation).
#[allow(clippy::too_many_arguments)]
pub(super) fn wait_for_screen_settle_internal(
    udid: &str,
    display: Option<SimDisplayTarget>,
    quiet_ms: u64,
    max_wait_ms: u64,
    gate: SettleGate,
    seeded_reference: Option<SourcedFrame>,
    policy: SettlePolicy,
    need_final_simctl_png: bool,
) -> Result<(ScreenSettle, Option<SourcedFrame>)> {
    let t0 = Instant::now();
    let deadline = Duration::from_millis(max_wait_ms.max(150));
    let ax_layout_allowed = ax_layout_allowed_for_target(udid, display, policy);
    let axe_for_layout = if ax_layout_allowed {
        crate::tree::discover_axe_binary()
    } else {
        None
    };
    let ax_layout_enabled =
        ax_layout_allowed && (crate::tree::native_sim_ax_available() || axe_for_layout.is_some());

    let (seeded_frame, mut active_source) = match seeded_reference {
        Some((frame, src)) => (Some(frame), src),
        None => (None, CaptureSource::NativeSurface),
    };

    let mut tracker = SettleTracker::with_policy(
        gate,
        Duration::from_millis(quiet_ms.max(1)),
        None,
        policy,
        ax_layout_enabled,
    );
    if matches!(
        gate,
        SettleGate::AppContent {
            differ_from_first: true
        }
    ) {
        tracker.first = seeded_frame;
    }

    let check_uniform = matches!(gate, SettleGate::AppContent { .. });

    // Capture first frame, locking `active_source` cleanly if native is unavailable at startup.
    let mut cap_t0 = Instant::now();
    let first_frame =
        match capture_settle_frame_from_source(udid, display, check_uniform, active_source) {
            Ok(f) => f,
            Err(_) if active_source == CaptureSource::NativeSurface => {
                active_source = CaptureSource::SimctlPng;
                tracker.reset_for_source_switch();
                capture_settle_frame_from_source(
                    udid,
                    display,
                    check_uniform,
                    CaptureSource::SimctlPng,
                )?
            }
            Err(e) => return Err(e),
        };
    let mut last_cap_elapsed = cap_t0.elapsed();
    tracker.push_decoded(first_frame, Instant::now());

    let mut settled = false;
    while t0.elapsed() < deadline {
        let remaining = deadline.saturating_sub(t0.elapsed());
        let pause = compute_poll_sleep(last_cap_elapsed, remaining);
        if !pause.is_zero() {
            thread::sleep(pause);
        }
        if t0.elapsed() >= deadline {
            break;
        }
        cap_t0 = Instant::now();
        let cur =
            match capture_settle_frame_from_source(udid, display, check_uniform, active_source) {
                Ok(f) => f,
                Err(_) if active_source == CaptureSource::NativeSurface => {
                    // Native failed mid-loop (e.g. orientation change or reboot): switch cleanly to
                    // `SimctlPng` and reset baselines so we never diff native vs `simctl` frames.
                    active_source = CaptureSource::SimctlPng;
                    tracker.reset_for_source_switch();
                    capture_settle_frame_from_source(
                        udid,
                        display,
                        check_uniform,
                        CaptureSource::SimctlPng,
                    )?
                }
                Err(e) => return Err(e),
            };
        last_cap_elapsed = cap_t0.elapsed();
        let now = Instant::now();
        if tracker.push_decoded(cur, now) {
            settled = true;
            break;
        }
        if ax_layout_enabled {
            let probe_budget = deadline.saturating_sub(t0.elapsed());
            if tracker.needs_layout_probe(now, probe_budget) {
                let outcome = probe_ax_layout_signature(
                    axe_for_layout.as_deref(),
                    udid,
                    display,
                    gate,
                    probe_budget,
                );
                last_cap_elapsed = cap_t0.elapsed();
                if tracker.push_layout_probe(outcome, Instant::now()) {
                    settled = true;
                    break;
                }
            }
        }
    }

    if !need_final_simctl_png {
        let waited_ms = t0.elapsed().as_millis() as u64;
        let content_drawn = tracker.drawn(
            tracker
                .prev
                .as_ref()
                .is_some_and(|(f, _, _)| f.near_uniform),
        );
        let settle_mode = if settled {
            tracker.settled_mode.unwrap_or(ScreenSettleMode::PixelQuiet)
        } else {
            ScreenSettleMode::TimedOut
        };
        let last_frame = tracker.take_last_frame().map(|f| (f, active_source));
        return Ok((
            ScreenSettle {
                png: Vec::new(),
                waited_ms,
                settled,
                content_drawn,
                settle_mode,
            },
            last_frame,
        ));
    }

    let final_report = if active_source == CaptureSource::NativeSurface {
        match capture_simctl_image_bytes(udid, display, "png") {
            Ok(final_png) => tracker.finish_with_final_png(t0, settled, final_png)?,
            Err(_) => tracker.finish(t0, settled)?,
        }
    } else {
        tracker.finish(t0, settled)?
    };
    Ok((final_report, None))
}

/// Poll until the screen differs from `baseline` (PNG); returns the wait in ms, or `None` when
/// `max_wait_ms` passes with no visible change.
/// Uses direct `simctl` (`SimctlPng`, same source as `capture_screenshot_png_bytes`) so Dynamic
/// Island suppression and colorspace always match `baseline` with zero false triggers.
pub fn wait_for_screen_change(
    udid: &str,
    display: Option<SimDisplayTarget>,
    baseline: &[u8],
    max_wait_ms: u64,
) -> Result<Option<u64>> {
    let t0 = Instant::now();
    let deadline = Duration::from_millis(max_wait_ms.max(150));
    let base_decoded = DecodedFrame::from_png(baseline.to_vec(), false);
    loop {
        let cap_t0 = Instant::now();
        let cur_decoded =
            capture_settle_frame_from_source(udid, display, false, CaptureSource::SimctlPng)?;
        let cap_elapsed = cap_t0.elapsed();
        if !base_decoded.matches(&cur_decoded) {
            return Ok(Some(t0.elapsed().as_millis() as u64));
        }
        let elapsed = t0.elapsed();
        if elapsed >= deadline {
            return Ok(None);
        }
        let pause = compute_poll_sleep(cap_elapsed, deadline.saturating_sub(elapsed));
        if !pause.is_zero() {
            thread::sleep(pause);
        }
    }
}

/// Wait for the screen to settle after a UI action. Swipes get a longer quiet window and strict
/// pixel-quiet policy so decelerating scroll views and carousels finish before the next action.
pub fn settle_after_action(
    udid: &str,
    display: Option<SimDisplayTarget>,
    is_swipe: bool,
    max_wait_ms: u64,
) -> Result<ScreenSettle> {
    if is_swipe {
        wait_for_screen_settle_with_policy(
            udid,
            display,
            SWIPE_SETTLE_QUIET_MS,
            max_wait_ms.max(SWIPE_SETTLE_MAX_WAIT_MS),
            SettleGate::AnyFrame,
            None,
            SettlePolicy::StrictPixelQuiet,
        )
    } else {
        wait_for_screen_settle(
            udid,
            display,
            ACTION_SETTLE_QUIET_MS,
            max_wait_ms,
            SettleGate::AnyFrame,
        )
    }
}

/// Poll the framebuffer until two consecutive frames at least 120ms apart differ by `<= 0.05%`
/// pixels; returns the last frame and the wait in ms (also when the timeout ran out).
pub fn wait_until_screen_settles(udid: &str, timeout_ms: u64) -> Result<(Vec<u8>, u128)> {
    let s = wait_for_screen_settle(
        udid,
        None,
        ACTION_SETTLE_QUIET_MS,
        timeout_ms,
        SettleGate::AnyFrame,
    )?;
    Ok((s.png, u128::from(s.waited_ms)))
}
