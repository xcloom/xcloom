//! UI points to digitizer coordinates, for any display in any interface orientation.
//!
//! Three frames:
//! - N: framebuffer coordinates normalized to `0..=1`, origin at the panel's top-left in its
//!   native orientation (what the `dtuhidd` digitizer reads).
//! - U: UI points as accessibility reports them, size `(Wu, Hu)`.
//! - S: screenshot pixels (`ShotFrame::Interface` or `ShotFrame::Native`).
//!
//! `rotation` is the turn from U to N. CoreSimulator reports each display's interface
//! orientation in `simctl io <udid> enumerate` (`UI Orientation: Landscape Left`), and the panel
//! framebuffers are aligned with the device's portrait frame, so the turn is the interface
//! orientation: Portrait 0, Landscape Right 90, Portrait Upside Down 180, Landscape Left 270.
//! With `a = x / Wu`, `b = y / Hu`:
//!
//! | turn | `(Wu, Hu)`       | U to N                    |
//! |------|------------------|---------------------------|
//! | 0    | `(Wn/s, Hn/s)`   | `(u, v) = (a, b)`         |
//! | 90   | `(Hn/s, Wn/s)`   | `(u, v) = (1 − b, a)`     |
//! | 180  | `(Wn/s, Hn/s)`   | `(u, v) = (1 − a, 1 − b)` |
//! | 270  | `(Hn/s, Wn/s)`   | `(u, v) = (b, 1 − a)`     |
//!
//! Whether a runtime's digitizer follows this table is measured, not assumed: see
//! `display::calibration`.

use super::spec::DisplaySpec;
use serde::{Deserialize, Serialize};

/// A rotation by a multiple of 90 degrees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum QuarterTurn {
    #[serde(rename = "0")]
    R0,
    #[serde(rename = "90")]
    R90,
    #[serde(rename = "180")]
    R180,
    #[serde(rename = "270")]
    R270,
}

impl QuarterTurn {
    pub const ALL: [Self; 4] = [Self::R0, Self::R90, Self::R180, Self::R270];

    pub fn from_degrees(deg: i64) -> Option<Self> {
        match deg.rem_euclid(360) {
            0 => Some(Self::R0),
            90 => Some(Self::R90),
            180 => Some(Self::R180),
            270 => Some(Self::R270),
            _ => None,
        }
    }

    pub fn degrees(self) -> u16 {
        match self {
            Self::R0 => 0,
            Self::R90 => 90,
            Self::R180 => 180,
            Self::R270 => 270,
        }
    }

    pub fn compose(self, other: Self) -> Self {
        Self::from_degrees(i64::from(self.degrees()) + i64::from(other.degrees()))
            .unwrap_or(Self::R0)
    }

    pub fn inverse(self) -> Self {
        Self::from_degrees(360 - i64::from(self.degrees())).unwrap_or(Self::R0)
    }

    pub fn swaps_axes(self) -> bool {
        matches!(self, Self::R90 | Self::R270)
    }
}

/// Interface orientation of one display, as `simctl io enumerate` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UiOrientation {
    Portrait,
    PortraitUpsideDown,
    LandscapeLeft,
    LandscapeRight,
}

impl UiOrientation {
    pub fn parse(raw: &str) -> Option<Self> {
        let low: String = raw
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        match low.as_str() {
            "portrait" => Some(Self::Portrait),
            "portraitupsidedown" | "upsidedown" => Some(Self::PortraitUpsideDown),
            "landscapeleft" => Some(Self::LandscapeLeft),
            "landscaperight" => Some(Self::LandscapeRight),
            _ => None,
        }
    }

    /// Turn from interface points to the device's portrait frame.
    pub fn turn(self) -> QuarterTurn {
        match self {
            Self::Portrait => QuarterTurn::R0,
            Self::LandscapeRight => QuarterTurn::R90,
            Self::PortraitUpsideDown => QuarterTurn::R180,
            Self::LandscapeLeft => QuarterTurn::R270,
        }
    }

    /// The `devicectl device orientation set` value that shows this interface orientation.
    /// Device and interface orientations are named the opposite way round in landscape:
    /// turning the device to landscape-left shows the interface in landscape-right (measured on
    /// iOS 27.3, and `UIInterfaceOrientationLandscapeLeft == UIDeviceOrientationLandscapeRight`).
    pub fn device_orientation(self) -> crate::posture::SimOrientation {
        use crate::posture::SimOrientation as O;
        match self {
            Self::Portrait => O::Portrait,
            Self::PortraitUpsideDown => O::PortraitUpsideDown,
            Self::LandscapeLeft => O::LandscapeRight,
            Self::LandscapeRight => O::LandscapeLeft,
        }
    }

    /// The interface orientation a `devicectl` device orientation shows (`None` for face up and
    /// face down, which leave it unchanged).
    pub fn from_device_orientation(o: crate::posture::SimOrientation) -> Option<Self> {
        use crate::posture::SimOrientation as O;
        match o {
            O::Portrait => Some(Self::Portrait),
            O::PortraitUpsideDown => Some(Self::PortraitUpsideDown),
            O::LandscapeRight => Some(Self::LandscapeLeft),
            O::LandscapeLeft => Some(Self::LandscapeRight),
            O::FaceUp | O::FaceDown => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Portrait => "portrait",
            Self::PortraitUpsideDown => "portrait-upside-down",
            Self::LandscapeLeft => "landscape-left",
            Self::LandscapeRight => "landscape-right",
        }
    }
}

/// One display block of `xcrun simctl io <udid> enumerate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumeratedDisplay {
    pub screen_id: Option<u32>,
    pub device_name: String,
    pub pixel_size: Option<(u32, u32)>,
    pub ui_orientation: Option<UiOrientation>,
}

/// Parse every display block of `simctl io enumerate` output. A block starts at its
/// `Screen ID:` or `Device Name:` line, whichever comes first after the previous block.
pub fn parse_enumerate(text: &str) -> Vec<EnumeratedDisplay> {
    let mut out: Vec<EnumeratedDisplay> = Vec::new();
    let mut cur: Option<EnumeratedDisplay> = None;
    let mut pending_id: Option<u32> = None;
    for line in text.lines().map(str::trim) {
        if line.starts_with('(') && line.ends_with(':') {
            out.extend(cur.take());
            pending_id = None;
        } else if let Some(v) = line.strip_prefix("Screen ID:") {
            let id = v.trim().parse().ok();
            match cur.as_mut() {
                Some(c) if c.screen_id.is_none() => c.screen_id = id,
                _ => pending_id = id,
            }
        } else if let Some(v) = line.strip_prefix("Device Name:") {
            out.extend(cur.take());
            cur = Some(EnumeratedDisplay {
                screen_id: pending_id.take(),
                device_name: canonical_device_name(v.trim()),
                pixel_size: None,
                ui_orientation: None,
            });
        } else if let Some(v) = line.strip_prefix("Pixel Size:") {
            if let Some(c) = cur.as_mut() {
                c.pixel_size = parse_size_pair(v);
            }
        } else if let Some(v) = line.strip_prefix("UI Orientation:")
            && let Some(c) = cur.as_mut()
        {
            c.ui_orientation = UiOrientation::parse(v);
        }
    }
    out.extend(cur);
    out
}

/// Display name as `capabilities.plist` spells it. iOS 26 runtimes list the main screen as
/// `PurpleMain` in `simctl io enumerate`; capabilities and iOS 27 call it `primary`.
fn canonical_device_name(raw: &str) -> String {
    if raw.eq_ignore_ascii_case("PurpleMain") {
        "primary".to_string()
    } else {
        raw.to_string()
    }
}

fn parse_size_pair(raw: &str) -> Option<(u32, u32)> {
    let inner = raw.trim().trim_start_matches('{').trim_end_matches('}');
    let (w, h) = inner.split_once(',')?;
    let w: f64 = w.trim().parse().ok()?;
    let h: f64 = h.trim().parse().ok()?;
    if w <= 0.0 || h <= 0.0 {
        return None;
    }
    Some((w.round() as u32, h.round() as u32))
}

/// Which frame a screenshot backend returns pixels in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShotFrame {
    Interface,
    Native,
}

/// Geometry of one display in one interface orientation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisplayTransform {
    pub spec: DisplaySpec,
    /// Turn from UI points to the native framebuffer.
    pub rotation: QuarterTurn,
    /// `true` when `rotation` came from the device's reported interface orientation, `false`
    /// when it fell back to the panel's natural orientation (`nativeRotation`).
    pub orientation_observed: bool,
}

impl DisplayTransform {
    /// Transform for `spec` in the reported orientation, or in the panel's natural orientation
    /// when the device did not report one.
    pub fn new(spec: DisplaySpec, orientation: Option<UiOrientation>) -> Self {
        let (rotation, observed) = match orientation {
            Some(o) => (o.turn(), true),
            None => (spec.native_rotation, false),
        };
        Self {
            spec,
            rotation,
            orientation_observed: observed,
        }
    }

    /// UI size in points.
    pub fn ui_size_pt(&self) -> (f64, f64) {
        let (w, h) = self.spec.native_pt();
        if self.rotation.swaps_axes() {
            (h, w)
        } else {
            (w, h)
        }
    }

    /// UI point to normalized native framebuffer coordinates, clamped to the panel.
    pub fn ui_to_native_norm(&self, x_pt: f64, y_pt: f64) -> (f64, f64) {
        let (wu, hu) = self.ui_size_pt();
        let a = (x_pt / wu.max(1.0)).clamp(0.0, 1.0);
        let b = (y_pt / hu.max(1.0)).clamp(0.0, 1.0);
        rotate_norm(a, b, self.rotation)
    }

    /// Normalized native framebuffer coordinates back to a UI point.
    pub fn native_norm_to_ui(&self, u: f64, v: f64) -> (f64, f64) {
        let (wu, hu) = self.ui_size_pt();
        let (a, b) = rotate_norm(u, v, self.rotation.inverse());
        (a * wu, b * hu)
    }

    /// UI point to screenshot pixels.
    pub fn ui_to_shot_px(&self, x_pt: f64, y_pt: f64, shot: ShotFrame) -> (f64, f64) {
        match shot {
            ShotFrame::Interface => (x_pt * self.spec.scale, y_pt * self.spec.scale),
            ShotFrame::Native => {
                let (u, v) = self.ui_to_native_norm(x_pt, y_pt);
                (
                    u * f64::from(self.spec.native_px.0),
                    v * f64::from(self.spec.native_px.1),
                )
            }
        }
    }

    /// Screenshot pixels to a UI point.
    pub fn shot_px_to_ui(&self, px: f64, py: f64, shot: ShotFrame) -> (f64, f64) {
        let s = if self.spec.scale > 0.0 {
            self.spec.scale
        } else {
            1.0
        };
        match shot {
            ShotFrame::Interface => (px / s, py / s),
            ShotFrame::Native => self.native_norm_to_ui(
                px / f64::from(self.spec.native_px.0.max(1)),
                py / f64::from(self.spec.native_px.1.max(1)),
            ),
        }
    }
}

/// Rotate normalized `(a, b)` by `turn` inside the unit square (the table in the module docs).
pub fn rotate_norm(a: f64, b: f64, turn: QuarterTurn) -> (f64, f64) {
    match turn {
        QuarterTurn::R0 => (a, b),
        QuarterTurn::R90 => (1.0 - b, a),
        QuarterTurn::R180 => (1.0 - a, 1.0 - b),
        QuarterTurn::R270 => (b, 1.0 - a),
    }
}
