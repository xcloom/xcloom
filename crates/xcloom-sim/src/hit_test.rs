//! Accessibility hit tests at UI points, on the primary display or any other display.
//!
//! The translator's `objectAtPoint:displayId:` takes a different point space per display. On the
//! primary display it is the UI point space the tree reports (display id `0`). On the iPhone Duo
//! inner display (`primary-1`, iOS 27.3) it is display id `3` (the display's `screenID` in
//! `capabilities.plist`) with the point in the panel's native, unrotated point space: the centre
//! of a button the tree places at UI `(433.6, 93.5)` (landscape, 951x669 pt) is hit at native
//! `(93.5, 517.4)` (portrait, 669x951 pt), and the returned frame is again in UI points. Every
//! other display id and point space returned nil there. The primary display in a rotated
//! interface takes native panel points too: on an iOS 27.3 iPhone 18 Pro in landscape, UI points
//! returned nil and native points return the element. The UI-to-native mapping is the same one
//! touches use ([`crate::display::live::LiveTransform::to_digitizer`]), so a display whose
//! transform is not trusted gets no hit tests.

use crate::ax;
use crate::display::live::LiveTransform;
use crate::display::SimDisplayTarget;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Per-hit-test timeout of the native translator.
const HIT_TEST_TIMEOUT_MS: u64 = 2_500;

enum Space {
    /// UI points on translator display `0`.
    Primary,
    /// The primary display in a rotated interface: native panel points on translator display
    /// `0`, falling back to the display's `screenID`.
    PrimaryRotated { live: Box<LiveTransform> },
    /// Native panel points on translator display `screen_id`.
    Native { live: Box<LiveTransform> },
    /// No hit test is possible on this display.
    Unavailable(String),
}

/// Runs hit tests at UI points of one display of one simulator.
pub struct HitTester {
    udid: String,
    space: Space,
    /// `axe` binary used when the native translator fails (primary display only).
    axe: Option<PathBuf>,
}

impl HitTester {
    /// A hit tester for `display` on `udid`. `axe` is the binary that produced the tree, if any.
    pub fn for_display(udid: &str, display: Option<SimDisplayTarget>, axe: Option<&Path>) -> Self {
        let space = if !crate::display::target::is_non_primary(display) {
            match crate::display::live::live_transform(udid, display) {
                Ok(live)
                    if live.calibration.is_trusted()
                        && live.calibration.rotation() != Some(crate::display::QuarterTurn::R0) =>
                {
                    Space::PrimaryRotated {
                        live: Box::new(live),
                    }
                }
                _ => Space::Primary,
            }
        } else {
            match crate::display::live::live_transform(udid, display) {
                Ok(live) if live.calibration.is_trusted() => Space::Native {
                    live: Box::new(live),
                },
                Ok(live) => Space::Unavailable(format!(
                    "the transform of display {} is not verified: {}",
                    live.device_name,
                    live.untrusted_reason()
                )),
                Err(e) => Space::Unavailable(format!("{e:#}")),
            }
        };
        let axe = match space {
            Space::Primary => axe
                .map(Path::to_path_buf)
                .or_else(crate::tree::discover_axe_binary),
            _ => None,
        };
        Self {
            udid: udid.to_string(),
            space,
            axe,
        }
    }

    /// Why no hit test can run, when none can.
    pub fn unavailable_reason(&self) -> Option<&str> {
        match &self.space {
            Space::Unavailable(r) => Some(r),
            _ => None,
        }
    }

    /// The accessibility element at UI point `(x, y)`.
    pub fn hit(&self, x: f64, y: f64) -> Result<Value> {
        match &self.space {
            Space::Unavailable(reason) => bail!("no hit test on this display: {reason}"),
            Space::Primary => {
                let native = ax::hit_test_point_json(&self.udid, x, y, 0, HIT_TEST_TIMEOUT_MS);
                match (&native, &self.axe) {
                    (Ok(_), _) | (Err(_), None) => native,
                    (Err(_), Some(axe)) => axe_hit_test(axe, &self.udid, x, y),
                }
            }
            Space::PrimaryRotated { live } => {
                let (u, v) = live.to_digitizer(x, y)?;
                let (w, h) = live.transform.spec.native_pt();
                ax::hit_test_point_json(&self.udid, u * w, v * h, 0, HIT_TEST_TIMEOUT_MS).or_else(
                    |_| {
                        ax::hit_test_point_json(
                            &self.udid,
                            u * w,
                            v * h,
                            live.transform.spec.screen_id,
                            HIT_TEST_TIMEOUT_MS,
                        )
                    },
                )
            }
            Space::Native { live } => {
                let (u, v) = live.to_digitizer(x, y)?;
                let (w, h) = live.transform.spec.native_pt();
                ax::hit_test_point_json(
                    &self.udid,
                    u * w,
                    v * h,
                    live.transform.spec.screen_id,
                    HIT_TEST_TIMEOUT_MS,
                )
            }
        }
    }
}

/// The accessibility element at `(x, y)` (`axe describe-ui --point`).
fn axe_hit_test(axe: &Path, udid: &str, x: f64, y: f64) -> Result<Value> {
    let out = Command::new(axe)
        .args([
            "describe-ui",
            "--udid",
            udid,
            "--point",
            &format!("{x:.1},{y:.1}"),
        ])
        .output()
        .with_context(|| format!("running {}", axe.display()))?;
    if !out.status.success() {
        bail!(
            "axe describe-ui --point failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    serde_json::from_slice(&out.stdout).context("parsing axe hit-test JSON")
}
