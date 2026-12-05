//! Non-macOS stub for [`NativeHidPool`].

use super::{BootTokenQuery, HidGestureError};
use crate::display::SimDisplayTarget;
use crate::session::BootedSimInfo;
use crate::udid::SimUdid;
use anyhow::{bail, Result};

#[derive(Default)]
pub struct NativeHidPool;

impl NativeHidPool {
    pub fn new() -> Self {
        Self
    }

    pub fn is_available() -> bool {
        false
    }

    pub fn resolve_booted_device(&self, _udid_or_booted: &str) -> Result<BootedSimInfo> {
        bail!("native CoreSimulator HID requires macOS")
    }

    pub fn query_boot_token(&self, _udid: &SimUdid) -> BootTokenQuery {
        BootTokenQuery::Unavailable("native CoreSimulator HID requires macOS".to_string())
    }

    pub fn invalidate(&self, _udid: &SimUdid) {}

    pub fn invalidate_if_stale(&self, _udid: &SimUdid) -> bool {
        false
    }

    pub fn clear_all(&self) {}

    pub fn warm_count(&self) -> usize {
        0
    }

    pub fn reconnect_count(&self) -> u64 {
        0
    }

    pub fn tap(&self, udid: &SimUdid, x_pt: f64, y_pt: f64, dwell_ms: u64) -> Result<String> {
        self.tap_on_display(udid, x_pt, y_pt, dwell_ms, None)
    }

    pub fn tap_on_display(
        &self,
        _udid: &SimUdid,
        _x_pt: f64,
        _y_pt: f64,
        _dwell_ms: u64,
        _display: Option<SimDisplayTarget>,
    ) -> Result<String> {
        Err(
            HidGestureError::pre_delivery("platform", "native CoreSimulator HID requires macOS")
                .into(),
        )
    }

    pub fn drag(
        &self,
        udid: &SimUdid,
        waypoints: &[(f64, f64)],
        duration_ms: u64,
    ) -> Result<String> {
        self.drag_on_display(udid, waypoints, duration_ms, None)
    }

    pub fn drag_on_display(
        &self,
        udid: &SimUdid,
        waypoints: &[(f64, f64)],
        duration_ms: u64,
        display: Option<SimDisplayTarget>,
    ) -> Result<String> {
        self.drag_on_display_with_steps(udid, waypoints, duration_ms, None, display)
    }

    pub fn drag_on_display_with_steps(
        &self,
        _udid: &SimUdid,
        _waypoints: &[(f64, f64)],
        _duration_ms: u64,
        _steps: Option<usize>,
        _display: Option<SimDisplayTarget>,
    ) -> Result<String> {
        Err(
            HidGestureError::pre_delivery("platform", "native CoreSimulator HID requires macOS")
                .into(),
        )
    }

    pub fn touch_phase(&self, udid: &SimUdid, x_pt: f64, y_pt: f64, phase: &str) -> Result<String> {
        self.touch_phase_on_display(udid, x_pt, y_pt, phase, None)
    }

    pub fn touch_phase_on_display(
        &self,
        _udid: &SimUdid,
        _x_pt: f64,
        _y_pt: f64,
        _phase: &str,
        _display: Option<SimDisplayTarget>,
    ) -> Result<String> {
        Err(
            HidGestureError::pre_delivery("platform", "native CoreSimulator HID requires macOS")
                .into(),
        )
    }

    pub fn press_key(&self, _udid: &SimUdid, _keycode: u8) -> Result<String> {
        Err(
            HidGestureError::pre_delivery("platform", "native CoreSimulator HID requires macOS")
                .into(),
        )
    }

    pub fn type_text(&self, _udid: &SimUdid, _text: &str) -> Result<String> {
        Err(
            HidGestureError::pre_delivery("platform", "native CoreSimulator HID requires macOS")
                .into(),
        )
    }

    pub fn press_button(&self, _udid: &SimUdid, button: &str) -> Result<String> {
        let _ = crate::tree::normalize_sim_button(button)?;
        Err(
            HidGestureError::pre_delivery("platform", "native CoreSimulator HID requires macOS")
                .into(),
        )
    }
}

pub fn native_tap_raw(
    udid: &str,
    _u: f64,
    _v: f64,
    _screen_id: u64,
    _dwell_ms: u64,
) -> Result<String> {
    let _ = SimUdid::parse(udid)?;
    Err(HidGestureError::pre_delivery("platform", "native CoreSimulator HID requires macOS").into())
}

pub(crate) fn native_tap_on_display(
    udid: &str,
    _x_pt: f64,
    _y_pt: f64,
    _dwell_ms: u64,
    _display: Option<SimDisplayTarget>,
) -> Result<String> {
    let _ = SimUdid::parse(udid)?;
    Err(HidGestureError::pre_delivery("platform", "native CoreSimulator HID requires macOS").into())
}

pub(crate) fn native_drag_on_display(
    udid: &str,
    _waypoints: &[(f64, f64)],
    _duration_ms: u64,
    _display: Option<SimDisplayTarget>,
) -> Result<String> {
    let _ = SimUdid::parse(udid)?;
    Err(HidGestureError::pre_delivery("platform", "native CoreSimulator HID requires macOS").into())
}

pub(crate) fn native_type_text(udid: &str, _text: &str) -> Result<String> {
    let _ = SimUdid::parse(udid)?;
    Err(HidGestureError::pre_delivery("platform", "native CoreSimulator HID requires macOS").into())
}

pub(crate) fn native_press_button(udid: &str, button: &str) -> Result<String> {
    let _ = SimUdid::parse(udid)?;
    let _ = crate::tree::normalize_sim_button(button)?;
    Err(HidGestureError::pre_delivery("platform", "native CoreSimulator HID requires macOS").into())
}

pub(crate) fn native_press_key(udid: &str, _keycode: u8) -> Result<String> {
    let _ = SimUdid::parse(udid)?;
    Err(HidGestureError::pre_delivery("platform", "native CoreSimulator HID requires macOS").into())
}

pub(crate) fn invalidate_shared_native_hid(_udid: &str) {}
