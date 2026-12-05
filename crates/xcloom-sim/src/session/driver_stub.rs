//! Non-macOS stubs for [`super::SimSessionBackend`].

use super::{
    BootedSimInfo, SimGestureReceipt, SimSessionBackend, SimSessionFrame, SimSessionGesture,
};
use crate::display::SimDisplayTarget;
use crate::udid::SimUdid;
use anyhow::{bail, Result};

/// Non-macOS simulator session backend returning explicit platform errors.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSimSessionBackend {
    _private: (),
}

impl SimSessionBackend for SystemSimSessionBackend {
    fn verify_booted(&self, _udid: &SimUdid) -> Result<BootedSimInfo> {
        bail!("iOS Simulator sessions require macOS with CoreSimulator")
    }

    fn execute_gesture(
        &self,
        _udid: &SimUdid,
        _gesture: &SimSessionGesture,
    ) -> Result<SimGestureReceipt> {
        bail!("iOS Simulator HID gesture sessions require macOS")
    }

    fn capture_png_frame(
        &self,
        _udid: &SimUdid,
        _seq: u64,
        _display: Option<SimDisplayTarget>,
    ) -> Result<SimSessionFrame> {
        bail!("iOS Simulator framebuffer capture requires macOS")
    }
}
