//! Simulator displays: the target type, per-device geometry, the UI-to-digitizer transform, and
//! its measured calibration.

pub mod calibration;
pub mod live;
pub mod probe;
pub mod spec;
pub mod target;
pub mod transform;

#[cfg(test)]
mod tests;

pub use calibration::{CalibrationKey, CalibrationRecord, CalibrationSource, CalibrationStatus};
pub use live::{invalidate_live_transform, live_transform, LiveTransform};
pub use spec::{
    ax_display_index_for_udid, load_device_display_specs, parse_capabilities_plist,
    DeviceDisplaySpecs, DisplaySpec,
};
pub use target::{cache_suffix, is_non_primary, DisplayParseError, SimDisplayTarget};
pub use transform::{
    parse_enumerate, DisplayTransform, EnumeratedDisplay, QuarterTurn, ShotFrame, UiOrientation,
};
