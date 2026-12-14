//! Simulator screen capture: `simctl io screenshot` staging (never onto `/Volumes/*`), screen
//! settle and change waits, and the one-shot `xcloom sim screenshot` flow (status bar, install,
//! relaunch with arguments, settle, write).

#[cfg(target_os = "macos")]
#[path = "../capture_macos.rs"]
mod native_capture;

#[cfg(not(target_os = "macos"))]
#[path = "../capture_stub.rs"]
mod native_capture;

#[path = "../capture_deadline.rs"]
mod deadline;
mod display_io;
mod launch_wait;
mod screenshot;
mod settle;

#[cfg(test)]
#[path = "../capture_tests.rs"]
mod tests;

pub(crate) use native_capture::capture_native_rgba;

pub use deadline::{
    capture_sim_screenshot, capture_sim_screenshot_for_device, require_booted_screenshot_target,
    screenshot_deadline, SimScreenshotError, ENV_SCREENSHOT_TIMEOUT_MS, SCREENSHOT_TIMEOUT,
    SIMULATOR_NOT_BOOTED,
};
#[cfg(target_os = "macos")]
pub(crate) use display_io::active_developer_dir_for_capture;
#[cfg(any(target_os = "macos", test))]
pub(crate) use display_io::convert_surface_buffer_to_rgba;
pub(crate) use display_io::invalidate_native_capture;
pub use display_io::{
    build_simctl_enumerate_args, build_simctl_screenshot_args, capture_duo_dual_screenshots,
    capture_screenshot_png_bytes, capture_screenshot_png_bytes_for_display,
    capture_screenshot_rgba_for_display, capture_simctl_image_bytes, enumerate_sim_displays,
    is_removable_volume_path, is_transient_screenshot_surface_timeout, resolve_simctl_binary,
    sim_capture_staging_dir, write_capture_file,
};
pub use launch_wait::{
    build_effective_launch_args, capture_launch_baseline, derive_duo_inner_screenshot_path,
    is_app_ui_ready_tree, resolve_app_bundle_id, wait_for_launched_app, LaunchBaseline, LaunchWait,
    LaunchedApp, LAUNCH_SCREENSHOT_SETTLE_MS, SCREENSHOT_SETTLE_MS,
};
use screenshot::capture_sim_screenshot_unbounded;
pub(crate) use screenshot::disabled_capability_warnings;
pub use screenshot::{SimScreenshotReport, SimScreenshotRequest};
pub use settle::{
    classify_frame_content, is_near_uniform_frame, is_springboard_ax_root, settle_after_action,
    wait_for_screen_change, wait_for_screen_settle, wait_for_screen_settle_with_policy,
    wait_for_screen_settle_with_reference, wait_until_screen_settles, AxLayoutSignature,
    FrameContentVerdict, ScreenSettle, ScreenSettleMode, SettleGate, SettlePolicy,
    ACTION_SETTLE_QUIET_MS, LAUNCH_SETTLE_QUIET_MS, SWIPE_SETTLE_MAX_WAIT_MS,
    SWIPE_SETTLE_QUIET_MS,
};

#[cfg(test)]
use display_io::{
    normalize_developer_dir, resolve_simctl_binary_with_cache, CaptureSource, FOURCC_ABGR,
    FOURCC_ARGB, FOURCC_BGRA, FOURCC_RGBA,
};
#[cfg(test)]
use launch_wait::{
    finalize_launch_baseline, launch_settle_differ_from_first, looks_like_springboard_home_screen,
};
#[cfg(test)]
use settle::{
    analyze_ax_snapshot, ax_layout_allowed_for_target, compute_poll_sleep, looks_like_clock_title,
    run_command_with_timeout, AxProbeOutcome, CommandTimeoutOutcome, DecodedFrame, SettleTracker,
};
