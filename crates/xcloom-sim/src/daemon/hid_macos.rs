//! Persistent native macOS CoreSimulator + SimulatorKit HID driver loaded dynamically via
//! `dlopen` + Objective-C / libxpc FFI (100% open-source Rust, zero closed binaries).
//!
//! Automatically selects the active simulator HID transport per booted UDID:
//! - **Xcode 27+ (`CoreSimulator >= 1155.4` with `dtuhidd`)**: persistent XPC connection to
//!   `com.apple.coredevice.feature.remote.hid.digitizer` via `-[SimDevice lookup:error:]` +
//!   `xpc_endpoint_create_mach_port_4sim` + `xpc_connection_create_from_endpoint`.
//! - **Xcode 15–26 / non-`dtuhidd` simulators**: persistent `SimDeviceLegacyHIDClient` +
//!   `IndigoHIDMessageForMouseNSEvent` / `IndigoHIDMessageForKeyboardArbitrary`.
//!
//! Keeps one warm `SimDevice` + HID connection + exact display geometry per booted UDID inside the
//! resident simulator daemon so repeated `tap` / `swipe` / `drag` / `key` calls skip spawning
//! `axe` or `xcrun simctl list` (~110ms end-to-end tap including 80ms Liquid Glass dwell).
//! Falls back cleanly to `axe` if native HID is unavailable or returns an error.

use super::{BootTokenQuery, HidGestureError};
use crate::boot::SimPlatformFamily;
use crate::display::SimDisplayTarget;
use crate::session::BootedSimInfo;
use crate::udid::SimUdid;
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;

#[path = "hid_macos/ffi.rs"]
mod hid_ffi;
#[path = "hid_macos/keys.rs"]
mod hid_keys;
#[path = "hid_macos/pool.rs"]
mod hid_pool;

use hid_ffi::*;
pub(crate) use hid_keys::*;
pub use hid_pool::*;

type XpcObject = *mut c_void;
type DispatchSemaphore = *mut c_void;

// NSEventType constants consumed by `IndigoHIDMessageForMouseNSEvent`.
const NS_EVENT_LEFT_MOUSE_DOWN: usize = 1;
const NS_EVENT_LEFT_MOUSE_UP: usize = 2;
const NS_EVENT_LEFT_MOUSE_DRAGGED: usize = 6;
// `IndigoHIDTargetHardware` (`0x32` = 50) for touch digitizer events (`IndigoHIDMessageForMouseNSEvent`).
const INDIGO_TARGET_HARDWARE: u32 = 50;
// `IndigoHIDTarget` for hardware buttons (verified in `SimulatorKit.framework` arm64e):
// `0x33` (51) on iOS/iPadOS/watchOS/visionOS and `0x15` (21) on Apple TV (`tvOS`).
const INDIGO_TARGET_BUTTON: u32 = 0x33;
const INDIGO_TARGET_TV_BUTTON: u32 = 0x15;
// `IndigoHIDButtonOp` / `HIDButtonState` constants.
const INDIGO_OP_DOWN: u32 = 1;
const INDIGO_OP_UP: u32 = 2;

// Legacy SimulatorKit `IndigoHIDButtonKeyCode` constants (verified in `SimulatorKit.framework`).
const INDIGO_BUTTON_HOME: u32 = 0;
const INDIGO_BUTTON_LOCK: u32 = 1;
const INDIGO_BUTTON_WATCH_HOME: u32 = 0x191;
const INDIGO_BUTTON_WATCH_SIDE: u32 = 0xBB8;

// USB HID Consumer Page (`0x0C`) usage codes consumed by `CoreDeviceUtilities.IndigoButtonEvent`.
const HID_USAGE_PAGE_CONSUMER: u16 = 0x0C;
const CONSUMER_USAGE_POWER: u16 = 0x30;
const CONSUMER_USAGE_HOME: u16 = 0x40;
const CONSUMER_USAGE_WATCH_SIDE_BUTTON: u16 = 0x95;
const CONSUMER_USAGE_VOICE_COMMAND: u16 = 0xCF;
const CONSUMER_USAGE_AL_DIGITAL_WALLET: u16 = 0x1BA;

// Hardware button dwell (ms) between down and up events.
const DTU_BUTTON_DWELL_MS: u64 = 40;

// Xcode 27 `DTUHIDMessage` `DigitizerEventType` raw uint64 values.
const DTU_DIGITIZER_START: u64 = 0;
const DTU_DIGITIZER_POSITION: u64 = 1;
const DTU_DIGITIZER_END: u64 = 2;
const DTU_DIGITIZER_SERVICE: &str = "com.apple.coredevice.feature.remote.hid.digitizer";
const DTU_DIGITIZER_FEATURE: &std::ffi::CStr = c"com.apple.coredevice.feature.remote.hid.digitizer";
const DTU_BUTTON_SERVICE: &str = "com.apple.coredevice.feature.remote.hid.button";
const DTU_BUTTON_FEATURE: &std::ffi::CStr = c"com.apple.coredevice.feature.remote.hid.button";
const DTU_KEYBOARD_SERVICE: &str = "com.apple.coredevice.feature.remote.hid.keyboard";
const DTU_KEYBOARD_FEATURE: &std::ffi::CStr = c"com.apple.coredevice.feature.remote.hid.keyboard";
const DTU_XPC_BARRIER_TIMEOUT_MS: i64 = 1500;
const XCLOOM_CAP_OK: i32 = 0;
const XCLOOM_CAP_ERR_STALE: i32 = 1;

fn legacy_button_target(platform: SimPlatformFamily) -> u32 {
    match platform {
        SimPlatformFamily::TvOs => INDIGO_TARGET_TV_BUTTON,
        _ => INDIGO_TARGET_BUTTON,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedButtonCode {
    normalized: &'static str,
    usage_page: u16,
    usage_code: u16,
    legacy_button_code: Option<u32>,
    legacy_target: u32,
}

fn resolve_button_code(button: &str, platform: SimPlatformFamily) -> Result<ResolvedButtonCode> {
    let normalized = crate::tree::normalize_sim_button(button)?;
    let is_watch = platform == SimPlatformFamily::WatchOs;
    let (usage_page, usage_code, legacy_button_code) = match normalized {
        "home" => (
            HID_USAGE_PAGE_CONSUMER,
            CONSUMER_USAGE_HOME,
            Some(if is_watch {
                INDIGO_BUTTON_WATCH_HOME
            } else {
                INDIGO_BUTTON_HOME
            }),
        ),
        "lock" => (
            HID_USAGE_PAGE_CONSUMER,
            CONSUMER_USAGE_POWER,
            Some(INDIGO_BUTTON_LOCK),
        ),
        "side-button" => {
            if is_watch {
                (
                    HID_USAGE_PAGE_CONSUMER,
                    CONSUMER_USAGE_WATCH_SIDE_BUTTON,
                    Some(INDIGO_BUTTON_WATCH_SIDE),
                )
            } else {
                (
                    HID_USAGE_PAGE_CONSUMER,
                    CONSUMER_USAGE_POWER,
                    Some(INDIGO_BUTTON_LOCK),
                )
            }
        }
        "siri" => (HID_USAGE_PAGE_CONSUMER, CONSUMER_USAGE_VOICE_COMMAND, None),
        "apple-pay" => (
            HID_USAGE_PAGE_CONSUMER,
            CONSUMER_USAGE_AL_DIGITAL_WALLET,
            None,
        ),
        other => bail!("unsupported simulator hardware button '{other}'"),
    };
    Ok(ResolvedButtonCode {
        normalized,
        usage_page,
        usage_code,
        legacy_button_code,
        legacy_target: legacy_button_target(platform),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandleHealth {
    Reuse,
    Reconnect(&'static str),
}

fn evaluate_handle_health(
    cached_boot_token: Option<&str>,
    live_boot_token: Option<&str>,
    transport_dead: bool,
) -> HandleHealth {
    if transport_dead {
        return HandleHealth::Reconnect("hid_transport_invalidated");
    }
    match (cached_boot_token, live_boot_token) {
        (Some(cached), Some(live)) => {
            if cached.is_empty() || live.is_empty() || cached != live {
                HandleHealth::Reconnect("boot_generation_changed")
            } else {
                HandleHealth::Reuse
            }
        }
        (None, Some(_)) => HandleHealth::Reconnect("boot_generation_changed"),
        // When live boot-token probing is unavailable on this SDK, keep reusing while transport is
        // alive rather than thrashing handles on every gesture.
        (_, None) => HandleHealth::Reuse,
    }
}

fn should_retry_pre_delivery_dead_transport(
    err: &anyhow::Error,
    transport_dead: bool,
    attempt: usize,
) -> bool {
    attempt == 0
        && transport_dead
        && err
            .downcast_ref::<HidGestureError>()
            .is_some_and(|e| !e.delivered_partial)
}

fn check_barrier_wait_result(wait_status: isize, timeout_ms: i64) -> Result<()> {
    if wait_status != 0 {
        return Err(HidGestureError::partial_delivery(
            "xpc_barrier",
            format!("native HID XPC delivery barrier timed out after {timeout_ms}ms"),
        )
        .into());
    }
    Ok(())
}

fn classify_hid_error(
    err: anyhow::Error,
    already_delivered_partial: bool,
    phase: &'static str,
) -> anyhow::Error {
    if let Some(existing) = err.downcast_ref::<HidGestureError>() {
        if existing.delivered_partial || !already_delivered_partial {
            return err;
        }
        return HidGestureError::partial_delivery(phase, existing.message.clone()).into();
    }
    if already_delivered_partial {
        HidGestureError::partial_delivery(phase, format!("{err:#}")).into()
    } else {
        HidGestureError::pre_delivery(phase, format!("{err:#}")).into()
    }
}

fn run_tap_sequence<FEvent, FDwell, FRelease>(
    mut send_event: FEvent,
    mut dwell: FDwell,
    mut best_effort_release: FRelease,
) -> Result<()>
where
    FEvent: FnMut(usize) -> Result<()>,
    FDwell: FnMut(),
    FRelease: FnMut(),
{
    if let Err(err) = send_event(NS_EVENT_LEFT_MOUSE_DOWN) {
        let classified = classify_hid_error(err, false, "touch_down");
        if classified
            .downcast_ref::<HidGestureError>()
            .is_some_and(|e| e.delivered_partial)
        {
            best_effort_release();
        }
        return Err(classified);
    }
    dwell();
    if let Err(err) = send_event(NS_EVENT_LEFT_MOUSE_UP) {
        let classified = classify_hid_error(err, true, "touch_up");
        best_effort_release();
        return Err(classified);
    }
    Ok(())
}

fn run_drag_sequence<FEvent, FStepSleep, FRelease>(
    waypoints: &[(f64, f64)],
    steps_per_seg: usize,
    mut send_event: FEvent,
    mut step_sleep: FStepSleep,
    mut best_effort_release: FRelease,
) -> Result<()>
where
    FEvent: FnMut(f64, f64, usize) -> Result<()>,
    FStepSleep: FnMut(),
    FRelease: FnMut(f64, f64),
{
    let (x0, y0) = waypoints[0];
    if let Err(err) = send_event(x0, y0, NS_EVENT_LEFT_MOUSE_DOWN) {
        let classified = classify_hid_error(err, false, "touch_down");
        if classified
            .downcast_ref::<HidGestureError>()
            .is_some_and(|e| e.delivered_partial)
        {
            best_effort_release(x0, y0);
        }
        return Err(classified);
    }
    for pair in waypoints.windows(2) {
        let (sx, sy) = pair[0];
        let (ex, ey) = pair[1];
        for i in 1..=steps_per_seg {
            step_sleep();
            let t = i as f64 / steps_per_seg as f64;
            let px = sx + (ex - sx) * t;
            let py = sy + (ey - sy) * t;
            if let Err(err) = send_event(px, py, NS_EVENT_LEFT_MOUSE_DRAGGED) {
                best_effort_release(px, py);
                return Err(classify_hid_error(err, true, "touch_move"));
            }
        }
    }
    let (lx, ly) = *waypoints.last().unwrap();
    if let Err(err) = send_event(lx, ly, NS_EVENT_LEFT_MOUSE_UP) {
        best_effort_release(lx, ly);
        return Err(classify_hid_error(err, true, "touch_up"));
    }
    Ok(())
}

fn run_press_sequence<FDown, FDwell, FUp, FRelease>(
    down_phase: &'static str,
    up_phase: &'static str,
    mut send_down: FDown,
    mut dwell: FDwell,
    mut send_up: FUp,
    mut best_effort_release: FRelease,
) -> Result<()>
where
    FDown: FnMut() -> Result<()>,
    FDwell: FnMut(),
    FUp: FnMut() -> Result<()>,
    FRelease: FnMut(),
{
    if let Err(err) = send_down() {
        let classified = classify_hid_error(err, false, down_phase);
        if classified
            .downcast_ref::<HidGestureError>()
            .is_some_and(|e| e.delivered_partial)
        {
            best_effort_release();
        }
        return Err(classified);
    }
    dwell();
    if let Err(err) = send_up() {
        let classified = classify_hid_error(err, true, up_phase);
        best_effort_release();
        return Err(classified);
    }
    Ok(())
}

fn run_key_sequence<FDown, FDwell, FUp>(send_down: FDown, dwell: FDwell, send_up: FUp) -> Result<()>
where
    FDown: FnMut() -> Result<()>,
    FDwell: FnMut(),
    FUp: FnMut() -> Result<()>,
{
    run_press_sequence("key_down", "key_up", send_down, dwell, send_up, || {})
}

fn run_button_sequence<FDown, FDwell, FUp, FRelease>(
    send_down: FDown,
    dwell: FDwell,
    send_up: FUp,
    best_effort_release: FRelease,
) -> Result<()>
where
    FDown: FnMut() -> Result<()>,
    FDwell: FnMut(),
    FUp: FnMut() -> Result<()>,
    FRelease: FnMut(),
{
    run_press_sequence(
        "button_down",
        "button_up",
        send_down,
        dwell,
        send_up,
        best_effort_release,
    )
}

/// Normalize a UI point against the device's main screen. Used only when the device type's
/// display specs cannot be read; it maps the default display unrotated.
fn normalized_ratio_for_dimensions(
    screen_pt: CGSize,
    screen_px: CGSize,
    screen_scale: f64,
    x_pt: f64,
    y_pt: f64,
) -> (f64, f64) {
    let x = x_pt.clamp(0.0, screen_pt.width);
    let y = y_pt.clamp(0.0, screen_pt.height);
    if screen_px.width > 10.0 && screen_px.height > 10.0 && screen_scale >= 1.0 {
        (
            (x * screen_scale / screen_px.width).clamp(0.0, 1.0),
            (y * screen_scale / screen_px.height).clamp(0.0, 1.0),
        )
    } else {
        (
            (x / screen_pt.width.max(1.0)).clamp(0.0, 1.0),
            (y / screen_pt.height.max(1.0)).clamp(0.0, 1.0),
        )
    }
}

/// Where a touch event goes: a UI point on a display (mapped through the live transform), or
/// raw normalized digitizer coordinates on a screen ID (calibration only).
#[derive(Debug, Clone, Copy)]
pub enum TouchAt {
    Ui {
        x_pt: f64,
        y_pt: f64,
        display: Option<SimDisplayTarget>,
    },
    Native {
        u: f64,
        v: f64,
        screen_id: u64,
    },
}

// Objective-C / Clang Blocks ABI struct for synchronous XPC barrier completion.
#[repr(C)]
struct BlockDescriptor {
    reserved: usize,
    size: usize,
}

#[repr(C)]
struct StackBarrierBlock {
    isa: *const c_void,
    flags: i32,
    reserved: i32,
    invoke: extern "C" fn(*mut StackBarrierBlock),
    descriptor: *const BlockDescriptor,
    semaphore: DispatchSemaphore,
}

extern "C" fn signal_barrier_semaphore(block: *mut StackBarrierBlock) {
    unsafe {
        if !block.is_null() && !(*block).semaphore.is_null() {
            let sema = (*block).semaphore;
            dispatch_semaphore_signal(sema);
            dispatch_release(sema);
        }
    }
}

static STACK_BARRIER_DESC: BlockDescriptor = BlockDescriptor {
    reserved: 0,
    size: std::mem::size_of::<StackBarrierBlock>(),
};

#[link(name = "System")]
unsafe extern "C" {
    static _NSConcreteStackBlock: *const c_void;

    fn xpc_dictionary_create(
        keys: *const *const c_char,
        values: *const XpcObject,
        count: usize,
    ) -> XpcObject;
    fn xpc_dictionary_set_string(dict: XpcObject, key: *const c_char, val: *const c_char);
    fn xpc_dictionary_set_bool(dict: XpcObject, key: *const c_char, val: bool);
    fn xpc_dictionary_set_uint64(dict: XpcObject, key: *const c_char, val: u64);
    fn xpc_dictionary_set_double(dict: XpcObject, key: *const c_char, val: f64);
    fn xpc_dictionary_set_value(dict: XpcObject, key: *const c_char, val: XpcObject);
    fn xpc_connection_resume(conn: XpcObject);
    fn xpc_connection_cancel(conn: XpcObject);
    fn xpc_connection_send_message(conn: XpcObject, msg: XpcObject);
    fn xpc_connection_send_barrier(conn: XpcObject, barrier: *const c_void);
    fn xpc_release(obj: XpcObject);

    fn dispatch_semaphore_create(value: isize) -> DispatchSemaphore;
    fn dispatch_semaphore_signal(dsema: DispatchSemaphore) -> isize;
    fn dispatch_semaphore_wait(dsema: DispatchSemaphore, timeout: u64) -> isize;
    fn dispatch_time(when: u64, delta: i64) -> u64;
    fn dispatch_retain(obj: DispatchSemaphore);
    fn dispatch_release(obj: DispatchSemaphore);
}

/// Single persistent XPC channel to one `dtuhidd` Mach service endpoint (`digitizer`, `button`, or
/// `keyboard`) with an ARC-managed error watcher.
struct DtuXpcChannel {
    conn: XpcObject,
    watcher: *mut c_void,
    feature_id: &'static std::ffi::CStr,
}

impl DtuXpcChannel {
    unsafe fn try_connect(
        fw: &LoadedFrameworks,
        device: ObjcId,
        service_name: &str,
        feature_id: &'static std::ffi::CStr,
    ) -> Option<Self> {
        unsafe {
            let xpc_fns = fw.dtu_xpc.as_ref()?;
            let svc_ns = nsstring_from_str(service_name)?;
            let lookup_fn: unsafe extern "C" fn(ObjcId, ObjcSel, ObjcId, *mut ObjcId) -> u32 =
                std::mem::transmute(objc_msgSend as *const c_void);
            let mut err: ObjcId = std::ptr::null_mut();
            let mach_port = lookup_fn(device, sel(b"lookup:error:\0"), svc_ns, &mut err);
            if mach_port == 0 {
                return None;
            }
            let endpoint = (xpc_fns.endpoint_create_4sim)(mach_port, std::ptr::null_mut(), 0);
            if endpoint.is_null() {
                return None;
            }
            let conn = (xpc_fns.conn_create_from_endpoint)(endpoint);
            xpc_release(endpoint);
            if conn.is_null() {
                return None;
            }
            (xpc_fns.conn_enable_sim2host_4sim)(conn);

            // Attach an ARC-managed XPC error watcher BEFORE `xpc_connection_resume` so
            // `XPC_ERROR_CONNECTION_INVALID` / `XPC_ERROR_CONNECTION_INTERRUPTED` (e.g. on simulator
            // shutdown/reboot or `dtuhidd` exit) flips an atomic flag instead of being ignored.
            let watcher = xcloom_xpc_attach_error_watcher(conn);
            if watcher.is_null() {
                xpc_connection_cancel(conn);
                xpc_release(conn);
                return None;
            }
            xpc_connection_resume(conn);
            Some(Self {
                conn,
                watcher,
                feature_id,
            })
        }
    }

    fn is_invalidated(&self) -> bool {
        if self.conn.is_null() || self.watcher.is_null() {
            return true;
        }
        unsafe { xcloom_xpc_watcher_is_invalidated(self.watcher) != 0 }
    }

    unsafe fn send_envelope(
        &self,
        message_type: &std::ffi::CStr,
        feature_id: &std::ffi::CStr,
        payload: XpcObject,
    ) -> Result<()> {
        unsafe {
            if self.is_invalidated() {
                return Err(HidGestureError::pre_delivery(
                    "xpc_connection",
                    "dtuhidd XPC connection invalidated (simulator shut down or restarted)",
                )
                .into());
            }
            let env = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            if env.is_null() {
                return Err(HidGestureError::pre_delivery(
                    "xpc_envelope",
                    "xpc_dictionary_create failed",
                )
                .into());
            }
            xpc_dictionary_set_string(env, c"messageType".as_ptr(), message_type.as_ptr());
            xpc_dictionary_set_bool(env, c"isBarrier".as_ptr(), false);
            xpc_dictionary_set_string(env, c"featureIdentifier".as_ptr(), feature_id.as_ptr());
            xpc_dictionary_set_value(env, c"payload".as_ptr(), payload);
            xpc_connection_send_message(self.conn, env);
            xpc_release(env);

            // Flush with an XPC barrier bounded to 1500ms so events are delivered in strict order.
            let sema = dispatch_semaphore_create(0);
            if sema.is_null() {
                return Err(HidGestureError::partial_delivery(
                    "xpc_barrier",
                    "dispatch_semaphore_create returned NULL after sending HID XPC message",
                )
                .into());
            }
            dispatch_retain(sema);
            let block = StackBarrierBlock {
                isa: std::ptr::addr_of!(_NSConcreteStackBlock).cast::<c_void>(),
                flags: 0,
                reserved: 0,
                invoke: signal_barrier_semaphore,
                descriptor: &STACK_BARRIER_DESC,
                semaphore: sema,
            };
            xpc_connection_send_barrier(self.conn, (&block as *const StackBarrierBlock).cast());
            let timeout = dispatch_time(0, DTU_XPC_BARRIER_TIMEOUT_MS * 1_000_000);
            let wait_status = dispatch_semaphore_wait(sema, timeout);
            dispatch_release(sema);
            check_barrier_wait_result(wait_status, DTU_XPC_BARRIER_TIMEOUT_MS)?;
            // Best-effort post-barrier check alongside the pre-send boot-token and watcher checks:
            // when libxpc delivers `XPC_TYPE_ERROR` before or alongside barrier completion, fail
            // explicitly instead of returning a silent `Ok`.
            if self.is_invalidated() {
                return Err(HidGestureError::partial_delivery(
                    "xpc_barrier",
                    "dtuhidd XPC connection invalidated during HID delivery",
                )
                .into());
            }
            Ok(())
        }
    }
}

impl Drop for DtuXpcChannel {
    fn drop(&mut self) {
        if !self.conn.is_null() {
            unsafe {
                xpc_connection_cancel(self.conn);
                xpc_release(self.conn);
            }
            self.conn = std::ptr::null_mut();
        }
        if !self.watcher.is_null() {
            unsafe {
                xcloom_xpc_watcher_release(self.watcher);
            }
            self.watcher = std::ptr::null_mut();
        }
    }
}

/// Persistent Xcode 27 `dtuhidd` XPC client holding dedicated endpoints for digitizer, hardware
/// button, and keyboard features. Connects whenever any of the three Mach services is registered
/// (so platforms such as visionOS that expose `.button` without `.digitizer` are supported too).
struct DtuHidClient {
    digitizer: Option<DtuXpcChannel>,
    button: Option<DtuXpcChannel>,
    keyboard: Option<DtuXpcChannel>,
    touch_active: bool,
}

impl DtuHidClient {
    unsafe fn try_connect(fw: &LoadedFrameworks, device: ObjcId) -> Option<Self> {
        unsafe {
            let digitizer = DtuXpcChannel::try_connect(
                fw,
                device,
                DTU_DIGITIZER_SERVICE,
                DTU_DIGITIZER_FEATURE,
            );
            let button =
                DtuXpcChannel::try_connect(fw, device, DTU_BUTTON_SERVICE, DTU_BUTTON_FEATURE);
            let keyboard =
                DtuXpcChannel::try_connect(fw, device, DTU_KEYBOARD_SERVICE, DTU_KEYBOARD_FEATURE);
            if digitizer.is_none() && button.is_none() && keyboard.is_none() {
                return None;
            }
            Some(Self {
                digitizer,
                button,
                keyboard,
                touch_active: false,
            })
        }
    }

    fn is_invalidated(&self) -> bool {
        self.digitizer.as_ref().is_some_and(|c| c.is_invalidated())
            || self.button.as_ref().is_some_and(|c| c.is_invalidated())
            || self.keyboard.as_ref().is_some_and(|c| c.is_invalidated())
    }

    /// `target` is the CoreSimulator screen ID of the display to touch (`0`: the default
    /// display).
    unsafe fn send_digitizer(
        &mut self,
        fw: &LoadedFrameworks,
        device: ObjcId,
        x_ratio: f64,
        y_ratio: f64,
        target: u64,
        is_down: bool,
    ) -> Result<()> {
        unsafe {
            if self.digitizer.is_none() {
                self.digitizer = DtuXpcChannel::try_connect(
                    fw,
                    device,
                    DTU_DIGITIZER_SERVICE,
                    DTU_DIGITIZER_FEATURE,
                );
            }
            let Some(ch) = self.digitizer.as_ref() else {
                return Err(HidGestureError::pre_delivery(
                    "dtuhid_digitizer",
                    "dtuhidd digitizer Mach service unavailable on this simulator",
                )
                .into());
            };
            let (event_type, next_touch_active) = if is_down {
                if self.touch_active {
                    (DTU_DIGITIZER_POSITION, true)
                } else {
                    (DTU_DIGITIZER_START, true)
                }
            } else {
                (DTU_DIGITIZER_END, false)
            };

            let pt_dict = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            if pt_dict.is_null() {
                return Err(HidGestureError::pre_delivery(
                    "xpc_payload",
                    "xpc_dictionary_create failed for pointOne",
                )
                .into());
            }
            xpc_dictionary_set_double(pt_dict, c"x".as_ptr(), x_ratio);
            xpc_dictionary_set_double(pt_dict, c"y".as_ptr(), y_ratio);

            let payload = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            if payload.is_null() {
                xpc_release(pt_dict);
                return Err(HidGestureError::pre_delivery(
                    "xpc_payload",
                    "xpc_dictionary_create failed for IndigoDigitizerEvent payload",
                )
                .into());
            }
            xpc_dictionary_set_value(payload, c"pointOne".as_ptr(), pt_dict);
            xpc_release(pt_dict);
            xpc_dictionary_set_uint64(payload, c"eventType".as_ptr(), event_type);
            xpc_dictionary_set_uint64(payload, c"edge".as_ptr(), 0);
            xpc_dictionary_set_uint64(payload, c"target".as_ptr(), target);

            let res = ch.send_envelope(c"IndigoDigitizerEvent", DTU_DIGITIZER_FEATURE, payload);
            xpc_release(payload);
            if res.is_ok() {
                self.touch_active = next_touch_active;
            }
            res
        }
    }

    /// Fire-and-forget `DTU_DIGITIZER_END` without blocking on a barrier so a failed mid-gesture
    /// sequence releases a potentially stuck touch before the handle is invalidated.
    unsafe fn send_digitizer_end_best_effort(&mut self, x_ratio: f64, y_ratio: f64, target: u64) {
        unsafe {
            self.touch_active = false;
            let Some(ch) = self.digitizer.as_ref() else {
                return;
            };
            let pt_dict = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            if pt_dict.is_null() {
                return;
            }
            xpc_dictionary_set_double(pt_dict, c"x".as_ptr(), x_ratio);
            xpc_dictionary_set_double(pt_dict, c"y".as_ptr(), y_ratio);

            let payload = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            if payload.is_null() {
                xpc_release(pt_dict);
                return;
            }
            xpc_dictionary_set_value(payload, c"pointOne".as_ptr(), pt_dict);
            xpc_release(pt_dict);
            xpc_dictionary_set_uint64(payload, c"eventType".as_ptr(), DTU_DIGITIZER_END);
            xpc_dictionary_set_uint64(payload, c"edge".as_ptr(), 0);
            xpc_dictionary_set_uint64(payload, c"target".as_ptr(), target);

            let env = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            if !env.is_null() {
                xpc_dictionary_set_string(
                    env,
                    c"messageType".as_ptr(),
                    c"IndigoDigitizerEvent".as_ptr(),
                );
                xpc_dictionary_set_bool(env, c"isBarrier".as_ptr(), false);
                xpc_dictionary_set_string(
                    env,
                    c"featureIdentifier".as_ptr(),
                    ch.feature_id.as_ptr(),
                );
                xpc_dictionary_set_value(env, c"payload".as_ptr(), payload);
                xpc_connection_send_message(ch.conn, env);
                xpc_release(env);
            }
            xpc_release(payload);
        }
    }

    unsafe fn ensure_button_channel(
        &mut self,
        fw: &LoadedFrameworks,
        device: ObjcId,
    ) -> Result<()> {
        unsafe {
            if self.button.is_none() {
                self.button =
                    DtuXpcChannel::try_connect(fw, device, DTU_BUTTON_SERVICE, DTU_BUTTON_FEATURE);
            }
            if self.button.is_none() {
                return Err(HidGestureError::pre_delivery(
                    "dtuhid_button",
                    "dtuhidd hardware button Mach service unavailable on this simulator",
                )
                .into());
            }
            Ok(())
        }
    }

    unsafe fn send_button(&self, usage_page: u16, usage_code: u16, state: u64) -> Result<()> {
        unsafe {
            let Some(ch) = self.button.as_ref() else {
                return Err(HidGestureError::pre_delivery(
                    "dtuhid_button",
                    "dtuhidd hardware button Mach service unavailable on this simulator",
                )
                .into());
            };
            let payload = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            if payload.is_null() {
                return Err(HidGestureError::pre_delivery(
                    "xpc_payload",
                    "xpc_dictionary_create failed for IndigoButtonEvent payload",
                )
                .into());
            }
            xpc_dictionary_set_uint64(payload, c"usagePage".as_ptr(), u64::from(usage_page));
            xpc_dictionary_set_uint64(payload, c"usageCode".as_ptr(), u64::from(usage_code));
            xpc_dictionary_set_uint64(payload, c"state".as_ptr(), state);
            let res = ch.send_envelope(c"IndigoButtonEvent", DTU_BUTTON_FEATURE, payload);
            xpc_release(payload);
            res
        }
    }

    /// Fire-and-forget hardware button release (`state = INDIGO_OP_UP`) without blocking on a
    /// barrier so a failed button-up or partial button-down never leaves a hardware button stuck.
    unsafe fn send_button_up_best_effort(&self, usage_page: u16, usage_code: u16) {
        unsafe {
            let Some(ch) = self.button.as_ref() else {
                return;
            };
            let payload = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            if payload.is_null() {
                return;
            }
            xpc_dictionary_set_uint64(payload, c"usagePage".as_ptr(), u64::from(usage_page));
            xpc_dictionary_set_uint64(payload, c"usageCode".as_ptr(), u64::from(usage_code));
            xpc_dictionary_set_uint64(payload, c"state".as_ptr(), u64::from(INDIGO_OP_UP));
            let env = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            if !env.is_null() {
                xpc_dictionary_set_string(
                    env,
                    c"messageType".as_ptr(),
                    c"IndigoButtonEvent".as_ptr(),
                );
                xpc_dictionary_set_bool(env, c"isBarrier".as_ptr(), false);
                xpc_dictionary_set_string(
                    env,
                    c"featureIdentifier".as_ptr(),
                    DTU_BUTTON_FEATURE.as_ptr(),
                );
                xpc_dictionary_set_value(env, c"payload".as_ptr(), payload);
                xpc_connection_send_message(ch.conn, env);
                xpc_release(env);
            }
            xpc_release(payload);
        }
    }

    unsafe fn ensure_keyboard_channel(
        &mut self,
        fw: &LoadedFrameworks,
        device: ObjcId,
    ) -> Result<()> {
        unsafe {
            if self.keyboard.is_none() {
                self.keyboard = DtuXpcChannel::try_connect(
                    fw,
                    device,
                    DTU_KEYBOARD_SERVICE,
                    DTU_KEYBOARD_FEATURE,
                );
            }
            if self.keyboard.is_none() {
                return Err(HidGestureError::pre_delivery(
                    "dtuhid_keyboard",
                    "dtuhidd keyboard Mach service unavailable on this simulator",
                )
                .into());
            }
            Ok(())
        }
    }

    unsafe fn send_keyboard(&self, keycode: u8, state: u64) -> Result<()> {
        unsafe {
            let Some(ch) = self.keyboard.as_ref() else {
                return Err(HidGestureError::pre_delivery(
                    "dtuhid_keyboard",
                    "dtuhidd keyboard Mach service unavailable on this simulator",
                )
                .into());
            };
            let payload = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            if payload.is_null() {
                return Err(HidGestureError::pre_delivery(
                    "xpc_payload",
                    "xpc_dictionary_create failed for IndigoKeyboardButtonEvent payload",
                )
                .into());
            }
            xpc_dictionary_set_uint64(payload, c"usageCode".as_ptr(), u64::from(keycode));
            xpc_dictionary_set_uint64(payload, c"state".as_ptr(), state);
            let res = ch.send_envelope(c"IndigoKeyboardButtonEvent", DTU_KEYBOARD_FEATURE, payload);
            xpc_release(payload);
            res
        }
    }

    /// Fire-and-forget keyboard release (`state = INDIGO_OP_UP`) without blocking on a barrier.
    unsafe fn send_keyboard_up_best_effort(&self, keycode: u8) {
        unsafe {
            let Some(ch) = self.keyboard.as_ref() else {
                return;
            };
            let payload = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            if payload.is_null() {
                return;
            }
            xpc_dictionary_set_uint64(payload, c"usageCode".as_ptr(), u64::from(keycode));
            xpc_dictionary_set_uint64(payload, c"state".as_ptr(), u64::from(INDIGO_OP_UP));
            let env = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            if !env.is_null() {
                xpc_dictionary_set_string(
                    env,
                    c"messageType".as_ptr(),
                    c"IndigoKeyboardButtonEvent".as_ptr(),
                );
                xpc_dictionary_set_bool(env, c"isBarrier".as_ptr(), false);
                xpc_dictionary_set_string(
                    env,
                    c"featureIdentifier".as_ptr(),
                    DTU_KEYBOARD_FEATURE.as_ptr(),
                );
                xpc_dictionary_set_value(env, c"payload".as_ptr(), payload);
                xpc_connection_send_message(ch.conn, env);
                xpc_release(env);
            }
            xpc_release(payload);
        }
    }
}

static SHARED_NATIVE_HID: OnceLock<NativeHidPool> = OnceLock::new();

/// Tap raw normalized digitizer coordinates on `screen_id` (calibration).
pub fn native_tap_raw(udid: &str, u: f64, v: f64, screen_id: u64, dwell_ms: u64) -> Result<String> {
    let parsed = SimUdid::parse(udid)?;
    SHARED_NATIVE_HID
        .get_or_init(NativeHidPool::new)
        .tap_native(&parsed, u, v, screen_id, dwell_ms)
}

pub(crate) fn native_tap_on_display(
    udid: &str,
    x_pt: f64,
    y_pt: f64,
    dwell_ms: u64,
    display: Option<SimDisplayTarget>,
) -> Result<String> {
    let parsed = SimUdid::parse(udid)?;
    SHARED_NATIVE_HID
        .get_or_init(NativeHidPool::new)
        .tap_on_display(&parsed, x_pt, y_pt, dwell_ms, display)
}

pub(crate) fn native_drag_on_display(
    udid: &str,
    waypoints: &[(f64, f64)],
    duration_ms: u64,
    display: Option<SimDisplayTarget>,
) -> Result<String> {
    let parsed = SimUdid::parse(udid)?;
    SHARED_NATIVE_HID
        .get_or_init(NativeHidPool::new)
        .drag_on_display(&parsed, waypoints, duration_ms, display)
}

pub(crate) fn native_type_text(udid: &str, text: &str) -> Result<String> {
    let parsed = SimUdid::parse(udid)?;
    SHARED_NATIVE_HID
        .get_or_init(NativeHidPool::new)
        .type_text(&parsed, text)
}

pub(crate) fn native_press_button(udid: &str, button: &str) -> Result<String> {
    let parsed = SimUdid::parse(udid)?;
    SHARED_NATIVE_HID
        .get_or_init(NativeHidPool::new)
        .press_button(&parsed, button)
}

pub(crate) fn native_press_key(udid: &str, keycode: u8) -> Result<String> {
    let parsed = SimUdid::parse(udid)?;
    SHARED_NATIVE_HID
        .get_or_init(NativeHidPool::new)
        .press_key(&parsed, keycode)
}

pub(crate) fn invalidate_shared_native_hid(udid: &str) {
    if let (Ok(parsed), Some(pool)) = (SimUdid::parse(udid), SHARED_NATIVE_HID.get()) {
        pool.evict_handle_only(&parsed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::should_fallback_to_axe;

    #[test]
    fn xpc_barrier_wait_returns_error_on_timeout_and_ok_on_signal() {
        assert!(check_barrier_wait_result(0, DTU_XPC_BARRIER_TIMEOUT_MS).is_ok());

        let err = check_barrier_wait_result(1, DTU_XPC_BARRIER_TIMEOUT_MS)
            .expect_err("non-zero dispatch_semaphore_wait must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("native HID XPC delivery barrier timed out after 1500ms"),
            "unexpected error: {msg}"
        );
        let typed = err.downcast_ref::<HidGestureError>().unwrap();
        assert!(typed.delivered_partial);
        assert!(!should_fallback_to_axe(&err));
    }

    #[test]
    fn tap_and_drag_classify_pre_delivery_vs_post_touch_down_failures() {
        // Pre-delivery failure on touch_down -> safe to fall back to `axe` and no release sent.
        let mut pre_releases = 0usize;
        let pre = run_tap_sequence(
            |ev| {
                if ev == NS_EVENT_LEFT_MOUSE_DOWN {
                    Err(HidGestureError::pre_delivery("xpc_envelope", "alloc failed").into())
                } else {
                    Ok(())
                }
            },
            || {},
            || {
                pre_releases += 1;
            },
        )
        .unwrap_err();
        assert_eq!(pre_releases, 0);
        assert!(should_fallback_to_axe(&pre));
        assert!(
            !pre.downcast_ref::<HidGestureError>()
                .unwrap()
                .delivered_partial
        );

        // Post-touch-down failure on touch_up -> NEVER safe to fall back to `axe`, releases touch.
        let mut post_releases = 0usize;
        let post = run_tap_sequence(
            |ev| {
                if ev == NS_EVENT_LEFT_MOUSE_UP {
                    Err(anyhow::anyhow!("touch_up XPC write failed"))
                } else {
                    Ok(())
                }
            },
            || {},
            || {
                post_releases += 1;
            },
        )
        .unwrap_err();
        assert_eq!(post_releases, 1);
        assert!(!should_fallback_to_axe(&post));
        let typed = post.downcast_ref::<HidGestureError>().unwrap();
        assert!(typed.delivered_partial);
        assert_eq!(typed.phase, "touch_up");

        // Drag failure on intermediate touch_move after touch_down -> partial delivery + touch release.
        let mut calls = 0usize;
        let mut released_at = None;
        let drag_err = run_drag_sequence(
            &[(10.0, 20.0), (100.0, 200.0)],
            4,
            |_x, _y, ev| {
                calls += 1;
                if ev == NS_EVENT_LEFT_MOUSE_DRAGGED && calls == 3 {
                    Err(anyhow::anyhow!("move barrier failed"))
                } else {
                    Ok(())
                }
            },
            || {},
            |rx, ry| {
                released_at = Some((rx, ry));
            },
        )
        .unwrap_err();
        assert!(
            released_at.is_some(),
            "mid-drag failure must emit best-effort touch-up"
        );
        assert!(!should_fallback_to_axe(&drag_err));
        let drag_typed = drag_err.downcast_ref::<HidGestureError>().unwrap();
        assert!(drag_typed.delivered_partial);
        assert_eq!(drag_typed.phase, "touch_move");

        // Key failure on key_up after key_down -> partial delivery.
        let key_err = run_key_sequence(|| Ok(()), || {}, || Err(anyhow::anyhow!("key_up failed")))
            .unwrap_err();
        assert!(!should_fallback_to_axe(&key_err));
        assert!(
            key_err
                .downcast_ref::<HidGestureError>()
                .unwrap()
                .delivered_partial
        );
    }

    #[test]
    fn warm_hid_handle_health_reconnects_on_boot_change_or_dead_transport() {
        // Real Xcode 27.2 `lastBootedAt` microsecond tokens (`lb=<us>`).
        assert_eq!(
            evaluate_handle_health(
                Some("lb=1795470000123456"),
                Some("lb=1795470000123456"),
                false
            ),
            HandleHealth::Reuse
        );
        assert_eq!(
            evaluate_handle_health(
                Some("lb=1795470000123456"),
                Some("lb=1795470055654321"),
                false
            ),
            HandleHealth::Reconnect("boot_generation_changed")
        );
        // Composite `bootSessionUUID` + `bootGeneration` tokens.
        assert_eq!(
            evaluate_handle_health(Some("bs=AAA;gen=1"), Some("bs=AAA;gen=1"), false),
            HandleHealth::Reuse
        );
        assert_eq!(
            evaluate_handle_health(Some("bs=AAA;gen=1"), Some("bs=BBB;gen=2"), false),
            HandleHealth::Reconnect("boot_generation_changed")
        );
        assert_eq!(
            evaluate_handle_health(Some(""), Some("lb=1795470000123456"), false),
            HandleHealth::Reconnect("boot_generation_changed")
        );
        assert_eq!(
            evaluate_handle_health(None, Some("lb=1795470000123456"), false),
            HandleHealth::Reconnect("boot_generation_changed")
        );
        // When live boot token is unavailable on older SDK, keep reusing while transport is alive,
        // but still reconnect immediately if XPC transport died.
        assert_eq!(
            evaluate_handle_health(Some("lb=1795470000123456"), None, false),
            HandleHealth::Reuse
        );
        assert_eq!(
            evaluate_handle_health(None, None, false),
            HandleHealth::Reuse
        );
        assert_eq!(
            evaluate_handle_health(
                Some("lb=1795470000123456"),
                Some("lb=1795470000123456"),
                true
            ),
            HandleHealth::Reconnect("hid_transport_invalidated")
        );
        assert_eq!(
            evaluate_handle_health(None, None, true),
            HandleHealth::Reconnect("hid_transport_invalidated")
        );
    }

    #[test]
    fn bounded_retry_only_runs_once_for_pre_delivery_dead_transport() {
        let pre_err: anyhow::Error =
            HidGestureError::pre_delivery("xpc_connection", "dtuhidd XPC invalidated").into();
        let partial_err: anyhow::Error =
            HidGestureError::partial_delivery("xpc_barrier", "dtuhidd died mid-gesture").into();

        assert!(should_retry_pre_delivery_dead_transport(&pre_err, true, 0));
        assert!(!should_retry_pre_delivery_dead_transport(&pre_err, true, 1));
        assert!(!should_retry_pre_delivery_dead_transport(
            &pre_err, false, 0
        ));
        assert!(!should_retry_pre_delivery_dead_transport(
            &partial_err,
            true,
            0
        ));
    }

    #[test]
    fn resolve_button_code_maps_all_coredevice_consumer_usages_and_watch_side_button() {
        let ios = SimPlatformFamily::Ios;
        let watch = SimPlatformFamily::WatchOs;
        let tv = SimPlatformFamily::TvOs;
        let vision = SimPlatformFamily::VisionOs;

        // Verify touch digitizer target (`0x32`) stays distinct from button targets (`0x33` / `0x15`).
        assert_eq!(INDIGO_TARGET_HARDWARE, 0x32);
        assert_eq!(legacy_button_target(ios), 0x33);
        assert_eq!(legacy_button_target(watch), 0x33);
        assert_eq!(legacy_button_target(vision), 0x33);
        assert_eq!(legacy_button_target(tv), 0x15);

        let home_ios = resolve_button_code("home", ios).unwrap();
        assert_eq!(home_ios.normalized, "home");
        assert_eq!((home_ios.usage_page, home_ios.usage_code), (0x0C, 0x40));
        assert_eq!(home_ios.legacy_button_code, Some(INDIGO_BUTTON_HOME));
        assert_eq!(home_ios.legacy_target, INDIGO_TARGET_BUTTON);

        let home_tv = resolve_button_code("home", tv).unwrap();
        assert_eq!(home_tv.legacy_target, INDIGO_TARGET_TV_BUTTON);

        let crown_watch = resolve_button_code("digital-crown", watch).unwrap();
        assert_eq!(crown_watch.normalized, "home");
        assert_eq!(
            (crown_watch.usage_page, crown_watch.usage_code),
            (0x0C, 0x40)
        );
        assert_eq!(
            crown_watch.legacy_button_code,
            Some(INDIGO_BUTTON_WATCH_HOME)
        );
        assert_eq!(crown_watch.legacy_target, INDIGO_TARGET_BUTTON);

        let lock = resolve_button_code("power", ios).unwrap();
        assert_eq!(lock.normalized, "lock");
        assert_eq!((lock.usage_page, lock.usage_code), (0x0C, 0x30));
        assert_eq!(lock.legacy_button_code, Some(INDIGO_BUTTON_LOCK));

        let side_ios = resolve_button_code("side-button", ios).unwrap();
        assert_eq!(side_ios.normalized, "side-button");
        assert_eq!((side_ios.usage_page, side_ios.usage_code), (0x0C, 0x30));
        assert_eq!(side_ios.legacy_button_code, Some(INDIGO_BUTTON_LOCK));

        let side_watch = resolve_button_code("side-button", watch).unwrap();
        assert_eq!(side_watch.normalized, "side-button");
        assert_eq!((side_watch.usage_page, side_watch.usage_code), (0x0C, 0x95));
        assert_eq!(
            side_watch.legacy_button_code,
            Some(INDIGO_BUTTON_WATCH_SIDE)
        );

        let siri = resolve_button_code("siri", ios).unwrap();
        assert_eq!(siri.normalized, "siri");
        assert_eq!((siri.usage_page, siri.usage_code), (0x0C, 0xCF));
        assert_eq!(siri.legacy_button_code, None);

        let pay = resolve_button_code("apple-pay", ios).unwrap();
        assert_eq!(pay.normalized, "apple-pay");
        assert_eq!((pay.usage_page, pay.usage_code), (0x0C, 0x1BA));
        assert_eq!(pay.legacy_button_code, None);

        assert!(resolve_button_code("nonexistent-btn", ios).is_err());
    }

    #[test]
    fn run_button_sequence_reports_button_phases_and_triggers_best_effort_release_on_partial() {
        // Pre-delivery failure on button_down: reports `button_down`, allows axe fallback, NO release.
        let mut released = false;
        let err = run_button_sequence(
            || Err(HidGestureError::pre_delivery("dtuhid_button", "missing service").into()),
            || panic!("dwell must not run after button_down failure"),
            || panic!("button_up must not run after button_down failure"),
            || released = true,
        )
        .unwrap_err();
        assert!(!released);
        assert!(should_fallback_to_axe(&err));
        let typed = err.downcast_ref::<HidGestureError>().unwrap();
        assert_eq!(typed.phase, "dtuhid_button");
        assert!(!typed.delivered_partial);

        // Partial-delivery failure on button_down (e.g. XPC barrier timeout after sending down):
        // triggers best-effort release so button never stays stuck pressed!
        let mut released = false;
        let err = run_button_sequence(
            || Err(HidGestureError::partial_delivery("xpc_barrier", "barrier timeout").into()),
            || panic!("dwell must not run"),
            || panic!("button_up must not run"),
            || released = true,
        )
        .unwrap_err();
        assert!(released);
        assert!(!should_fallback_to_axe(&err));

        // Failure on button_up after button_down succeeded: reports `button_up`, partial delivery,
        // blocks axe fallback, AND triggers best-effort release.
        let mut released = false;
        let err = run_button_sequence(
            || Ok(()),
            || {},
            || Err(anyhow::anyhow!("button_up failed")),
            || released = true,
        )
        .unwrap_err();
        assert!(released);
        assert!(!should_fallback_to_axe(&err));
        let typed = err.downcast_ref::<HidGestureError>().unwrap();
        assert_eq!(typed.phase, "button_up");
        assert!(typed.delivered_partial);
    }

    #[test]
    fn maps_ascii_characters_to_usb_hid_keycodes_and_shift_flags() {
        assert_eq!(ascii_char_to_hid('a'), Some((4, false)));
        assert_eq!(ascii_char_to_hid('z'), Some((29, false)));
        assert_eq!(ascii_char_to_hid('A'), Some((4, true)));
        assert_eq!(ascii_char_to_hid('Z'), Some((29, true)));
        assert_eq!(ascii_char_to_hid('1'), Some((30, false)));
        assert_eq!(ascii_char_to_hid('0'), Some((39, false)));
        assert_eq!(ascii_char_to_hid('!'), Some((30, true)));
        assert_eq!(ascii_char_to_hid('@'), Some((31, true)));
        assert_eq!(ascii_char_to_hid(' '), Some((0x2C, false)));
        assert_eq!(ascii_char_to_hid('\n'), Some((0x28, false)));
        assert_eq!(ascii_char_to_hid('\t'), Some((0x2B, false)));
        assert_eq!(ascii_char_to_hid('.'), Some((0x37, false)));
        assert_eq!(ascii_char_to_hid('_'), Some((0x2D, true)));
        assert_eq!(ascii_char_to_hid('中'), None);
        assert_eq!(ascii_char_to_hid('🚀'), None);
    }

    #[test]
    fn normalize_crlf_for_typing_prevents_double_enter_and_preserves_lf() {
        assert_eq!(normalize_crlf_for_typing("hello\r\nworld"), "hello\nworld");
        assert_eq!(normalize_crlf_for_typing("a\r\nb\r\n\r\nc"), "a\nb\n\nc");
        let unchanged = normalize_crlf_for_typing("plain\ntext");
        assert!(matches!(
            unchanged,
            std::borrow::Cow::Borrowed("plain\ntext")
        ));
    }

    #[test]
    fn modifier_key_up_guard_releases_on_early_error_and_skips_when_disarmed() {
        let mut released = 0usize;
        {
            let _guard = ModifierKeyUpGuard::armed(|| released += 1);
        }
        assert_eq!(released, 1, "armed guard must fire on Drop/early return");

        {
            let mut guard = ModifierKeyUpGuard::armed(|| released += 1);
            guard.disarm();
        }
        assert_eq!(released, 1, "disarmed guard must not fire on Drop");
    }

    #[test]
    fn framework_candidates_probe_active_developer_dir_private_frameworks_first() {
        let dev = PathBuf::from("/Applications/Xcode-27.2.app/Contents/Developer");
        let cs = core_simulator_framework_candidates(&dev);
        assert_eq!(
            cs[0],
            dev.join("Library/PrivateFrameworks/CoreSimulator.framework/CoreSimulator")
        );
        let sk = simulator_kit_framework_candidates(&dev);
        assert_eq!(
            sk[0],
            dev.join("Library/PrivateFrameworks/SimulatorKit.framework/SimulatorKit")
        );
        assert_eq!(
            sk[1],
            PathBuf::from(
                "/Applications/Xcode-27.2.app/Contents/SharedFrameworks/SimulatorKit.framework/SimulatorKit"
            )
        );
    }
}

#[cfg(test)]
mod shard_tests {
    use super::*;

    #[test]
    fn a_held_lock_is_waited_for_only_until_the_deadline() {
        let m = Mutex::new(1);
        let held = m.lock().unwrap();
        assert!(lock_until(&m, Duration::from_millis(20)).is_none());
        drop(held);
        assert_eq!(*lock_until(&m, Duration::from_millis(20)).unwrap(), 1);
    }

    #[test]
    fn a_poisoned_lock_is_taken_over() {
        let m = std::sync::Arc::new(Mutex::new(7));
        let m2 = std::sync::Arc::clone(&m);
        let _ = std::thread::spawn(move || {
            let _g = m2.lock().unwrap();
            panic!("poison");
        })
        .join();
        assert_eq!(*lock_until(&m, Duration::from_millis(20)).unwrap(), 7);
    }

    #[test]
    fn simulators_have_independent_hid_locks() {
        let pool = NativeHidPool::new();
        let a = SimUdid::parse("550e8400-e29b-41d4-a716-446655440001").unwrap();
        let b = SimUdid::parse("550e8400-e29b-41d4-a716-446655440002").unwrap();
        let shard_a = pool.shard(&a);
        let _busy_a = shard_a.lock().unwrap();
        // A gesture holding simulator A's connection does not block simulator B.
        let shard_b = pool.shard(&b);
        assert!(lock_until(&shard_b, Duration::from_millis(20)).is_some());
        // The same simulator's shard is shared, so its gestures stay ordered.
        assert!(std::sync::Arc::ptr_eq(&shard_a, &pool.shard(&a)));
        assert!(lock_until(&pool.shard(&a), Duration::from_millis(20)).is_none());
        // Pool bookkeeping does not wait on a busy shard.
        assert_eq!(pool.warm_count(), 1);
        assert!(!pool.invalidate_if_stale(&a));
    }
}
