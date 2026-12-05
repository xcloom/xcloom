//! Safe Rust wrapper around `capture_macos.m` (ARC + `@try/@catch` + `@autoreleasepool`
//! CoreSimulator `IOSurface` framebuffer bridge).
//!
//! Features:
//! - Resolves `"booted"` strictly (`booted_count == 1`) to its canonical UUID BEFORE caching so
//!   no entry is ever cached under literal `"BOOTED"`.
//! - Per-`(dev_dir, canonical_udid, display)` slot mutexes (`Arc<Mutex<SlotState>>`) so concurrent
//!   captures across different simulators or displays never serialize on a global lock.
//! - Short-TTL (5s) negative cache for persistent unsupported states (landscape orientation,
//!   non-sRGB when required, unsupported surface format), cleared on `invalidate_native_capture`.
//! - Tracks live `DEVELOPER_DIR` / `/var/db/xcode_select_link` without freezing `xcode-select -p`
//!   for process lifetime.

use crate::boot::SimDisplayTarget;
use crate::capture::{active_developer_dir_for_capture, convert_surface_buffer_to_rgba};
use crate::png_diff::RgbaImage;
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const XCLOOM_CAP_OK: i32 = 0;
const XCLOOM_CAP_ERR_STALE: i32 = 1;
const XCLOOM_CAP_ERR_UNSUPPORTED: i32 = 2;

const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(5);

#[repr(C)]
struct XCLoomSimRawFrame {
    pixels: *mut u8,
    len: usize,
    width: u32,
    height: u32,
    bytes_per_row: usize,
    pixel_format: u32,
}

impl Default for XCLoomSimRawFrame {
    fn default() -> Self {
        Self {
            pixels: std::ptr::null_mut(),
            len: 0,
            width: 0,
            height: 0,
            bytes_per_row: 0,
            pixel_format: 0,
        }
    }
}

unsafe extern "C" {
    fn xcloom_sim_capture_resolve_udid(
        udid_or_booted: *const c_char,
        dev_dir_cstr: *const c_char,
        out_udid: *mut c_char,
        out_udid_cap: usize,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> i32;

    fn xcloom_sim_capture_open(
        canonical_udid_cstr: *const c_char,
        display_opt_cstr: *const c_char,
        dev_dir_cstr: *const c_char,
        out_handle: *mut *mut c_void,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> i32;

    fn xcloom_sim_capture_read_frame(
        raw_handle: *mut c_void,
        require_srgb: i32,
        out_frame: *mut XCLoomSimRawFrame,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> i32;

    fn xcloom_sim_capture_close(raw_handle: *mut c_void);
    fn xcloom_sim_capture_free_buffer(ptr: *mut u8);
}

struct NativeHandle(*mut c_void);

// SAFETY: Access to each `NativeHandle` is serialized by its per-key `Mutex<SlotState>`, and
// `capture_macos.m` retains ARC-managed CoreSimulator XPC proxy objects safe across threads.
unsafe impl Send for NativeHandle {}

impl Drop for NativeHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                xcloom_sim_capture_close(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

struct OwnedRawFrame(XCLoomSimRawFrame);

impl Drop for OwnedRawFrame {
    fn drop(&mut self) {
        if !self.0.pixels.is_null() {
            unsafe {
                xcloom_sim_capture_free_buffer(self.0.pixels);
            }
            self.0.pixels = std::ptr::null_mut();
        }
    }
}

#[derive(Default)]
struct SlotState {
    handle: Option<NativeHandle>,
    negative_until: Option<Instant>,
    negative_reason: Option<String>,
}

type CacheKey = (String, String, String);
type SlotMap = HashMap<CacheKey, Arc<Mutex<SlotState>>>;

static CAPTURE_SLOTS: OnceLock<Mutex<SlotMap>> = OnceLock::new();

fn slot_map() -> &'static Mutex<SlotMap> {
    CAPTURE_SLOTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_recovering<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn c_err_string(buf: &[u8]) -> String {
    unsafe { CStr::from_ptr(buf.as_ptr().cast()) }
        .to_string_lossy()
        .trim()
        .to_string()
}

fn native_capture_disabled_by_env() -> bool {
    std::env::var("XCLOOM_SIM_NATIVE_CAPTURE")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .is_some_and(|v| matches!(v.as_str(), "0" | "false" | "off" | "no"))
}

fn resolve_canonical_udid(udid_or_booted: &str, dev_dir: &str) -> Result<String> {
    let q_c = CString::new(udid_or_booted.trim())
        .map_err(|_| anyhow::anyhow!("simulator UDID contains NUL byte"))?;
    let dev_c =
        CString::new(dev_dir).map_err(|_| anyhow::anyhow!("DEVELOPER_DIR contains NUL byte"))?;
    let mut out_udid = [0u8; 64];
    let mut err_buf = [0u8; 512];
    let rc = unsafe {
        xcloom_sim_capture_resolve_udid(
            q_c.as_ptr(),
            dev_c.as_ptr(),
            out_udid.as_mut_ptr().cast(),
            out_udid.len(),
            err_buf.as_mut_ptr().cast(),
            err_buf.len(),
        )
    };
    if rc != XCLOOM_CAP_OK {
        bail!("{}", c_err_string(&err_buf));
    }
    let resolved = c_err_string(&out_udid).to_ascii_uppercase();
    if resolved.is_empty() || resolved == "BOOTED" {
        bail!("failed resolving canonical simulator UUID");
    }
    Ok(resolved)
}

fn open_handle(
    canonical_udid: &str,
    norm_display: &str,
    dev_dir: &str,
) -> std::result::Result<NativeHandle, (i32, String)> {
    let udid_c = CString::new(canonical_udid)
        .map_err(|_| (XCLOOM_CAP_ERR_UNSUPPORTED, "invalid UDID".to_string()))?;
    let disp_c = if norm_display.is_empty() {
        None
    } else {
        Some(
            CString::new(norm_display)
                .map_err(|_| (XCLOOM_CAP_ERR_UNSUPPORTED, "invalid display".to_string()))?,
        )
    };
    let dev_c = CString::new(dev_dir)
        .map_err(|_| (XCLOOM_CAP_ERR_UNSUPPORTED, "invalid dev_dir".to_string()))?;

    let mut raw: *mut c_void = std::ptr::null_mut();
    let mut err_buf = [0u8; 512];
    let rc = unsafe {
        xcloom_sim_capture_open(
            udid_c.as_ptr(),
            disp_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            dev_c.as_ptr(),
            &mut raw,
            err_buf.as_mut_ptr().cast(),
            err_buf.len(),
        )
    };
    if rc != XCLOOM_CAP_OK || raw.is_null() {
        return Err((rc, c_err_string(&err_buf)));
    }
    Ok(NativeHandle(raw))
}

fn read_handle_rgba(
    handle: &NativeHandle,
    require_srgb: bool,
) -> std::result::Result<RgbaImage, (i32, String)> {
    let mut raw = OwnedRawFrame(XCLoomSimRawFrame::default());
    let mut err_buf = [0u8; 512];
    let rc = unsafe {
        xcloom_sim_capture_read_frame(
            handle.0,
            i32::from(require_srgb),
            &mut raw.0,
            err_buf.as_mut_ptr().cast(),
            err_buf.len(),
        )
    };
    if rc != XCLOOM_CAP_OK {
        return Err((rc, c_err_string(&err_buf)));
    }
    if raw.0.pixels.is_null() || raw.0.len == 0 {
        return Err((
            XCLOOM_CAP_ERR_STALE,
            "native read returned empty buffer".to_string(),
        ));
    }
    let slice = unsafe { std::slice::from_raw_parts(raw.0.pixels, raw.0.len) };
    convert_surface_buffer_to_rgba(
        slice,
        raw.0.width,
        raw.0.height,
        raw.0.bytes_per_row,
        raw.0.pixel_format,
        true,
    )
    .map_err(|e| (XCLOOM_CAP_ERR_UNSUPPORTED, format!("{e:#}")))
}

/// Remove cached CoreSimulator capture handles and negative-cache entries for `udid`
/// (called after fold/unfold/rotate transitions).
pub(crate) fn invalidate_native_capture(udid: &str) {
    let norm = udid.trim().to_ascii_uppercase();
    let slots_to_clear: Vec<Arc<Mutex<SlotState>>> = {
        let mut map = lock_recovering(slot_map());
        let mut matching = Vec::new();
        map.retain(|(_, k_udid, _), slot| {
            if k_udid == &norm {
                matching.push(Arc::clone(slot));
                false
            } else {
                true
            }
        });
        matching
    };
    for slot in slots_to_clear {
        let mut st = lock_recovering(&slot);
        st.handle = None;
        st.negative_until = None;
        st.negative_reason = None;
    }
}

/// Capture an RGBA8 framebuffer directly from CoreSimulator's live `IOSurface`.
///
/// - When `require_srgb` is `false` (same-source settle delta polling), reads raw unmasked
///   `framebufferSurface` pixels directly (~0.55ms warm).
/// - When `require_srgb` is `true`, verifies `kIOSurfaceColorSpace == kCGColorSpaceSRGB`, failing
///   closed to `simctl` for Display P3 / wide-gamut surfaces.
pub(crate) fn capture_native_rgba(
    udid: &str,
    display: Option<SimDisplayTarget>,
    require_srgb: bool,
) -> Result<RgbaImage> {
    if native_capture_disabled_by_env() {
        bail!("native CoreSimulator capture disabled via XCLOOM_SIM_NATIVE_CAPTURE");
    }
    let dev_dir = active_developer_dir_for_capture();
    let canonical_udid = resolve_canonical_udid(udid, &dev_dir)?;
    let norm_disp = display
        .map(SimDisplayTarget::simctl_arg)
        .unwrap_or_default();
    let key: CacheKey = (dev_dir.clone(), canonical_udid.clone(), norm_disp.clone());

    let slot = {
        let mut map = lock_recovering(slot_map());
        Arc::clone(
            map.entry(key)
                .or_insert_with(|| Arc::new(Mutex::new(SlotState::default()))),
        )
    };

    let mut st = lock_recovering(&slot);
    let now = Instant::now();
    if let Some(until) = st.negative_until {
        if now < until {
            let reason = st
                .negative_reason
                .as_deref()
                .unwrap_or("native capture temporarily unsupported for this display");
            bail!("{reason}");
        }
        st.negative_until = None;
        st.negative_reason = None;
    }

    // Fast path: reuse warm retained handle if present.
    if let Some(ref handle) = st.handle {
        match read_handle_rgba(handle, require_srgb) {
            Ok(img) => return Ok(img),
            Err((XCLOOM_CAP_ERR_UNSUPPORTED, msg)) => {
                st.handle = None;
                st.negative_until = Some(Instant::now() + NEGATIVE_CACHE_TTL);
                st.negative_reason = Some(msg.clone());
                bail!("{msg}");
            }
            Err((XCLOOM_CAP_ERR_STALE, _)) => {
                st.handle = None;
            }
            Err((_, msg)) => {
                st.handle = None;
                bail!("{msg}");
            }
        }
    }

    // Slow path (once per process/device/display): open fresh retained handle and read frame.
    let handle = match open_handle(&canonical_udid, &norm_disp, &dev_dir) {
        Ok(h) => h,
        Err((XCLOOM_CAP_ERR_UNSUPPORTED, msg)) => {
            st.negative_until = Some(Instant::now() + NEGATIVE_CACHE_TTL);
            st.negative_reason = Some(msg.clone());
            bail!("{msg}");
        }
        Err((_, msg)) => bail!("{msg}"),
    };

    match read_handle_rgba(&handle, require_srgb) {
        Ok(img) => {
            st.handle = Some(handle);
            Ok(img)
        }
        Err((XCLOOM_CAP_ERR_UNSUPPORTED, msg)) => {
            st.negative_until = Some(Instant::now() + NEGATIVE_CACHE_TTL);
            st.negative_reason = Some(msg.clone());
            bail!("{msg}");
        }
        Err((_, msg)) => bail!("{msg}"),
    }
}
