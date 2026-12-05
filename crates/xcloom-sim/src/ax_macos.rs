//! Safe Rust wrapper around `ax_macos.m`: native macOS CoreSimulator +
//! `AccessibilityPlatformTranslation` (`AXPTranslator`) UI tree and hit-test bridge with zero
//! `axe` subprocess dependency.

use crate::capture::active_developer_dir_for_capture;
use crate::display::SimDisplayTarget;
use anyhow::{bail, Context, Result};
use std::ffi::{c_char, CStr, CString};

const XCLOOM_AX_OK: i32 = 0;

unsafe extern "C" {
    fn xcloom_sim_ax_is_available(dev_dir_cstr: *const c_char) -> i32;

    fn xcloom_sim_ax_describe_ui(
        canonical_udid_cstr: *const c_char,
        display_id: u32,
        dev_dir_cstr: *const c_char,
        timeout_ms: u64,
        out_json: *mut *mut c_char,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> i32;

    fn xcloom_sim_ax_hit_test(
        canonical_udid_cstr: *const c_char,
        x: f64,
        y: f64,
        display_id: u32,
        dev_dir_cstr: *const c_char,
        timeout_ms: u64,
        out_json: *mut *mut c_char,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> i32;

    fn xcloom_sim_ax_free_string(ptr: *mut c_char);
}

struct OwnedCString(*mut c_char);

impl OwnedCString {
    fn to_string_lossy(&self) -> String {
        if self.0.is_null() {
            return String::new();
        }
        unsafe { CStr::from_ptr(self.0) }
            .to_string_lossy()
            .into_owned()
    }
}

impl Drop for OwnedCString {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { xcloom_sim_ax_free_string(self.0) };
            self.0 = std::ptr::null_mut();
        }
    }
}

fn c_err_string(buf: &[u8]) -> String {
    unsafe { CStr::from_ptr(buf.as_ptr().cast()) }
        .to_string_lossy()
        .trim()
        .to_string()
}

fn native_ax_disabled_by_env() -> bool {
    std::env::var("XCLOOM_SIM_NATIVE_AX")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .is_some_and(|v| matches!(v.as_str(), "0" | "false" | "off" | "no"))
}

/// Returns `true` when CoreSimulator + `AccessibilityPlatformTranslation` can be loaded on this host.
pub fn is_native_sim_ax_available() -> bool {
    if native_ax_disabled_by_env() {
        return false;
    }
    let dev_dir = active_developer_dir_for_capture();
    let Ok(dev_c) = CString::new(dev_dir.as_str()) else {
        return false;
    };
    unsafe { xcloom_sim_ax_is_available(dev_c.as_ptr()) != 0 }
}

/// Capture the raw accessibility hierarchy JSON for a booted simulator directly through
/// CoreSimulator + `AXPTranslator` without spawning `axe`.
pub fn describe_ui_json(
    canonical_udid: &str,
    display: Option<SimDisplayTarget>,
    timeout_ms: u64,
) -> Result<String> {
    if native_ax_disabled_by_env() {
        bail!("native CoreSimulator accessibility disabled via XCLOOM_SIM_NATIVE_AX=0");
    }
    let udid_c = CString::new(canonical_udid.trim()).context("simulator UDID contains NUL byte")?;
    let dev_dir = active_developer_dir_for_capture();
    let dev_c = CString::new(dev_dir.as_str()).context("DEVELOPER_DIR contains NUL byte")?;
    let display_id = crate::display::ax_display_index_for_udid(canonical_udid, display)?;

    let mut out_ptr: *mut c_char = std::ptr::null_mut();
    let mut err_buf = [0u8; 512];
    let rc = unsafe {
        xcloom_sim_ax_describe_ui(
            udid_c.as_ptr(),
            display_id,
            dev_c.as_ptr(),
            timeout_ms,
            &mut out_ptr,
            err_buf.as_mut_ptr().cast(),
            err_buf.len(),
        )
    };
    let owned = OwnedCString(out_ptr);
    if rc != XCLOOM_AX_OK {
        bail!("{}", c_err_string(&err_buf));
    }
    let json = owned.to_string_lossy();
    if json.trim().is_empty() {
        bail!("native CoreSimulator accessibility returned empty JSON");
    }
    Ok(json)
}

/// Hit-test the point `(x, y)` of translator display `ax_display_id` on a booted simulator
/// directly through CoreSimulator + `AXPTranslator` without spawning `axe`. The point is in that
/// display's hit-test space; [`crate::hit_test::HitTester`] maps UI points into it.
pub fn hit_test_point_json(
    canonical_udid: &str,
    x: f64,
    y: f64,
    ax_display_id: u32,
    timeout_ms: u64,
) -> Result<serde_json::Value> {
    if native_ax_disabled_by_env() {
        bail!("native CoreSimulator accessibility disabled via XCLOOM_SIM_NATIVE_AX=0");
    }
    let udid_c = CString::new(canonical_udid.trim()).context("simulator UDID contains NUL byte")?;
    let dev_dir = active_developer_dir_for_capture();
    let dev_c = CString::new(dev_dir.as_str()).context("DEVELOPER_DIR contains NUL byte")?;
    let display_id = ax_display_id;

    let mut out_ptr: *mut c_char = std::ptr::null_mut();
    let mut err_buf = [0u8; 512];
    let rc = unsafe {
        xcloom_sim_ax_hit_test(
            udid_c.as_ptr(),
            x,
            y,
            display_id,
            dev_c.as_ptr(),
            timeout_ms,
            &mut out_ptr,
            err_buf.as_mut_ptr().cast(),
            err_buf.len(),
        )
    };
    let owned = OwnedCString(out_ptr);
    if rc != XCLOOM_AX_OK {
        bail!("{}", c_err_string(&err_buf));
    }
    serde_json::from_str(&owned.to_string_lossy())
        .context("parsing native CoreSimulator AX hit-test JSON")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "oracle-tests")]
    #[test]
    fn native_sim_ax_loads_and_reports_clean_error_for_nonexistent_udid() {
        assert!(
            is_native_sim_ax_available(),
            "expected CoreSimulator + AccessibilityPlatformTranslation to be loadable on macOS"
        );
        let err = describe_ui_json("00000000-0000-0000-0000-000000000000", None, 1000)
            .expect_err("nonexistent UDID must return clean error");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("not found") || msg.contains("not Booted"),
            "unexpected error for nonexistent UDID: {msg}"
        );
    }

    #[test]
    fn named_displays_map_to_ax_display_indexes_without_a_lookup() {
        let udid = "00000000-0000-0000-0000-000000000000";
        let idx = |t| crate::display::ax_display_index_for_udid(udid, t).unwrap();
        assert_eq!(idx(None), 0);
        assert_eq!(idx(Some(SimDisplayTarget::Primary)), 0);
        assert_eq!(idx(Some(SimDisplayTarget::Primary1)), 1);
    }
}
