//! C FFI surface exposing the canonical `xcloom_repro::scrubber` engine to iOS/C callers
//! so `.dev` on-device flight recorders never maintain a second scrubber implementation.

use crate::scrubber::scrub_json_str_if_valid;
use std::panic::catch_unwind;
use std::ptr;

/// Canonical C header declaring the exact 3-arg / 1-arg ABI exported by this module.
/// Swift `dlsym` callers (`hot_agent_edge_handle.swift`) must match these prototypes verbatim.
pub const XCLOOM_REPRO_FFI_C_HEADER: &str = "\
#include <stddef.h>\n\
#include <stdint.h>\n\
uint8_t *xcloom_repro_scrub_json_utf8(const uint8_t *input_ptr, size_t input_len, size_t *out_len);\n\
void xcloom_repro_free_buf(uint8_t *buf);\n";

/// Scrub sensitive JSON keys, headers, URLs, and embedded bearer/JWT/API tokens in a UTF-8
/// byte slice using a fresh CSPRNG `ScrubContext`.
///
/// Returns a `libc::malloc`-allocated NUL-terminated UTF-8 buffer (writing the byte length
/// excluding the trailing NUL to `*out_len` when `out_len` is non-null), or `NULL` on null
/// input, invalid UTF-8, or allocation failure. Free the returned pointer with `xcloom_repro_free_buf`.
///
/// # Safety
/// - When `input_len > 0`, `input_ptr` must point to `input_len` readable initialized bytes.
/// - When `out_len` is non-null, it must point to a writable `usize`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xcloom_repro_scrub_json_utf8(
    input_ptr: *const u8,
    input_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if !out_len.is_null() {
        unsafe { *out_len = 0 };
    }
    if input_ptr.is_null() && input_len > 0 {
        return ptr::null_mut();
    }

    let raw_bytes: &[u8] = if input_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(input_ptr, input_len) }
    };

    let Ok(utf8_str) = std::str::from_utf8(raw_bytes) else {
        return ptr::null_mut();
    };

    let Ok(scrubbed) = catch_unwind(|| scrub_json_str_if_valid(utf8_str)) else {
        return ptr::null_mut();
    };

    let out_bytes = scrubbed.as_bytes();
    let Some(alloc_size) = out_bytes.len().checked_add(1) else {
        return ptr::null_mut();
    };

    let buf = unsafe { libc::malloc(alloc_size) as *mut u8 };
    if buf.is_null() {
        return ptr::null_mut();
    }

    unsafe {
        if !out_bytes.is_empty() {
            ptr::copy_nonoverlapping(out_bytes.as_ptr(), buf, out_bytes.len());
        }
        *buf.add(out_bytes.len()) = 0;
        if !out_len.is_null() {
            *out_len = out_bytes.len();
        }
    }
    buf
}

/// Free a buffer previously returned by `xcloom_repro_scrub_json_utf8`. Passing `NULL` is a safe no-op.
///
/// # Safety
/// `buf` must be either `NULL` or a pointer returned by `xcloom_repro_scrub_json_utf8` that has
/// not yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xcloom_repro_free_buf(buf: *mut u8) {
    if !buf.is_null() {
        unsafe { libc::free(buf.cast()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scrubber::REDACTED_PREFIX;

    #[test]
    fn ffi_scrubs_json_and_text_utf8_and_handles_null_or_invalid_utf8_safely() {
        let input = r#"{"user":"alice","access_token":"secret-live-jwt-999","pin":4321}"#;
        let mut out_len = 0usize;
        let ptr = unsafe {
            xcloom_repro_scrub_json_utf8(input.as_ptr(), input.len(), &mut out_len as *mut usize)
        };
        assert!(!ptr.is_null());
        assert!(out_len > 0);

        let scrubbed_str = unsafe {
            let slice = std::slice::from_raw_parts(ptr, out_len);
            assert_eq!(*ptr.add(out_len), 0, "FFI buffer must be NUL-terminated");
            std::str::from_utf8(slice).unwrap().to_string()
        };
        unsafe { xcloom_repro_free_buf(ptr) };

        let parsed: serde_json::Value = serde_json::from_str(&scrubbed_str).unwrap();
        assert_eq!(parsed["user"], "alice");
        assert!(parsed["access_token"]
            .as_str()
            .unwrap()
            .starts_with(REDACTED_PREFIX));
        assert!(!scrubbed_str.contains("secret-live-jwt-999"));
        assert_ne!(parsed["pin"].as_i64().unwrap(), 4321);

        // Null input with positive length returns NULL safely.
        let mut bad_len = 99usize;
        let null_res = unsafe { xcloom_repro_scrub_json_utf8(ptr::null(), 4, &mut bad_len) };
        assert!(null_res.is_null());
        assert_eq!(bad_len, 0);

        // Invalid UTF-8 returns NULL safely.
        let invalid_utf8 = [0xffu8, 0xfeu8, 0xfdu8];
        let bad_utf8_res = unsafe {
            xcloom_repro_scrub_json_utf8(invalid_utf8.as_ptr(), invalid_utf8.len(), &mut bad_len)
        };
        assert!(bad_utf8_res.is_null());

        // Freeing NULL is a safe no-op.
        unsafe { xcloom_repro_free_buf(ptr::null_mut()) };

        // Empty input (both null and non-null pointer) returns a NUL-terminated buffer with len 0.
        let mut empty_len = 42usize;
        let empty_ptr = unsafe { xcloom_repro_scrub_json_utf8(ptr::null(), 0, &mut empty_len) };
        assert!(!empty_ptr.is_null());
        assert_eq!(empty_len, 0);
        assert_eq!(unsafe { *empty_ptr }, 0);
        unsafe { xcloom_repro_free_buf(empty_ptr) };

        // NULL out_len is tolerated safely.
        let no_len_ptr =
            unsafe { xcloom_repro_scrub_json_utf8(input.as_ptr(), input.len(), ptr::null_mut()) };
        assert!(!no_len_ptr.is_null());
        let no_len_cstr = unsafe { std::ffi::CStr::from_ptr(no_len_ptr.cast()) };
        let no_len_str = no_len_cstr.to_str().unwrap();
        assert!(!no_len_str.contains("secret-live-jwt-999"));
        assert!(no_len_str.contains(REDACTED_PREFIX));
        unsafe { xcloom_repro_free_buf(no_len_ptr) };

        // Re-scrubbing already-scrubbed output preserves XCLOOM_REDACTED_ tokens idempotently.
        let mut rescrub_len = 0usize;
        let rescrub_ptr = unsafe {
            xcloom_repro_scrub_json_utf8(
                scrubbed_str.as_ptr(),
                scrubbed_str.len(),
                &mut rescrub_len,
            )
        };
        assert!(!rescrub_ptr.is_null());
        let rescrub_str = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(rescrub_ptr, rescrub_len))
                .unwrap()
                .to_string()
        };
        unsafe { xcloom_repro_free_buf(rescrub_ptr) };
        let reparsed: serde_json::Value = serde_json::from_str(&rescrub_str).unwrap();
        assert_eq!(reparsed["access_token"], parsed["access_token"]);
    }
}
