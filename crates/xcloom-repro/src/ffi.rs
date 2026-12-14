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
#[path = "ffi_tests.rs"]
mod tests;
