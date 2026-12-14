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
        xcloom_repro_scrub_json_utf8(scrubbed_str.as_ptr(), scrubbed_str.len(), &mut rescrub_len)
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
