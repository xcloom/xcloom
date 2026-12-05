//! Pure-Rust verification of an existing (untrusted) Mach-O code signature:
//! `CS_SuperBlob` / `CodeDirectory` / entitlements slots / CMS blob via
//! `xcloom_sign::verify_signature_pure` (path-only API, input written to a scratch file).
#![no_main]
use libfuzzer_sys::fuzz_target;
use xcloom_fuzz::scratch_file;

fuzz_target!(|data: &[u8]| {
    let p = scratch_file("verify_signature.bin", data);
    let _ = xcloom_sign::verify_signature_pure(&p);
});
