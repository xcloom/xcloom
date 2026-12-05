//! `VXB1` Zstd blob batch decoder (`xcloom_core::batch_codec`), fed by remote workers / CAS peers.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xcloom_core::batch_codec::decode_blob_batch_with_limits;

fuzz_target!(|data: &[u8]| {
    let _ = decode_blob_batch_with_limits(data, 64, 4 << 20);
});
