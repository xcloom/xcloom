//! `X8` CAS record and action-cache (`X8KV`) envelope decoders (`xcloom_cas::codec`), fed by the
//! Unix-socket gRPC server and the S3 write-behind tier.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xcloom_cas::codec;

fuzz_target!(|data: &[u8]| {
    let _ = codec::decode_x8_cas_record(data);
    let _ = codec::decode_x8_action_cache(data);
});
