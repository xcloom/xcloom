//! Apple `.ips` v1/v2 crash report parsing (`DsymIndex::symbolicate_ips_crash`) and symbol
//! cleanup helpers in `xcloom-sym`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xcloom_sym::DsymIndex;

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let idx = DsymIndex::empty();
    let _ = idx.symbolicate_ips_crash(&s);
    let _ = xcloom_sym::clean_symbol_name(&s);
    let _ = xcloom_sym::parse_hex_or_dec_u64(&s);
});
