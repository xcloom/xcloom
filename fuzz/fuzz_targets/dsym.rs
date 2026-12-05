//! dSYM Mach-O + DWARF (`gimli`) + `LC_SYMTAB` loading and address symbolication in `xcloom-sym`
//! (path-only API, input written to a scratch file).
#![no_main]
use libfuzzer_sys::fuzz_target;
use xcloom_fuzz::scratch_file;
use xcloom_sym::{DsymIndex, LoadedDsymSlice};

const ADDRS: [u64; 10] = [
    0,
    1,
    0x4000,
    0x1_0000_0000,
    0x1_0000_3f00,
    0x1_0000_4000,
    0x1_0000_8000,
    0x10_0000,
    u64::MAX,
    0x8000_0001_0000_4000,
];

fuzz_target!(|data: &[u8]| {
    let p = scratch_file("dsym.dwarf", data);
    if let Ok(slices) = LoadedDsymSlice::load_from_macho_file(&p) {
        for s in slices.iter().take(4) {
            let _ = s.symbolicate_runtime_address(0x1_0000_4000, 0x1_0000_0000);
            let _ = s.symbolicate_batch_runtime_addresses(&ADDRS, 0x1_0000_0000);
            let _ = s.symbolicate_batch_runtime_addresses(&ADDRS, 0);
        }
    }
    if let Ok(idx) = DsymIndex::load(&p) {
        let _ = idx.symbolicate_batch_runtime_addresses(&ADDRS[..4], 0x1_0000_0000);
    }
});
