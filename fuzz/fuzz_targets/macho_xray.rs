//! Deep Mach-O analysis in `xcloom-xray` (load commands, function-size attribution, ARM64 call graph /
//! Swift & ObjC metadata reachability) and fat-slice thinning / linkage classification in
//! `xcloom-direct::xcframework`.
#![no_main]
use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = xcloom_xray::macho_deep::is_probably_macho(data);
    let _ = xcloom_xray::inspect_macho_deep("Fuzz.app/Fuzz", data);
    let _ = xcloom_xray::code_size::attribute_macho_code(
        data,
        &xcloom_xray::code_size::DsymIndex::empty(),
        16,
    );
    let _ = xcloom_xray::extract_macho_reachability_graph(data);
    let empty = HashSet::new();
    let _ = xcloom_xray::analyze_macho_reachability(data, &empty, &empty);
    let _ = xcloom_direct::xcframework::classify_binary_linkage_bytes(data, true, "arm64");
    let _ = xcloom_direct::xcframework::extract_thin_macho_slice_bytes(data, "arm64");
});
