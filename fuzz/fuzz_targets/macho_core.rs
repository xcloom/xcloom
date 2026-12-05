//! Mach-O / fat header, load-command, `LC_BUILD_VERSION`, `LC_UUID`, `CS_SuperBlob`
//! and Guideline 2.5.2 marker parsing in `xcloom_core::macho`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xcloom_core::macho;
use xcloom_fuzz::scratch_file;

fuzz_target!(|data: &[u8]| {
    let _ = macho::parse_macho_bytes(data);
    let _ = macho::parse_macho_build_versions(data);
    let _ = macho::scan_macho_appstore_252_markers(data);

    // Path-only entry points (bounded File + Seek readers).
    let p = scratch_file("macho_core.bin", data);
    let _ = macho::is_macho_or_fat_file(&p);
    let _ = macho::macho_file_archs(&p);
    let _ = macho::parse_macho_uuids(&p);
    let _ = macho::macho_file_build_versions(&p);
    let _ = macho::extract_macho_superblob_metadata(&p);
    let _ = macho::scan_macho_file_appstore_252_markers(&p);
});
