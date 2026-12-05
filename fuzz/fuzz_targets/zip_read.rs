//! ZIP / ZIP64 central-directory + local-header reader (`xcloom_core::zip_read`, path-only API).
#![no_main]
use libfuzzer_sys::fuzz_target;
use xcloom_core::zip_read::ZipArchiveReader;
use xcloom_fuzz::scratch_file;

fuzz_target!(|data: &[u8]| {
    let p = scratch_file("zip_read.zip", data);
    let Ok(mut z) = ZipArchiveReader::open(&p) else { return };
    let entries: Vec<_> = z.entries().iter().take(64).cloned().collect();
    for e in &entries {
        let _ = e.is_dir();
        let _ = e.is_symlink();
        let _ = z.read_member_bytes_bounded(e, 1 << 20);
    }
});
