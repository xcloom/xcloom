//! Shared helpers for the XCLoom fuzz targets.
//!
//! Several parsers are only reachable through `pub fn ...(path: &Path)` entry points, so targets
//! write the fuzz input into a per-process scratch directory under `std::env::temp_dir()` and
//! call the path-based API. Files are overwritten on every iteration; nothing is left in the repo.

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

fn scratch_root() -> &'static PathBuf {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("xcloom-fuzz-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create fuzz scratch dir");
        dir
    })
}

/// Write `data` to `<scratch>/<name>` (truncating) and return the path.
pub fn scratch_file(name: &str, data: &[u8]) -> PathBuf {
    let p = scratch_root().join(name);
    fs::write(&p, data).expect("write fuzz scratch file");
    p
}

/// Return a fresh, empty directory `<scratch>/<name>` (removed and recreated each call).
pub fn scratch_dir(name: &str) -> PathBuf {
    let p = scratch_root().join(name);
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create fuzz scratch subdir");
    p
}

/// Split `data` at a position chosen by its first byte (for targets that need two inputs).
pub fn split_by_first_byte(data: &[u8]) -> (&[u8], &[u8]) {
    match data.split_first() {
        None => (&[], &[]),
        Some((&b, rest)) => {
            let at = (b as usize).min(rest.len());
            rest.split_at(at)
        }
    }
}
