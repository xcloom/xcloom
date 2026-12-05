use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(unix)]
pub(super) fn copy_symlink(src: &Path, dst: &Path) -> Result<()> {
    let target = fs::read_link(src)?;
    std::os::unix::fs::symlink(&target, dst)?;
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn copy_symlink(src: &Path, dst: &Path) -> Result<()> {
    fs::copy(src, dst)?;
    Ok(())
}

pub(super) fn append_dyld_insert_env(_env: &mut Vec<(String, String)>, _dylib: &Path) {}

pub(super) fn compile_repro_shim_dylib_for_platform(
    _output_dylib: &Path,
    platform: &str,
) -> Result<PathBuf> {
    bail!(
        "compiling libXCLoomReproShim.dylib for platform '{platform}' requires macOS with Apple clang"
    )
}

pub(super) fn compile_sqlite_trace_dylib_for_platform(
    _output_dylib: &Path,
    platform: &str,
) -> Result<PathBuf> {
    bail!(
        "compiling libXCLoomSqliteTrace.dylib for platform '{platform}' requires macOS with Apple clang"
    )
}
