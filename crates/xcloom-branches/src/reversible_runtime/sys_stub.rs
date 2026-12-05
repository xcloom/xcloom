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

pub(super) fn compile_branch_runtime_dylib_for_platform(
    _output_dylib: &Path,
    platform: &str,
) -> Result<PathBuf> {
    bail!(
        "compiling libXCLoomBranchRuntime.dylib for platform '{platform}' requires macOS Apple clang"
    )
}
