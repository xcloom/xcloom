//! No-follow, confinement-checked file staging inside simulator app containers.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Verify `container_root` and its immediate child `subdir` are real non-symlink directories
/// (creating `subdir` with `fs::create_dir` if absent) and strictly confined under `container_root`.
pub(crate) fn ensure_confined_non_symlink_subdir(
    container_root: &Path,
    subdir: &str,
) -> Result<PathBuf> {
    if subdir.is_empty()
        || subdir.contains('/')
        || subdir.contains('\\')
        || subdir.contains('\0')
        || subdir == "."
        || subdir == ".."
    {
        bail!("invalid container subdirectory name '{subdir}'");
    }
    let root_meta = fs::symlink_metadata(container_root)
        .with_context(|| format!("stat container root {}", container_root.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        bail!(
            "container root is not a real non-symlink directory: {}",
            container_root.display()
        );
    }
    let canonical_root = fs::canonicalize(container_root)
        .with_context(|| format!("canonicalizing container root {}", container_root.display()))?;

    let target_dir = container_root.join(subdir);
    match fs::symlink_metadata(&target_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&target_dir)
                .with_context(|| format!("creating container subdir {}", target_dir.display()))?;
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("stat container subdir {}", target_dir.display()));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to write into symlink container subdirectory '{}'",
                    target_dir.display()
                );
            }
            if !meta.is_dir() {
                bail!(
                    "expected directory at container subdirectory '{}'",
                    target_dir.display()
                );
            }
        }
    }

    let canonical_sub = fs::canonicalize(&target_dir)
        .with_context(|| format!("canonicalizing container subdir {}", target_dir.display()))?;
    if !canonical_sub.starts_with(&canonical_root) {
        bail!(
            "container subdirectory '{}' escapes container root '{}'",
            target_dir.display(),
            container_root.display()
        );
    }
    Ok(canonical_sub)
}

/// Write `bytes` to `dir.join(file_name)` without ever following symlinks (`symlink_metadata`
/// pre-check plus kernel-enforced `O_NOFOLLOW | O_CREAT | O_EXCL`).
pub(crate) fn stage_file_into_confined_dir_nofollow(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<PathBuf> {
    if file_name.is_empty()
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains('\0')
        || file_name == "."
        || file_name == ".."
    {
        bail!("invalid staged filename '{file_name}'");
    }
    let dir_meta = fs::symlink_metadata(dir)
        .with_context(|| format!("stat staging directory {}", dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        bail!(
            "refusing to stage file into symlink or non-directory '{}'",
            dir.display()
        );
    }

    let target = dir.join(file_name);
    match fs::symlink_metadata(&target) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("stat staging target {}", target.display()))
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to write through symlink inside container tmp: {}",
                    target.display()
                );
            }
            if meta.is_dir() {
                bail!(
                    "refusing to overwrite directory inside container tmp: {}",
                    target.display()
                );
            }
            fs::remove_file(&target)
                .with_context(|| format!("removing prior staged file {}", target.display()))?;
        }
    }

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&target).with_context(|| {
        format!(
            "creating staged file with O_NOFOLLOW|O_CREAT|O_EXCL: {}",
            target.display()
        )
    })?;
    file.write_all(bytes)
        .with_context(|| format!("writing staged file {}", target.display()))?;
    file.flush()
        .with_context(|| format!("flushing staged file {}", target.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions on {}", target.display()))?;
    }
    Ok(target)
}

#[cfg(target_os = "macos")]
pub(super) fn create_empty_file_nofollow_excl(
    dir: &Path,
    file_name: &str,
    mode: u32,
) -> Result<PathBuf> {
    stage_file_into_confined_dir_nofollow(dir, file_name, &[], mode)
}

#[cfg(target_os = "macos")]
pub(super) fn remove_regular_file_nofollow_best_effort(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return false;
            }
            match fs::remove_file(path) {
                Ok(()) => true,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
                Err(_) => false,
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
