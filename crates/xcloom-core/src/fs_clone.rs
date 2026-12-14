use anyhow::{bail, Context, Result};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Attempt an APFS `clonefile(2)` with `CLONE_NOFOLLOW` (`0x0001`) so symlinks are cloned as
/// symlinks rather than dereferenced.
///
/// Returns:
/// - `Ok(true)` when `clonefile(2)` succeeded on Apple platforms (macOS / iOS / visionOS),
/// - `Ok(false)` on non-Apple platforms or when Apple platforms return `EXDEV` / `ENOTSUP`
///   (caller should fall back to copying),
/// - `Err(io::Error)` on interior NUL bytes (`ErrorKind::InvalidInput`) or other OS errors.
#[cfg(target_vendor = "apple")]
pub fn try_apfs_clonefile_strict(src: &Path, dst: &Path) -> io::Result<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_src = CString::new(src.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("NUL byte in clonefile src path {}", src.display()),
        )
    })?;
    let c_dst = CString::new(dst.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("NUL byte in clonefile dst path {}", dst.display()),
        )
    })?;
    // CLONE_NOFOLLOW = 0x0001 so symlinks inside bundles are cloned as symlinks.
    let rc = unsafe { libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0x0001) };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EXDEV) | Some(libc::ENOTSUP) => Ok(false),
        _ => Err(err),
    }
}

/// Non-Apple stub: APFS `clonefile(2)` is unavailable, so callers fall back to copying.
#[cfg(not(target_vendor = "apple"))]
pub fn try_apfs_clonefile_strict(_src: &Path, _dst: &Path) -> io::Result<bool> {
    Ok(false)
}

/// Best-effort APFS `clonefile(2)` with `CLONE_NOFOLLOW` (`0x0001`).
/// Returns `true` iff `clonefile(2)` succeeded; any error or unsupported platform returns `false`.
pub fn try_apfs_clonefile(src: &Path, dst: &Path) -> bool {
    matches!(try_apfs_clonefile_strict(src, dst), Ok(true))
}

/// Normalize `path` to an absolute path by canonicalizing its deepest existing ancestor without
/// dereferencing a symlink at the final path component.
///
/// This distinguishes:
/// - true path aliases to the same directory entry (including via symlinked parent directories or
///   `/var` vs `/private/var`), which normalize to identical paths, from
/// - a distinct symlink `dst -> src` or hardlink `dst` sharing `(dev, ino)` with `src`, which
///   normalize to distinct paths so `clone_or_copy_entry` replaces `dst` with an independent CoW
///   clone instead of leaving downstream tools (`strip`/`codesign`/`chmod`) mutating CAS `src`.
pub fn normalize_entry_path_nofollow(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolving current working directory")?
            .join(path)
    };
    let mut cleaned = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                cleaned.pop();
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    let Some(leaf) = cleaned.file_name().map(|s| s.to_os_string()) else {
        return Ok(fs::canonicalize(&cleaned).unwrap_or(cleaned));
    };
    let mut parent = cleaned
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .to_path_buf();
    let mut tail = vec![leaf];
    loop {
        match fs::canonicalize(&parent) {
            Ok(canon_parent) => {
                let mut out = canon_parent;
                for part in tail.into_iter().rev() {
                    out.push(part);
                }
                return Ok(out);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                let Some(part) = parent.file_name().map(|s| s.to_os_string()) else {
                    let mut out = parent;
                    for part in tail.into_iter().rev() {
                        out.push(part);
                    }
                    return Ok(out);
                };
                tail.push(part);
                parent = parent
                    .parent()
                    .unwrap_or_else(|| Path::new("/"))
                    .to_path_buf();
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("canonicalizing ancestor of {}", path.display()));
            }
        }
    }
}

/// Clone a single file or directory tree in O(1) via APFS `clonefile(2)` when on the same APFS volume,
/// falling back to a recursive permission- and symlink-preserving copy across volumes or on Linux.
pub fn clone_or_copy_entry(src: &Path, dst: &Path) -> Result<()> {
    let src_meta = fs::symlink_metadata(src).with_context(|| format!("stat {}", src.display()))?;
    if src == dst {
        return Ok(());
    }
    let src_norm = normalize_entry_path_nofollow(src)?;
    let dst_norm = normalize_entry_path_nofollow(dst)?;
    if src_norm == dst_norm {
        return Ok(());
    }
    if src_meta.file_type().is_dir() && dst_norm.starts_with(&src_norm) {
        bail!(
            "refusing to clone directory {} into its own descendant {}",
            src.display(),
            dst.display()
        );
    }
    if let Ok(dst_meta) = fs::symlink_metadata(dst) {
        if dst_meta.file_type().is_dir() && src_norm.starts_with(&dst_norm) {
            bail!(
                "refusing to clone {} into ancestor directory {}",
                src.display(),
                dst.display()
            );
        }
        if dst_meta.file_type().is_dir() {
            fs::remove_dir_all(dst)?;
        } else {
            fs::remove_file(dst)?;
        }
    }
    if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    if try_apfs_clonefile(src, dst) {
        return Ok(());
    }
    copy_recursive_fallback(src, dst)
}

/// A fresh sibling path of `target` (same directory, so same filesystem for `rename(2)`).
/// Creates the parent directory.
pub fn sibling_temp_path(target: &Path, tag: &str) -> Result<PathBuf> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating parent directory {}", parent.display()))?;
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "entry".to_string());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok(parent.join(format!(
        ".{name}.xcloom-{tag}-{}-{nanos}",
        std::process::id()
    )))
}

/// Move the fully assembled `staging` directory to `target`. An existing `target` is swapped out
/// atomically (`renamex_np(RENAME_SWAP)` on macOS; rename-aside with rollback elsewhere) and only
/// deleted once the new directory is in place. `staging` must reside on the same filesystem as
/// `target`.
///
/// Once the swap/rename commits `target` in place, failure to clean up the replaced old directory
/// emits a warning rather than returning `Err`, so callers are never misled about a committed
/// replacement. On non-macOS platforms, if both commit and rollback renames fail, the backup
/// directory is preserved and its path is included in the returned error.
pub fn replace_dir_with_staged(staging: &Path, target: &Path) -> Result<()> {
    match fs::symlink_metadata(target) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return fs::rename(staging, target).with_context(|| {
                format!(
                    "moving {} into place at {}",
                    staging.display(),
                    target.display()
                )
            });
        }
        Err(err) => {
            return Err(err).with_context(|| format!("inspecting target {}", target.display()));
        }
        Ok(_) => {}
    }
    swap_staged_into_existing(staging, target)
}

#[cfg(target_os = "macos")]
fn swap_staged_into_existing(staging: &Path, target: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let from = CString::new(staging.as_os_str().as_bytes())?;
    let to = CString::new(target.as_os_str().as_bytes())?;
    // SAFETY: both arguments are valid NUL-terminated paths that outlive the call.
    let rc = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_SWAP) };
    if rc != 0 {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!(
                "atomically swapping {} with {}",
                staging.display(),
                target.display()
            )
        });
    }
    // `target` now holds the new directory and `staging` holds the replaced one.
    if let Err(err) = fs::remove_dir_all(staging) {
        eprintln!(
            "warning: replaced {} atomically, but removing previous directory {} failed: {err}",
            target.display(),
            staging.display()
        );
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn swap_staged_into_existing(staging: &Path, target: &Path) -> Result<()> {
    let backup = sibling_temp_path(target, "replaced")?;
    fs::rename(target, &backup).with_context(|| format!("moving {} aside", target.display()))?;
    if let Err(commit_err) = fs::rename(staging, target) {
        if let Err(rollback_err) = fs::rename(&backup, target) {
            bail!(
                "moving {} into place at {} failed ({commit_err}) and rollback failed ({rollback_err}); previous directory preserved at {}",
                staging.display(),
                target.display(),
                backup.display()
            );
        }
        return Err(commit_err).with_context(|| {
            format!(
                "moving {} into place at {}",
                staging.display(),
                target.display()
            )
        });
    }
    if let Err(err) = fs::remove_dir_all(&backup) {
        eprintln!(
            "warning: replaced {}, but removing backup directory {} failed: {err}",
            target.display(),
            backup.display()
        );
    }
    Ok(())
}

fn copy_recursive_fallback(src: &Path, dst: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(src).with_context(|| format!("stat {}", src.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        #[cfg(unix)]
        {
            let target = fs::read_link(src)?;
            std::os::unix::fs::symlink(&target, dst)?;
            return Ok(());
        }
        #[cfg(not(unix))]
        {
            fs::copy(src, dst)?;
            return Ok(());
        }
    }
    if ft.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let child_src = entry.path();
            let child_dst = dst.join(entry.file_name());
            copy_recursive_fallback(&child_src, &child_dst)?;
        }
        fs::set_permissions(dst, meta.permissions())?;
    } else {
        fs::copy(src, dst)
            .with_context(|| format!("copy {} -> {}", src.display(), dst.display()))?;
        fs::set_permissions(dst, meta.permissions())?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "fs_clone_tests.rs"]
mod tests;
