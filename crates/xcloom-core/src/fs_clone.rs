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
mod tests {
    use super::*;

    #[test]
    fn clones_directory_tree_preserving_symlinks_and_replacing_existing_dest() {
        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("src_bundle");
        fs::create_dir_all(src.join("Versions").join("A")).unwrap();
        fs::write(src.join("Versions").join("A").join("Lib"), b"macho-bytes").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("A", src.join("Versions").join("Current")).unwrap();

        let dst = td.path().join("dst_bundle");
        fs::create_dir_all(&dst).unwrap();
        fs::write(dst.join("stale.txt"), b"old").unwrap();

        clone_or_copy_entry(&src, &dst).unwrap();
        assert!(!dst.join("stale.txt").exists());
        assert_eq!(
            fs::read(dst.join("Versions").join("A").join("Lib")).unwrap(),
            b"macho-bytes"
        );
        #[cfg(unix)]
        assert!(fs::symlink_metadata(dst.join("Versions").join("Current"))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[test]
    fn clones_single_file_and_creates_missing_parent_dirs() {
        let td = tempfile::tempdir().unwrap();
        let src_file = td.path().join("input.bin");
        fs::write(&src_file, b"hello-clonefile").unwrap();
        let dst_file = td.path().join("nested").join("deep").join("output.bin");

        clone_or_copy_entry(&src_file, &dst_file).unwrap();
        assert_eq!(fs::read(&dst_file).unwrap(), b"hello-clonefile");
    }

    #[test]
    fn self_clone_is_noop_and_missing_src_preserves_existing_dst() {
        let td = tempfile::tempdir().unwrap();
        let exec = td.path().join("WidgetExt");
        fs::write(&exec, b"macho-exec").unwrap();

        // Direct self-clone (`src == dst`) MUST NOT delete `exec`.
        clone_or_copy_entry(&exec, &exec).unwrap();
        assert_eq!(fs::read(&exec).unwrap(), b"macho-exec");

        // Self-clone through an aliased parent symlink MUST NOT delete `exec`.
        #[cfg(unix)]
        {
            let alias = td.path().join("alias_dir");
            std::os::unix::fs::symlink(td.path(), &alias).unwrap();
            let aliased_exec = alias.join("WidgetExt");
            clone_or_copy_entry(&exec, &aliased_exec).unwrap();
            assert_eq!(fs::read(&exec).unwrap(), b"macho-exec");
        }

        // Cloning a missing source MUST fail without removing an existing destination.
        let missing = td.path().join("does-not-exist");
        let err = clone_or_copy_entry(&missing, &exec).unwrap_err();
        assert!(err.to_string().contains("stat "), "err={err:#}");
        assert_eq!(fs::read(&exec).unwrap(), b"macho-exec");

        // Cloning a child into its ancestor directory MUST fail without deleting the tree.
        let dir = td.path().join("Bundle.appex");
        fs::create_dir_all(&dir).unwrap();
        let child = dir.join("WidgetExt");
        fs::write(&child, b"keep-me").unwrap();
        assert!(clone_or_copy_entry(&child, &dir).is_err());
        assert_eq!(fs::read(&child).unwrap(), b"keep-me");

        // Cloning a directory into its own descendant MUST fail without infinite recursion.
        let nested_dst = dir.join("sub").join("copy.appex");
        assert!(clone_or_copy_entry(&dir, &nested_dst).is_err());
        assert!(!nested_dst.exists());

        // Symlink `dst -> src` MUST be replaced with an independent copy (not treated as no-op).
        #[cfg(unix)]
        {
            let sym_dst = td.path().join("sym_to_exec");
            std::os::unix::fs::symlink(&exec, &sym_dst).unwrap();
            clone_or_copy_entry(&exec, &sym_dst).unwrap();
            assert!(!fs::symlink_metadata(&sym_dst)
                .unwrap()
                .file_type()
                .is_symlink());
            fs::write(&sym_dst, b"mutated-dst").unwrap();
            assert_eq!(
                fs::read(&exec).unwrap(),
                b"macho-exec",
                "mutating cloned dst after replacing symlink must not mutate CAS src"
            );
        }

        // Hardlink `dst` sharing `(dev, ino)` with `src` MUST be replaced with an independent
        // CoW clone so downstream in-place mutations (`strip`/`codesign`/`chmod`) never mutate src.
        #[cfg(unix)]
        {
            let hl_dst = td.path().join("hardlink_to_exec");
            fs::hard_link(&exec, &hl_dst).unwrap();
            clone_or_copy_entry(&exec, &hl_dst).unwrap();
            fs::write(&hl_dst, b"stripped-dst").unwrap();
            assert_eq!(
                fs::read(&exec).unwrap(),
                b"macho-exec",
                "mutating cloned dst after replacing hardlink must not mutate CAS src"
            );
        }

        // Single-segment relative destination (`Path::new("file").parent() == Some("")`) must work.
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let rel_src = td.path().join("rel_src.bin");
        fs::write(&rel_src, b"rel-bytes").unwrap();
        let rel_name = format!("xcloom-fs-clone-single-{}.tmp", std::process::id());
        let rel_dst = Path::new(&rel_name);
        let _cleanup = RemoveOnDrop(rel_dst.to_path_buf());
        clone_or_copy_entry(&rel_src, rel_dst).unwrap();
        assert_eq!(fs::read(rel_dst).unwrap(), b"rel-bytes");
    }

    #[test]
    fn normalize_entry_path_nofollow_collapses_parent_dir_and_does_not_dereference_leaf_symlink() {
        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("Src.app");
        fs::create_dir_all(&src).unwrap();

        // Lexical `nonexistent/../Src.app` collapses to `Src.app`.
        let via_parent = td.path().join("nonexistent/../Src.app");
        assert_eq!(
            normalize_entry_path_nofollow(&via_parent).unwrap(),
            normalize_entry_path_nofollow(&src).unwrap()
        );

        // A final symlink `Link.app -> Src.app` is NOT dereferenced to `Src.app`.
        #[cfg(unix)]
        {
            let link = td.path().join("Link.app");
            std::os::unix::fs::symlink(&src, &link).unwrap();
            let norm_link = normalize_entry_path_nofollow(&link).unwrap();
            let norm_src = normalize_entry_path_nofollow(&src).unwrap();
            assert_ne!(norm_link, norm_src);
            assert_eq!(
                norm_link.file_name().and_then(|s| s.to_str()),
                Some("Link.app")
            );
        }
    }

    #[test]
    fn replace_dir_with_staged_swaps_existing_dir_atomically_from_nested_stage_dir() {
        let td = tempfile::tempdir().unwrap();
        let target = td.path().join("Target.app");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("old.txt"), b"v1").unwrap();

        let stage_wrapper = td.path().join(".stage-wrapper").join("staged");
        let staged = stage_wrapper.join("Target.app");
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("new.txt"), b"v2").unwrap();

        replace_dir_with_staged(&staged, &target).unwrap();
        assert!(!target.join("old.txt").exists());
        assert_eq!(fs::read(target.join("new.txt")).unwrap(), b"v2");
        assert!(!staged.exists());
    }
}
