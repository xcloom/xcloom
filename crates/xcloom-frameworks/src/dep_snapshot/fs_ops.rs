//! OS and filesystem primitives for dependency snapshot locking, stat metadata,
//! sorted tree traversal, atomic JSON writes, and APFS `clonefile(2)` cloning.

use super::{io_err, next_unique_nonce, DepSnapshotManifest, SnapshotError};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

pub(super) struct KeyLockGuard {
    #[cfg(unix)]
    file: fs::File,
}

impl KeyLockGuard {
    #[cfg(unix)]
    pub(super) fn acquire(lock_path: &Path, exclusive: bool) -> Result<Self, SnapshotError> {
        use std::os::unix::io::AsRawFd;

        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|s| io_err(lock_path, s))?;
        let op = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
            if rc == 0 {
                return Ok(Self { file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(io_err(lock_path, err));
        }
    }

    #[cfg(unix)]
    pub(super) fn try_acquire_exclusive(lock_path: &Path) -> Result<Option<Self>, SnapshotError> {
        use std::os::unix::io::AsRawFd;

        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|s| io_err(lock_path, s))?;
        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(Some(Self { file }));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                return Ok(None);
            }
            return Err(io_err(lock_path, err));
        }
    }

    #[cfg(not(unix))]
    pub(super) fn acquire(_lock_path: &Path, _exclusive: bool) -> Result<Self, SnapshotError> {
        Ok(Self {})
    }

    #[cfg(not(unix))]
    pub(super) fn try_acquire_exclusive(_lock_path: &Path) -> Result<Option<Self>, SnapshotError> {
        Ok(Some(Self {}))
    }
}

#[cfg(unix)]
impl Drop for KeyLockGuard {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Returns true ONLY when Unix `kill(pid, 0)` reports `ESRCH` (process definitely dead).
/// Never treats the current process, live processes (`rc == 0`), or processes owned by
/// another UID (`EPERM`) as dead.
#[cfg(unix)]
pub(super) fn is_pid_definitely_dead(pid: u32) -> bool {
    if pid == std::process::id() {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(not(unix))]
pub(super) fn is_pid_definitely_dead(_pid: u32) -> bool {
    false
}

#[cfg(unix)]
pub(super) fn metadata_unix_identity(meta: &fs::Metadata) -> (i64, i64, u64, u32) {
    use std::os::unix::fs::MetadataExt;
    (meta.ctime(), meta.ctime_nsec(), meta.ino(), meta.mode())
}

#[cfg(not(unix))]
pub(super) fn metadata_unix_identity(meta: &fs::Metadata) -> (i64, i64, u64, u32) {
    (0, 0, 0, u32::from(meta.permissions().readonly()))
}

pub(super) fn metadata_mtime(meta: &fs::Metadata) -> (i64, u32) {
    match meta.modified() {
        Ok(time) => match time.duration_since(UNIX_EPOCH) {
            Ok(dur) => (
                dur.as_secs().min(i64::MAX as u64) as i64,
                dur.subsec_nanos(),
            ),
            Err(err) => {
                let dur = err.duration();
                (
                    -(dur.as_secs().min(i64::MAX as u64) as i64),
                    dur.subsec_nanos(),
                )
            }
        },
        Err(_) => (0, 0),
    }
}

pub(super) fn walk_tree_sorted<F>(
    root: &Path,
    rel_prefix: &Path,
    visit: &mut F,
) -> Result<(), SnapshotError>
where
    F: FnMut(&Path, &Path, &fs::Metadata) -> Result<(), SnapshotError>,
{
    let current_dir = if rel_prefix.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_prefix)
    };
    let mut entries: Vec<_> = fs::read_dir(&current_dir)
        .map_err(|s| io_err(&current_dir, s))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|s| io_err(&current_dir, s))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };
        let full = entry.path();
        let meta = fs::symlink_metadata(&full).map_err(|s| io_err(&full, s))?;
        visit(&rel, &full, &meta)?;
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            walk_tree_sorted(root, &rel, visit)?;
        }
    }
    Ok(())
}

pub(super) fn normalize_rel_for_hash(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub(super) fn sha256_file(path: &Path) -> Result<[u8; 32], SnapshotError> {
    let mut file = fs::File::open(path).map_err(|s| io_err(path, s))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|s| io_err(path, s))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

pub(super) fn write_manifest_atomic(
    manifest_path: &Path,
    manifest: &DepSnapshotManifest,
) -> Result<(), SnapshotError> {
    write_json_atomic(manifest_path, manifest)
}

pub(super) fn write_json_atomic<T: Serialize>(
    final_path: &Path,
    value: &T,
) -> Result<(), SnapshotError> {
    let parent = final_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = final_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("record.json");
    let tmp = parent.join(format!(".{file_name}.tmp.{}", next_unique_nonce()));
    let bytes =
        serde_json::to_vec_pretty(value).map_err(|err| SnapshotError::ManifestCorrupted {
            path: final_path.to_path_buf(),
            detail: err.to_string(),
        })?;
    fs::write(&tmp, &bytes).map_err(|s| io_err(&tmp, s))?;
    fs::rename(&tmp, final_path).map_err(|source| {
        let _ = fs::remove_file(&tmp);
        io_err(final_path, source)
    })
}

fn try_apfs_clonefile(src: &Path, dst: &Path) -> Result<bool, SnapshotError> {
    xcloom_core::fs_clone::try_apfs_clonefile_strict(src, dst).map_err(|err| {
        if err.kind() == std::io::ErrorKind::InvalidInput {
            SnapshotError::InvalidInput(err.to_string())
        } else {
            io_err(dst, err)
        }
    })
}

#[cfg(unix)]
fn copy_symlink(src: &Path, dst: &Path) -> Result<(), SnapshotError> {
    let target = fs::read_link(src).map_err(|s| io_err(src, s))?;
    std::os::unix::fs::symlink(&target, dst).map_err(|s| io_err(dst, s))
}

#[cfg(not(unix))]
fn copy_symlink(src: &Path, dst: &Path) -> Result<(), SnapshotError> {
    fs::copy(src, dst).map(|_| ()).map_err(|s| io_err(dst, s))
}

pub(super) fn clone_directory_tree(src: &Path, dst: &Path) -> Result<bool, SnapshotError> {
    if try_apfs_clonefile(src, dst)? {
        return Ok(true);
    }
    copy_recursive_fallback(src, dst)?;
    Ok(false)
}

pub(super) fn copy_recursive_fallback(src: &Path, dst: &Path) -> Result<(), SnapshotError> {
    let meta = fs::symlink_metadata(src).map_err(|s| io_err(src, s))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return copy_symlink(src, dst);
    }
    if ft.is_dir() {
        fs::create_dir_all(dst).map_err(|s| io_err(dst, s))?;
        for entry in fs::read_dir(src).map_err(|s| io_err(src, s))? {
            let entry = entry.map_err(|s| io_err(src, s))?;
            copy_recursive_fallback(&entry.path(), &dst.join(entry.file_name()))?;
        }
        fs::set_permissions(dst, meta.permissions()).map_err(|s| io_err(dst, s))?;
    } else {
        fs::copy(src, dst).map_err(|s| io_err(dst, s))?;
        fs::set_permissions(dst, meta.permissions()).map_err(|s| io_err(dst, s))?;
    }
    Ok(())
}
