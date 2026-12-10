//! Opening files inside a directory another party could write to (an offline VM's task
//! directory) without following links: every open is `openat` relative to a directory
//! descriptor with `O_NOFOLLOW`, and only regular files are accepted.

use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// An open directory. Paths below it are resolved one component at a time.
pub struct DirFd(OwnedFd);

fn check_component(name: &str) -> Result<std::ffi::CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        bail!("{name:?} is not a single path component");
    }
    Ok(std::ffi::CString::new(name)?)
}

fn openat(dir: libc::c_int, name: &str, flags: libc::c_int) -> Result<OwnedFd> {
    let c = check_component(name)?;
    // SAFETY: `c` is a valid NUL-terminated string and `dir` an open descriptor.
    let fd = unsafe { libc::openat(dir, c.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            bail!("{name} is a symbolic link");
        }
        return Err(err).with_context(|| format!("opening {name}"));
    }
    // SAFETY: `fd` was just returned by openat and is owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl DirFd {
    /// Open `path` as a directory; its last component must not be a link.
    pub fn open(path: &Path) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|err| {
                // Linux reports ELOOP for `O_DIRECTORY | O_NOFOLLOW` on a symlink; macOS reports
                // ENOTDIR because the unfollowed symlink vnode is not a directory.
                if err.raw_os_error() == Some(libc::ELOOP)
                    || (err.raw_os_error() == Some(libc::ENOTDIR)
                        && std::fs::symlink_metadata(path)
                            .is_ok_and(|m| m.file_type().is_symlink()))
                {
                    anyhow::anyhow!("{} is a symlink", path.display())
                } else {
                    anyhow::Error::new(err).context(format!("opening directory {}", path.display()))
                }
            })?;
        Ok(Self(f.into()))
    }

    /// Open the subdirectory `name` (not a link).
    pub fn subdir(&self, name: &str) -> Result<Self> {
        Ok(Self(openat(
            self.0.as_raw_fd(),
            name,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?))
    }

    /// Open `name` for reading. It must be a regular file (not a link, FIFO, socket or
    /// device) of at most `max_bytes`. Returns the file and its size.
    pub fn open_regular(&self, name: &str, max_bytes: u64) -> Result<(File, u64)> {
        // O_NONBLOCK keeps a FIFO from blocking the open; it changes nothing for a file.
        let fd = openat(self.0.as_raw_fd(), name, libc::O_RDONLY | libc::O_NONBLOCK)?;
        let file = File::from(fd);
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            bail!("{name} is not a regular file");
        }
        if meta.len() > max_bytes {
            bail!(
                "{name} is {} bytes, over its {max_bytes} byte limit",
                meta.len()
            );
        }
        Ok((file, meta.len()))
    }

    /// Read a whole regular file of at most `max_bytes`.
    pub fn read_bounded(&self, name: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let (file, _) = self.open_regular(name, max_bytes)?;
        let mut out = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut out)?;
        if out.len() as u64 > max_bytes {
            bail!("{name} grew past its {max_bytes} byte limit while it was read");
        }
        Ok(out)
    }

    /// Atomically write regular file `name` inside this directory without following symlinks on
    /// either the directory or `name`. Refuses if an existing entry at `name` is a symlink or
    /// non-regular file, writes a unique `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` sibling temp
    /// file, syncs it, and renames it into place with `renameat`.
    pub fn write_atomic_regular(&self, name: &str, data: &[u8]) -> Result<()> {
        let dir_fd = self.0.as_raw_fd();
        let c_name = check_component(name)?;
        // Reject existing symlink or non-regular entry at `name` inside this pinned directory fd.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `dir_fd` is an open directory descriptor, `c_name` is NUL-terminated, and `st`
        // points to valid writable storage.
        let stat_rc =
            unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if stat_rc == 0 {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                bail!("refusing to overwrite symlink or non-regular file {name}");
            }
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(err).with_context(|| format!("stat {name}"));
            }
        }

        let tmp_name = format!(
            ".{name}.tmp.{}.{}",
            std::process::id(),
            ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let c_tmp = check_component(&tmp_name)?;
        // SAFETY: `dir_fd` is valid and `c_tmp` is NUL-terminated; `O_CREAT` mode is passed as
        // `c_uint` for variadic promotion on both macOS and Linux.
        let tmp_fd = unsafe {
            libc::openat(
                dir_fd,
                c_tmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if tmp_fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(err).with_context(|| format!("creating temp file {tmp_name}"));
        }
        // SAFETY: `tmp_fd` was just returned by `openat` and is uniquely owned here.
        let mut file = File::from(unsafe { OwnedFd::from_raw_fd(tmp_fd) });
        if let Err(err) = file
            .write_all(data)
            .and_then(|_| xcloom_core::fs_safe::sync_to_disk(&file))
        {
            drop(file);
            unsafe {
                libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
            }
            return Err(err).with_context(|| format!("writing temp file {tmp_name}"));
        }
        drop(file);
        // SAFETY: `dir_fd` is valid and both `c_tmp` and `c_name` are NUL-terminated components.
        if unsafe { libc::renameat(dir_fd, c_tmp.as_ptr(), dir_fd, c_name.as_ptr()) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
            }
            return Err(err).with_context(|| format!("renaming {tmp_name} to {name}"));
        }
        Ok(())
    }
}
