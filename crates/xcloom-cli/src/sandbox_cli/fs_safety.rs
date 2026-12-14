//! Zero-symlink / zero-FIFO (`O_NOFOLLOW | O_NONBLOCK`) file validation and staged
//! container cleanup guards for `xcloom sandbox`.

use anyhow::{bail, Context, Result};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

fn open_regular_file_no_follow(path: &Path, label: &str) -> Result<(File, Metadata)> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|err| {
                if err.raw_os_error() == Some(libc::ELOOP) {
                    anyhow::anyhow!(
                        "refusing symlink for {label} '{}' (zero-symlink O_NOFOLLOW confinement)",
                        path.display()
                    )
                } else {
                    anyhow::Error::new(err).context(format!(
                        "opening {label} '{}' with O_NOFOLLOW | O_NONBLOCK",
                        path.display()
                    ))
                }
            })?
    };

    #[cfg(not(unix))]
    let file = {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("stat {label} '{}'", path.display()))?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing symlink for {label} '{}' (zero-symlink confinement)",
                path.display()
            );
        }
        OpenOptions::new()
            .read(true)
            .open(path)
            .with_context(|| format!("opening {label} '{}'", path.display()))?
    };

    let meta = file
        .metadata()
        .with_context(|| format!("fstat {label} '{}'", path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "refusing non-regular file (FIFO/directory/device) for {label} '{}'",
            path.display()
        );
    }
    Ok((file, meta))
}

/// Strictly open and read a regular file without following symlinks or blocking on FIFOs
/// (`O_NOFOLLOW | O_NONBLOCK` + `fstat` `S_ISREG` + bounded read).
pub(crate) fn read_regular_file_no_follow(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    let (file, meta) = open_regular_file_no_follow(path, label)?;
    if meta.len() > max_bytes as u64 {
        bail!(
            "{label} '{}' exceeds maximum allowed size ({} > {max_bytes} bytes)",
            path.display(),
            meta.len()
        );
    }

    let mut buf = Vec::with_capacity(meta.len().min(max_bytes as u64) as usize);
    let mut bounded = file.take((max_bytes as u64).saturating_add(1));
    bounded
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {label} '{}'", path.display()))?;
    if buf.len() > max_bytes {
        bail!(
            "{label} '{}' grew past maximum allowed size ({max_bytes} bytes)",
            path.display()
        );
    }
    Ok(buf)
}

/// Strictly verify an existing regular file without following symlinks or blocking on FIFOs.
pub(super) fn verify_regular_file_no_follow(path: &Path, label: &str) -> Result<()> {
    let _ = open_regular_file_no_follow(path, label)?;
    Ok(())
}

/// Reject an existing symlink or non-regular file at an output destination before writing.
pub(super) fn verify_output_destination_no_follow(path: &Path, label: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to write {label} through existing symlink '{}'",
                    path.display()
                );
            }
            if !meta.file_type().is_file() {
                bail!(
                    "refusing to write {label} to existing non-regular path '{}'",
                    path.display()
                );
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("stat {label} '{}'", path.display())),
    }
}

pub(super) struct StageCleanupGuard {
    paths: Vec<PathBuf>,
}

impl StageCleanupGuard {
    pub(super) fn new() -> Self {
        Self { paths: Vec::new() }
    }

    pub(super) fn track(&mut self, path: PathBuf) {
        self.paths.push(path);
    }
}

impl Drop for StageCleanupGuard {
    fn drop(&mut self) {
        for p in self.paths.iter().rev() {
            if let Ok(meta) = fs::symlink_metadata(p) {
                if meta.file_type().is_dir() {
                    let _rm = fs::remove_dir_all(p);
                } else {
                    let _rm = fs::remove_file(p);
                }
            }
        }
    }
}
