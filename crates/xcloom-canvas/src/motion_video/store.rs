//! Symlink-safe bounded file I/O, atomic writes, temporary file guards, and RFC 9110 Range slicing.

use super::{MotionVideoError, MotionVideoSlice, MAX_MOTION_VIDEO_BYTES};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;
#[cfg(unix)]
use xcloom_core::process_guard::is_process_alive;

/// Open a regular, non-symlink file safely without blocking on FIFOs (`O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`)
/// and confirm `fstat` reports a regular file within `max_bytes`.
pub fn open_regular_file_nofollow(
    path: &Path,
    max_bytes: u64,
) -> std::result::Result<(fs::File, u64), MotionVideoError> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            MotionVideoError::NotFound(format!("file not found: '{}'", path.display()))
        } else {
            MotionVideoError::Internal(format!("stat '{}': {e}", path.display()))
        }
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(MotionVideoError::Forbidden(format!(
            "refusing to read symlink: '{}'",
            path.display()
        )));
    }
    if !lmeta.is_file() {
        return Err(MotionVideoError::Forbidden(format!(
            "refusing to read non-regular file: '{}'",
            path.display()
        )));
    }

    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| match e.raw_os_error() {
                Some(libc::ELOOP) => MotionVideoError::Forbidden(format!(
                    "refusing to read symlink via O_NOFOLLOW: '{}'",
                    path.display()
                )),
                Some(libc::ENXIO) => MotionVideoError::Forbidden(format!(
                    "refusing to read non-regular file: '{}'",
                    path.display()
                )),
                _ if e.kind() == std::io::ErrorKind::NotFound => {
                    MotionVideoError::NotFound(format!("file not found: '{}'", path.display()))
                }
                _ => MotionVideoError::Internal(format!("opening '{}': {e}", path.display())),
            })?
    };

    #[cfg(not(unix))]
    let file = fs::File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            MotionVideoError::NotFound(format!("file not found: '{}'", path.display()))
        } else {
            MotionVideoError::Internal(format!("opening '{}': {e}", path.display()))
        }
    })?;

    let meta = file
        .metadata()
        .map_err(|e| MotionVideoError::Internal(format!("fstat '{}': {e}", path.display())))?;
    if !meta.is_file() {
        return Err(MotionVideoError::Forbidden(format!(
            "refusing to read non-regular file: '{}'",
            path.display()
        )));
    }
    let len = meta.len();
    if len > max_bytes {
        return Err(MotionVideoError::PayloadTooLarge(format!(
            "file '{}' ({len} bytes) exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )));
    }
    Ok((file, len))
}

/// Read a regular, non-symlink file safely up to `max_bytes` bytes (rejecting symlinks and FIFOs).
pub fn read_regular_file_nofollow_bounded(
    path: &Path,
    max_bytes: u64,
) -> std::result::Result<Vec<u8>, MotionVideoError> {
    let (file, len) = open_regular_file_nofollow(path, max_bytes)?;
    let cap = usize::try_from(len.min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| MotionVideoError::Internal(format!("reading '{}': {e}", path.display())))?;
    if (buf.len() as u64) > max_bytes {
        return Err(MotionVideoError::PayloadTooLarge(format!(
            "file '{}' exceeded maximum allowed size of {max_bytes} bytes while reading",
            path.display()
        )));
    }
    Ok(buf)
}

/// Atomically write `bytes` into `dir/target_name` via a unique temp file opened with
/// `create_new(true)` and `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, verifying `fstat` regular-file
/// and non-symlink invariants on directory, temp file, and destination.
pub fn write_file_atomically_nofollow(
    dir: &Path,
    target_name: &str,
    bytes: &[u8],
) -> std::result::Result<PathBuf, MotionVideoError> {
    if target_name.is_empty()
        || target_name.contains('/')
        || target_name.contains('\\')
        || target_name.contains('\0')
        || target_name == "."
        || target_name == ".."
    {
        return Err(MotionVideoError::BadRequest(format!(
            "invalid target filename '{target_name}'"
        )));
    }

    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MotionVideoError::Forbidden(format!(
                    "refusing to write through symlink directory '{}'",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(MotionVideoError::Forbidden(format!(
                    "expected directory at '{}'",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|err| {
                MotionVideoError::Internal(format!("creating '{}': {err}", dir.display()))
            })?;
        }
        Err(e) => {
            return Err(MotionVideoError::Internal(format!(
                "stat directory '{}': {e}",
                dir.display()
            )));
        }
    }

    let dst_path = dir.join(target_name);
    if let Ok(dmeta) = fs::symlink_metadata(&dst_path) {
        if dmeta.file_type().is_symlink() {
            return Err(MotionVideoError::Forbidden(format!(
                "refusing to overwrite symlink '{}'",
                dst_path.display()
            )));
        }
        if !dmeta.is_file() {
            return Err(MotionVideoError::Forbidden(format!(
                "refusing to overwrite non-regular file '{}'",
                dst_path.display()
            )));
        }
    }

    let tmp_name = format!(
        ".{target_name}.{}.{}.tmp",
        std::process::id(),
        Uuid::new_v4().simple()
    );
    let tmp_path = dir.join(tmp_name);
    let _cleanup = TempFileGuard::new(tmp_path.clone());

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&tmp_path)
            .map_err(|e| {
                MotionVideoError::Internal(format!(
                    "creating temp file '{}': {e}",
                    tmp_path.display()
                ))
            })?
    };

    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| {
            MotionVideoError::Internal(format!("creating temp file '{}': {e}", tmp_path.display()))
        })?;

    let fmeta = file
        .metadata()
        .map_err(|e| MotionVideoError::Internal(format!("fstat temp file: {e}")))?;
    if !fmeta.is_file() {
        return Err(MotionVideoError::Forbidden(format!(
            "temp file '{}' is not a regular file",
            tmp_path.display()
        )));
    }

    file.write_all(bytes).map_err(|e| {
        MotionVideoError::Internal(format!("writing '{}': {e}", tmp_path.display()))
    })?;
    xcloom_core::fs_safe::sync_to_disk(&file).map_err(|e| {
        MotionVideoError::Internal(format!("syncing '{}': {e}", tmp_path.display()))
    })?;
    drop(file);

    if let Ok(dmeta) = fs::symlink_metadata(&dst_path)
        && (dmeta.file_type().is_symlink() || !dmeta.is_file())
    {
        return Err(MotionVideoError::Forbidden(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            dst_path.display()
        )));
    }

    fs::rename(&tmp_path, &dst_path).map_err(|e| {
        MotionVideoError::Internal(format!(
            "renaming '{}' -> '{}': {e}",
            tmp_path.display(),
            dst_path.display()
        ))
    })?;

    Ok(dst_path)
}

/// Remove a regular file safely, refusing symlinks and non-regular files.
pub fn remove_regular_file_nofollow(path: &Path) -> std::result::Result<bool, MotionVideoError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MotionVideoError::Forbidden(format!(
                    "refusing to delete symlink '{}'",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(MotionVideoError::Forbidden(format!(
                    "refusing to delete non-regular file '{}'",
                    path.display()
                )));
            }
            fs::remove_file(path).map_err(|e| {
                MotionVideoError::Internal(format!("removing '{}': {e}", path.display()))
            })?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(MotionVideoError::Internal(format!(
            "stat '{}': {e}",
            path.display()
        ))),
    }
}

/// Evaluate an RFC 9110 `Range` header against a resource of `total_len` bytes:
/// - Unknown range unit (not `bytes=`): returns `Ok(None)` so the server ignores `Range` and
///   serves `200 OK` (RFC 9110 §14.2).
/// - Multi-range `bytes=` header (contains `,`): returns `Ok(None)` so the server ignores `Range`
///   and serves `200 OK` rather than returning `416`.
/// - Satisfiable single `bytes=` range (`start-end`, `start-`, `-suffix`): returns `Ok(Some((start, end)))`.
/// - Unsatisfiable or malformed single `bytes=` range: returns `Err(RangeNotSatisfiable)`.
pub fn evaluate_range_header(
    range_header: &str,
    total_len: u64,
) -> std::result::Result<Option<(u64, u64)>, MotionVideoError> {
    xcloom_core::evaluate_http_byte_range(range_header, total_len).map_err(|err| {
        MotionVideoError::RangeNotSatisfiable {
            total_len: err.total_len,
            message: err.message,
        }
    })
}

/// Backwards-compatible single-range parser helper returning `(start, end)` when `bytes=` yields a
/// single satisfiable range.
pub fn parse_single_byte_range(
    range_header: &str,
    total_len: u64,
) -> std::result::Result<(u64, u64), MotionVideoError> {
    match evaluate_range_header(range_header, total_len)? {
        Some(pair) => Ok(pair),
        None => Err(MotionVideoError::RangeNotSatisfiable {
            total_len,
            message: format!("range header '{range_header}' is not a single bytes range"),
        }),
    }
}

/// Read either the full MP4 or an RFC 9110 `Range` byte slice from `path` safely (`O_NOFOLLOW | O_NONBLOCK`).
pub fn read_motion_video_slice(
    path: &Path,
    range_header: Option<&str>,
) -> std::result::Result<MotionVideoSlice, MotionVideoError> {
    let (mut file, total_len) = open_regular_file_nofollow(path, MAX_MOTION_VIDEO_BYTES)?;
    if total_len == 0 {
        return Err(MotionVideoError::NotFound(format!(
            "motion video '{}' is empty",
            path.display()
        )));
    }

    let maybe_range = match range_header {
        Some(raw) => evaluate_range_header(raw, total_len)?,
        None => None,
    };

    match maybe_range {
        Some((start, end)) => {
            let slice_len = end - start + 1;
            file.seek(SeekFrom::Start(start)).map_err(|e| {
                MotionVideoError::Internal(format!("seeking '{}': {e}", path.display()))
            })?;
            let cap = usize::try_from(slice_len).unwrap_or(0);
            let mut buf = Vec::with_capacity(cap);
            file.take(slice_len).read_to_end(&mut buf).map_err(|e| {
                MotionVideoError::Internal(format!("reading range of '{}': {e}", path.display()))
            })?;
            if (buf.len() as u64) != slice_len {
                return Err(MotionVideoError::Internal(format!(
                    "short read on '{}': expected {slice_len} bytes, got {}",
                    path.display(),
                    buf.len()
                )));
            }
            Ok(MotionVideoSlice {
                bytes: buf,
                total_len,
                partial_range: Some((start, end)),
            })
        }
        None => {
            let cap = usize::try_from(total_len).unwrap_or(0);
            let mut buf = Vec::with_capacity(cap);
            file.take(MAX_MOTION_VIDEO_BYTES.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|e| {
                    MotionVideoError::Internal(format!("reading '{}': {e}", path.display()))
                })?;
            if (buf.len() as u64) > MAX_MOTION_VIDEO_BYTES {
                return Err(MotionVideoError::PayloadTooLarge(format!(
                    "motion video '{}' exceeded 16 MiB while reading",
                    path.display()
                )));
            }
            let actual_len = buf.len() as u64;
            Ok(MotionVideoSlice {
                bytes: buf,
                total_len: actual_len,
                partial_range: None,
            })
        }
    }
}

/// Removes a temp file and any matching sibling sidecars (e.g., `.simctl-record-*.mp4.sb-*`)
/// created by `simctl io recordVideo` on every exit path, never following symlinks.
pub(super) struct TempFileGuard {
    path: PathBuf,
    cleanup_sidecar_prefix: bool,
}

impl TempFileGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self {
            path,
            cleanup_sidecar_prefix: false,
        }
    }

    pub(super) fn with_sidecars(path: PathBuf) -> Self {
        Self {
            path,
            cleanup_sidecar_prefix: true,
        }
    }
}

fn cleanup_temp_and_sidecars(path: &Path, include_sidecars: bool) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.is_file()
        && !meta.file_type().is_symlink()
        && let Err(err) = fs::remove_file(path)
    {
        eprintln!(
            "xcloom-canvas: warning cleaning temp file '{}': {err}",
            path.display()
        );
    }
    if !include_sidecars {
        return;
    }
    let Some(parent) = path.parent() else {
        return;
    };
    let Some(prefix) = path.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    if prefix.is_empty() {
        return;
    }
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str == prefix || name_str.starts_with(&format!("{prefix}.")) {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p)
                    && meta.is_file()
                    && !meta.file_type().is_symlink()
                    && let Err(err) = fs::remove_file(&p)
                {
                    eprintln!(
                        "xcloom-canvas: warning cleaning sidecar '{}': {err}",
                        p.display()
                    );
                }
            }
        }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        cleanup_temp_and_sidecars(&self.path, self.cleanup_sidecar_prefix);
    }
}

pub(super) fn write_started_marker_nofollow(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(meta) = fs::symlink_metadata(parent)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
        {
            let res = f.write_all(b"started\n");
            drop(res);
        }
    }
    #[cfg(not(unix))]
    {
        let res = fs::write(path, b"started\n");
        drop(res);
    }
}

/// Remove stale `.simctl-record-<dead_pid>-*` and `.xcloom-record-started-<dead_pid>.flag`
/// regular non-symlink files left in `node_dir` by previously killed processes.
pub(super) fn cleanup_stale_dead_pid_record_files(node_dir: &Path) {
    let Ok(entries) = fs::read_dir(node_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let embedded_pid = name_str
            .strip_prefix(".simctl-record-")
            .and_then(|rest| rest.split('-').next())
            .or_else(|| {
                name_str
                    .strip_prefix(".xcloom-record-started-")
                    .and_then(|rest| rest.strip_suffix(".flag"))
            })
            .and_then(|digits| digits.parse::<i32>().ok());
        let Some(pid) = embedded_pid else {
            continue;
        };
        if pid <= 0 {
            continue;
        }
        #[cfg(unix)]
        let alive = is_process_alive(pid);
        #[cfg(not(unix))]
        let alive = false;

        if !alive {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p)
                && meta.is_file()
                && !meta.file_type().is_symlink()
            {
                let res = fs::remove_file(&p);
                drop(res);
            }
        }
    }
}
