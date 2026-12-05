use crate::dag::resolve_confined_worktree_path;
use crate::server::{json_error, ApiError, CanvasServerState};
use axum::http::StatusCode;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub(super) enum EngineError {
    BadRequest(String),
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    PayloadTooLarge(String),
    Internal(String),
}

impl EngineError {
    pub(super) fn into_api_error(self) -> ApiError {
        match self {
            Self::BadRequest(msg) => json_error(StatusCode::BAD_REQUEST, msg),
            Self::Forbidden(msg) => json_error(StatusCode::FORBIDDEN, msg),
            Self::NotFound(msg) => json_error(StatusCode::NOT_FOUND, msg),
            Self::Conflict(msg) => json_error(StatusCode::CONFLICT, msg),
            Self::PayloadTooLarge(msg) => json_error(StatusCode::PAYLOAD_TOO_LARGE, msg),
            Self::Internal(msg) => json_error(StatusCode::INTERNAL_SERVER_ERROR, msg),
        }
    }
}

pub(super) fn map_confined_path_error(err: anyhow::Error) -> EngineError {
    let msg = format!("{err:#}");
    let lower = msg.to_ascii_lowercase();
    if lower.contains("forbidden")
        || lower.contains("symlink escape")
        || lower.contains("escaped worktree confinement")
        || lower.contains("refusing to read symlink")
    {
        EngineError::Forbidden(msg)
    } else {
        EngineError::BadRequest(msg)
    }
}

/// Open a file safely without blocking on FIFOs or following symlinks:
/// 1. `lstat` rejects symlinks and non-regular files (FIFOs, sockets, devices, directories) before `open`.
/// 2. On Unix, `open` passes `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` so even a TOCTOU swap to a
///    symlink or FIFO fails immediately without blocking or following the link.
/// 3. `fstat` on the open descriptor confirms a regular file and checks size before reading.
pub(super) fn read_file_nofollow_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, EngineError> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            EngineError::NotFound(format!("file not found: '{}'", path.display()))
        } else {
            EngineError::Internal(format!("stat '{}': {e}", path.display()))
        }
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(EngineError::Forbidden(format!(
            "refusing to read symlink: '{}'",
            path.display()
        )));
    }
    if !lmeta.is_file() {
        return Err(EngineError::Forbidden(format!(
            "refusing to read non-regular file: '{}'",
            path.display()
        )));
    }

    #[cfg(test)]
    super::test_hooks::run_before_open(path);

    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| match e.raw_os_error() {
                Some(libc::ELOOP) => EngineError::Forbidden(format!(
                    "refusing to read symlink via O_NOFOLLOW: '{}'",
                    path.display()
                )),
                Some(libc::ENXIO) => EngineError::Forbidden(format!(
                    "refusing to read non-regular file: '{}'",
                    path.display()
                )),
                _ if e.kind() == std::io::ErrorKind::NotFound => {
                    EngineError::NotFound(format!("file not found: '{}'", path.display()))
                }
                _ => EngineError::Internal(format!("opening '{}': {e}", path.display())),
            })?
    };

    #[cfg(not(unix))]
    let file = fs::File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            EngineError::NotFound(format!("file not found: '{}'", path.display()))
        } else {
            EngineError::Internal(format!("opening '{}': {e}", path.display()))
        }
    })?;

    // fstat on the open file descriptor.
    let meta = file
        .metadata()
        .map_err(|e| EngineError::Internal(format!("fstat '{}': {e}", path.display())))?;
    if !meta.is_file() {
        return Err(EngineError::Forbidden(format!(
            "refusing to read non-regular file: '{}'",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(EngineError::PayloadTooLarge(format!(
            "file '{}' ({} bytes) exceeds maximum allowed size of {} bytes",
            path.display(),
            meta.len(),
            max_bytes
        )));
    }

    let cap = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| EngineError::Internal(format!("reading '{}': {e}", path.display())))?;
    if buf.len() as u64 > max_bytes {
        return Err(EngineError::PayloadTooLarge(format!(
            "file '{}' exceeded maximum allowed size of {} bytes while reading",
            path.display(),
            max_bytes
        )));
    }
    Ok(buf)
}

pub(super) fn read_confined_repo_file_nofollow(
    repo_root: &Path,
    rel_path: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, EngineError> {
    let resolved = resolve_confined_worktree_path(repo_root, rel_path, false)
        .map_err(map_confined_path_error)?;
    read_file_nofollow_bounded(&resolved, max_bytes)
}

pub(super) async fn workspace_roots(state: &CanvasServerState) -> (PathBuf, PathBuf) {
    let ws = state.workspace().lock().await;
    (ws.repo_root().to_path_buf(), ws.canvas_dir().to_path_buf())
}
