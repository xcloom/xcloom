//! Symlink-confined path probing and bounded manifest reading.

use super::model::DetectError;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub(super) fn probe_any_confined_file(
    canonical_root: &Path,
    candidates: &[&str],
) -> Result<Option<PathBuf>, DetectError> {
    let mut first = None;
    for candidate in candidates {
        if let Some(found) = probe_confined_file(canonical_root, Path::new(candidate))?
            && first.is_none()
        {
            first = Some(found);
        }
    }
    Ok(first)
}

pub(super) fn probe_confined_file(
    canonical_root: &Path,
    rel_path: &Path,
) -> Result<Option<PathBuf>, DetectError> {
    let Some(resolved) = probe_confined_entry(canonical_root, rel_path)? else {
        return Ok(None);
    };
    let meta = fs::metadata(&resolved).map_err(|source| DetectError::Io {
        path: resolved.clone(),
        source,
    })?;
    if meta.is_file() {
        Ok(Some(resolved))
    } else {
        Ok(None)
    }
}

pub(super) fn probe_confined_dir(
    canonical_root: &Path,
    rel_path: &Path,
) -> Result<Option<PathBuf>, DetectError> {
    let Some(resolved) = probe_confined_entry(canonical_root, rel_path)? else {
        return Ok(None);
    };
    let meta = fs::metadata(&resolved).map_err(|source| DetectError::Io {
        path: resolved.clone(),
        source,
    })?;
    if meta.is_dir() {
        Ok(Some(resolved))
    } else {
        Ok(None)
    }
}

/// Walks every component of `rel_path` under `canonical_root` and rejects any
/// symlink (live or dangling) whose target escapes `canonical_root`.
fn probe_confined_entry(
    canonical_root: &Path,
    rel_path: &Path,
) -> Result<Option<PathBuf>, DetectError> {
    let mut current = canonical_root.to_path_buf();
    for component in rel_path.components() {
        match component {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                current.push(seg);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DetectError::SymlinkEscape {
                    path: rel_path.to_path_buf(),
                    target: rel_path.to_path_buf(),
                    repo_root: canonical_root.to_path_buf(),
                });
            }
        }

        let meta = match fs::symlink_metadata(&current) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => return Ok(None),
            Err(source) => {
                return Err(DetectError::Io {
                    path: current,
                    source,
                });
            }
        };

        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&current).map_err(|source| DetectError::Io {
                path: current.clone(),
                source,
            })?;
            // First check live canonicalization if the target exists.
            match fs::canonicalize(&current) {
                Ok(resolved) => {
                    if !resolved.starts_with(canonical_root) {
                        return Err(DetectError::SymlinkEscape {
                            path: current,
                            target: link_target,
                            repo_root: canonical_root.to_path_buf(),
                        });
                    }
                    current = resolved;
                }
                Err(_) => {
                    // Dangling symlink: resolve lexically to check whether it escapes repo_root.
                    let parent = current.parent().unwrap_or(canonical_root);
                    let lexical = lexical_resolve(parent, &link_target);
                    if !lexical.starts_with(canonical_root) {
                        return Err(DetectError::SymlinkEscape {
                            path: current,
                            target: link_target,
                            repo_root: canonical_root.to_path_buf(),
                        });
                    }
                    // Dangling symlink confined inside repo_root does not point to an existing file.
                    return Ok(None);
                }
            }
        }
    }

    // Defense-in-depth canonical check on the final path.
    match fs::canonicalize(&current) {
        Ok(resolved) => {
            if !resolved.starts_with(canonical_root) {
                return Err(DetectError::SymlinkEscape {
                    path: current,
                    target: resolved,
                    repo_root: canonical_root.to_path_buf(),
                });
            }
            Ok(Some(resolved))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(DetectError::Io {
            path: current,
            source,
        }),
    }
}

pub(crate) fn lexical_resolve(base: &Path, target: &Path) -> PathBuf {
    let joined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(comp.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

pub(super) fn read_text_bounded(path: &Path, max_bytes: u64) -> Result<String, DetectError> {
    let meta = fs::metadata(path).map_err(|source| DetectError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.len() > max_bytes {
        return Err(DetectError::MalformedManifest {
            path: path.to_path_buf(),
            detail: format!(
                "manifest exceeds size limit ({} > {max_bytes} bytes)",
                meta.len()
            ),
        });
    }
    fs::read_to_string(path).map_err(|source| DetectError::Io {
        path: path.to_path_buf(),
        source,
    })
}

pub(super) fn read_bytes_confined(path: &Path) -> Result<Vec<u8>, DetectError> {
    fs::read(path).map_err(|source| DetectError::Io {
        path: path.to_path_buf(),
        source,
    })
}
