//! Git worktree discovery, pool-key derivation, `HEAD` resolution, and slot-local `.git` syncing.

use super::sync::{files_have_identical_content, remove_existing_slot_entry};
use super::TEMP_SYNC_SEQ;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use xcloom_core::fs_safe::{apfs_clone_or_copy, atomic_write_bytes};

/// Resolve the git worktree's own `GIT_DIR` (canonicalized) when `repo_dir` is inside a git
/// repository, so `xcodebuild` Run Script phases can be given `GIT_DIR` + `GIT_WORK_TREE`
/// pointing at the real checkout even while executing inside `slot/src`.
pub fn resolve_git_dir(repo_dir: &Path) -> Option<PathBuf> {
    let canon_repo = fs::canonicalize(repo_dir).unwrap_or_else(|_| repo_dir.to_path_buf());
    // Walk up from `canon_repo` to find the worktree root `.git` without spawning `git`.
    let mut cur = canon_repo.as_path();
    loop {
        let dot_git = cur.join(".git");
        if let Ok(meta) = fs::metadata(&dot_git) {
            if meta.is_dir() {
                return Some(fs::canonicalize(&dot_git).unwrap_or(dot_git));
            }
            if meta.is_file()
                && let Ok(raw) = fs::read_to_string(&dot_git)
                && let Some(target) = raw
                    .lines()
                    .next()
                    .and_then(|l| l.trim().strip_prefix("gitdir:"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let p = Path::new(target);
                let abs = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    cur.join(p)
                };
                if abs.is_dir() {
                    return Some(fs::canonicalize(&abs).unwrap_or(abs));
                }
            }
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    let out = Command::new("git")
        .args([
            "-C",
            &canon_repo.to_string_lossy(),
            "rev-parse",
            "--absolute-git-dir",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(&raw);
    Some(fs::canonicalize(&p).unwrap_or(p))
}

/// Find `(worktree_toplevel, git_common_dir)` quickly without spawning `git` when `.git` is an
/// ancestor of `repo_dir`, falling back to `git rev-parse` otherwise.
pub(crate) fn resolve_git_toplevel_and_common_dir(repo_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let canon_repo = fs::canonicalize(repo_dir).unwrap_or_else(|_| repo_dir.to_path_buf());
    let mut cur = canon_repo.as_path();
    loop {
        if let Some(common) = crate::cache_explain::fast_git_common_dir(cur) {
            let canon_top = fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
            let canon_common = fs::canonicalize(&common).unwrap_or(common);
            return Some((canon_top, canon_common));
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    let out = Command::new("git")
        .args([
            "-C",
            &canon_repo.to_string_lossy(),
            "rev-parse",
            "--show-toplevel",
            "--git-common-dir",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines();
    let top_raw = lines.next()?.trim();
    let common_raw = lines.next()?.trim();
    if top_raw.is_empty() || common_raw.is_empty() {
        return None;
    }
    let top = PathBuf::from(top_raw);
    let common = {
        let p = PathBuf::from(common_raw);
        if p.is_absolute() {
            p
        } else {
            canon_repo.join(p)
        }
    };
    Some((
        fs::canonicalize(&top).unwrap_or(top),
        fs::canonicalize(&common).unwrap_or(common),
    ))
}

/// Derive a stable repository pool key shared across all git worktrees of one repository
/// (`git rev-parse --git-common-dir` + relative monorepo subpath from `--show-toplevel`,
/// canonicalized + SHA-256 prefix), falling back to the canonical directory path hash for
/// non-git directories. Sibling apps in a monorepo (`apps/AppA` vs `apps/AppB`) get isolated
/// slot pools while `wt1/apps/AppA` and `wt2/apps/AppA` share one pool.
pub fn repo_key_for_worktree(repo_dir: &Path) -> String {
    let canon_repo = fs::canonicalize(repo_dir).unwrap_or_else(|_| repo_dir.to_path_buf());
    let mut h = Sha256::new();
    h.update(b"xcloom-warm-slots-v2\0");
    if let Some((top, common)) = resolve_git_toplevel_and_common_dir(&canon_repo) {
        let rel_prefix = canon_repo
            .strip_prefix(&top)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        h.update(common.to_string_lossy().as_bytes());
        h.update(b"\0");
        h.update(rel_prefix.as_bytes());
    } else {
        h.update(canon_repo.to_string_lossy().as_bytes());
    }
    hex::encode(&h.finalize()[..12])
}

/// Resolve the repository's current `HEAD` commit SHA, or an empty string for non-git dirs.
pub fn read_git_head(repo_dir: &Path) -> String {
    if let Some(fast) = fast_read_git_head(repo_dir) {
        return fast;
    }
    Command::new("git")
        .args(["-C", &repo_dir.to_string_lossy(), "rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn fast_read_git_head(repo_dir: &Path) -> Option<String> {
    let gitdir = resolve_git_dir(repo_dir)?;
    let head_raw = fs::read_to_string(gitdir.join("HEAD")).ok()?;
    let head = head_raw.trim();
    if let Some(ref_name) = head.strip_prefix("ref:") {
        let ref_name = ref_name.trim();
        let common = resolve_git_toplevel_and_common_dir(repo_dir)
            .map(|(_, c)| c)
            .unwrap_or(gitdir);
        if let Ok(sha) = fs::read_to_string(common.join(ref_name)) {
            let trimmed = sha.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if let Ok(packed) = fs::read_to_string(common.join("packed-refs")) {
            for line in packed.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                    continue;
                }
                if let Some((sha, name)) = line.split_once(' ')
                    && name.trim() == ref_name
                    && !sha.trim().is_empty()
                {
                    return Some(sha.trim().to_string());
                }
            }
        }
        return None;
    }
    if head.len() >= 7 && head.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(head.to_string())
    } else {
        None
    }
}

fn write_file_if_changed(path: &Path, bytes: &[u8]) -> Result<()> {
    if fs::read(path).ok().as_deref() == Some(bytes) {
        return Ok(());
    }
    atomic_write_bytes(path, bytes)
}

/// Maintain a constant-path slot-local gitdir (`<slot>/gitdir`) referenced by `<slot>/src/.git`
/// (`gitdir: ../gitdir`). Returns `Ok(true)` when git metadata is present and synced, `Ok(false)`
/// for non-git directories (removing any stale slot `.git` pointer).
///
/// Using a slot-local gitdir rather than exporting per-worktree `GIT_DIR` / `GIT_WORK_TREE`
/// keeps `xcodebuild`'s process environment byte-identical across worktrees while keeping the
/// caller worktree's `.git/index` completely untouched.
pub fn sync_slot_local_gitdir(caller_repo: &Path, slot_src: &Path) -> Result<bool> {
    let Some(slot_dir) = slot_src.parent() else {
        return Ok(false);
    };
    let slot_gitdir = slot_dir.join("gitdir");
    let dot_git_ptr = slot_src.join(".git");

    let Some(caller_git_dir) = resolve_git_dir(caller_repo) else {
        if dot_git_ptr.exists() || fs::symlink_metadata(&dot_git_ptr).is_ok() {
            let _ = remove_existing_slot_entry(&dot_git_ptr);
        }
        if slot_gitdir.exists() {
            let _ = fs::remove_dir_all(&slot_gitdir);
        }
        return Ok(false);
    };
    let canon_caller = fs::canonicalize(caller_repo).unwrap_or_else(|_| caller_repo.to_path_buf());
    let (worktree_top, git_common_dir) = resolve_git_toplevel_and_common_dir(&canon_caller)
        .unwrap_or_else(|| (canon_caller.clone(), caller_git_dir.clone()));

    fs::create_dir_all(&slot_gitdir)
        .with_context(|| format!("creating slot gitdir {}", slot_gitdir.display()))?;

    // `commondir` points to the shared repository `.git` (constant across all worktrees of a repo).
    let common_body = format!("{}\n", git_common_dir.display());
    write_file_if_changed(&slot_gitdir.join("commondir"), common_body.as_bytes())?;

    // `gitdir` points back to `<slot>/src/.git` (constant path inside the slot).
    let back_ptr = format!("{}\n", dot_git_ptr.display());
    write_file_if_changed(&slot_gitdir.join("gitdir"), back_ptr.as_bytes())?;

    // Sync `HEAD` (content-diffed) from caller's worktree gitdir.
    let caller_head = caller_git_dir.join("HEAD");
    if let Ok(head_bytes) = fs::read(&caller_head) {
        write_file_if_changed(&slot_gitdir.join("HEAD"), &head_bytes)?;
    }

    // Clone/copy caller's `index` into the slot-local gitdir only when building at the worktree
    // root (so `git status` matches the caller worktree without locking or mutating caller's index).
    let slot_index = slot_gitdir.join("index");
    let caller_index = caller_git_dir.join("index");
    if canon_caller == worktree_top && caller_index.is_file() {
        let same_index = fs::metadata(&slot_index)
            .ok()
            .zip(fs::metadata(&caller_index).ok())
            .is_some_and(|(dm, sm)| {
                dm.len() == sm.len()
                    && files_have_identical_content(&caller_index, &slot_index).unwrap_or(false)
            });
        if !same_index {
            let seq = TEMP_SYNC_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = slot_gitdir.join(format!(".xcloom-index-tmp-{}-{seq}", std::process::id()));
            if apfs_clone_or_copy(&caller_index, &tmp).is_ok() {
                if fs::rename(&tmp, &slot_index).is_err() {
                    let _ = fs::remove_file(&tmp);
                }
            } else {
                let _ = fs::remove_file(&tmp);
            }
        }
    } else if slot_index.exists() {
        let _ = fs::remove_file(&slot_index);
    }

    // Write constant `<slot>/src/.git` pointer file (`gitdir: ../gitdir`).
    if let Ok(meta) = fs::symlink_metadata(&dot_git_ptr)
        && (meta.file_type().is_dir() || meta.file_type().is_symlink())
    {
        remove_existing_slot_entry(&dot_git_ptr)?;
    }
    write_file_if_changed(&dot_git_ptr, b"gitdir: ../gitdir\n")?;
    Ok(true)
}
