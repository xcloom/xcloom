//! Git branch/HEAD and worktree fingerprints read for script phase memoization.

use super::{snapshot_dir_tree, SnapshotEntry, StatHashCache, SCRIPT_MEMO_MAX_GIT_DIRTY};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn git_binary_path() -> &'static str {
    if Path::new("/usr/bin/git").is_file() {
        "/usr/bin/git"
    } else {
        "git"
    }
}

/// Resolve git `HEAD` SHA and short branch name directly from `.git/` metadata (0 subprocesses)
/// for standard repositories and linked git worktrees. Returns `None` on non-standard layouts
/// (e.g. reftables or nested subdirectories) so callers fall back cleanly to `git`.
pub(in crate::direct_macos) fn read_git_branch_and_head_fast(
    repo_dir: &Path,
) -> Option<(String, String)> {
    let dot_git = repo_dir.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    let (git_dir, common_dir) = if meta.is_dir() {
        (dot_git.clone(), dot_git)
    } else if meta.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let rel = raw.trim().strip_prefix("gitdir:")?.trim();
        let gdir = if Path::new(rel).is_absolute() {
            PathBuf::from(rel)
        } else {
            repo_dir.join(rel)
        };
        let cdir = fs::read_to_string(gdir.join("commondir"))
            .ok()
            .map(|c| {
                let ct = c.trim();
                if Path::new(ct).is_absolute() {
                    PathBuf::from(ct)
                } else {
                    gdir.join(ct)
                }
            })
            .unwrap_or_else(|| gdir.clone());
        (gdir, cdir)
    } else {
        return None;
    };

    let head_raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head_trim = head_raw.trim();
    let (branch, sha) = if let Some(ref_name) = head_trim.strip_prefix("ref:") {
        let ref_name = ref_name.trim();
        let branch = ref_name
            .strip_prefix("refs/heads/")
            .unwrap_or(ref_name)
            .to_string();
        let loose = fs::read_to_string(git_dir.join(ref_name))
            .or_else(|_| fs::read_to_string(common_dir.join(ref_name)))
            .ok()
            .map(|s| s.trim().to_string());
        let sha = match loose {
            Some(s) => s,
            None => {
                let packed = fs::read_to_string(common_dir.join("packed-refs")).ok()?;
                let mut found = None;
                for line in packed.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                        continue;
                    }
                    if let Some((oid, r)) = line.split_once(' ')
                        && r.trim() == ref_name
                    {
                        found = Some(oid.trim().to_string());
                        break;
                    }
                }
                found?
            }
        };
        (branch, sha)
    } else {
        ("DETACHED".to_string(), head_trim.to_string())
    };
    if (sha.len() == 40 || sha.len() == 64) && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some((branch, sha))
    } else {
        None
    }
}

/// Compute a deterministic fingerprint of a git worktree's branch, HEAD, and dirty/untracked files
/// (`GIT_OPTIONAL_LOCKS=0` so concurrent target builds never contend on `.git/index.lock`).
/// Returns `None` if `repo_dir` is not a git worktree or has more than `SCRIPT_MEMO_MAX_GIT_DIRTY`
/// dirty paths (fail closed).
pub(super) fn git_worktree_state_and_fingerprint(
    repo_dir: &Path,
    stat_cache: &StatHashCache,
) -> Option<(String, BTreeMap<String, Option<SnapshotEntry>>)> {
    let (branch, head_sha, dirty_paths) =
        if let Some(cached) = stat_cache.get_git_status_memo(repo_dir) {
            cached?
        } else {
            let git = git_binary_path();
            let (branch, head_sha) = if let Some(fast) = read_git_branch_and_head_fast(repo_dir) {
                fast
            } else {
                let head_out = Command::new(git)
                    .args(["rev-parse", "--verify", "HEAD"])
                    .current_dir(repo_dir)
                    .env("GIT_OPTIONAL_LOCKS", "0")
                    .output()
                    .ok()?;
                if !head_out.status.success() {
                    stat_cache.set_git_status_memo(repo_dir, None);
                    return None;
                }
                let head_sha = String::from_utf8_lossy(&head_out.stdout).trim().to_string();
                let branch_out = Command::new(git)
                    .args(["symbolic-ref", "--quiet", "--short", "HEAD"])
                    .current_dir(repo_dir)
                    .env("GIT_OPTIONAL_LOCKS", "0")
                    .output()
                    .ok()?;
                let branch = if branch_out.status.success() {
                    String::from_utf8_lossy(&branch_out.stdout)
                        .trim()
                        .to_string()
                } else {
                    "DETACHED".to_string()
                };
                (branch, head_sha)
            };
            let status_out = Command::new(git)
                .args(["status", "--porcelain=v1", "-z", "--untracked-files=normal"])
                .current_dir(repo_dir)
                .env("GIT_OPTIONAL_LOCKS", "0")
                .output()
                .ok()?;
            if !status_out.status.success() {
                stat_cache.set_git_status_memo(repo_dir, None);
                return None;
            }

            let mut dirty_paths: Vec<(String, String)> = Vec::new();
            let bytes = &status_out.stdout;
            let mut pos = 0usize;
            while pos < bytes.len() {
                let Some(nul) = bytes[pos..].iter().position(|&b| b == 0) else {
                    break;
                };
                let rec = &bytes[pos..pos + nul];
                pos += nul + 1;
                if rec.len() < 4 {
                    continue;
                }
                let xy = String::from_utf8_lossy(&rec[..2]).into_owned();
                let path_str = String::from_utf8_lossy(&rec[3..]).into_owned();
                // Renames/copies emit an extra NUL-terminated original path record.
                if (xy.as_bytes()[0] == b'R'
                    || xy.as_bytes()[0] == b'C'
                    || xy.as_bytes()[1] == b'R'
                    || xy.as_bytes()[1] == b'C')
                    && let Some(next_nul) = bytes[pos..].iter().position(|&b| b == 0)
                {
                    pos += next_nul + 1;
                }
                dirty_paths.push((xy, path_str));
                if dirty_paths.len() > SCRIPT_MEMO_MAX_GIT_DIRTY {
                    stat_cache.set_git_status_memo(repo_dir, None);
                    return None;
                }
            }
            dirty_paths.sort();
            stat_cache.set_git_status_memo(
                repo_dir,
                Some((branch.clone(), head_sha.clone(), dirty_paths.clone())),
            );
            (branch, head_sha, dirty_paths)
        };

    let mut dirty_map: BTreeMap<String, Option<SnapshotEntry>> = BTreeMap::new();
    let mut h = Sha256::new();
    h.update(b"xcloom-git-wt-fp-v1\0");
    h.update(branch.as_bytes());
    h.update(b"\0");
    h.update(head_sha.as_bytes());
    h.update(b"\0");

    for (xy, rel) in dirty_paths {
        h.update(xy.as_bytes());
        h.update(b":");
        h.update(rel.as_bytes());
        h.update(b"\0");
        let full = repo_dir.join(&rel);
        match fs::symlink_metadata(&full) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&full)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                h.update(b"L:");
                h.update(target.as_bytes());
                h.update(b"\0");
                dirty_map.insert(rel, Some(SnapshotEntry::Symlink { target }));
            }
            Ok(meta) if meta.is_file() => {
                let (len, d) = stat_cache.hash_file(&full).ok()?;
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    meta.permissions().mode() & 0o777
                };
                #[cfg(not(unix))]
                let mode = 0o644;
                h.update(b"F:");
                h.update(len.to_le_bytes());
                h.update(d);
                dirty_map.insert(
                    rel,
                    Some(SnapshotEntry::File {
                        len,
                        sha256: d,
                        mode,
                    }),
                );
            }
            Ok(meta) if meta.is_dir() => {
                let sub = snapshot_dir_tree(&full, &[], stat_cache);
                if sub.len() > SCRIPT_MEMO_MAX_GIT_DIRTY {
                    return None;
                }
                for (sub_rel, sub_entry) in sub {
                    let joined = format!("{}/{}", rel.trim_end_matches('/'), sub_rel);
                    h.update(b"DF:");
                    h.update(joined.as_bytes());
                    h.update(b"\0");
                    match &sub_entry {
                        SnapshotEntry::File { len, sha256, .. } => {
                            h.update(len.to_le_bytes());
                            h.update(sha256);
                        }
                        SnapshotEntry::Symlink { target } => {
                            h.update(target.as_bytes());
                        }
                    }
                    dirty_map.insert(joined, Some(sub_entry));
                }
            }
            _ => {
                h.update(b"MISSING\0");
                dirty_map.insert(rel, None);
            }
        }
    }
    Some((hex::encode(h.finalize()), dirty_map))
}

/// Lightweight wrapper returning only the git worktree fingerprint (branch + HEAD + dirty files).
pub(in crate::direct_macos) fn git_worktree_fingerprint_only(
    repo_dir: &Path,
    stat_cache: &StatHashCache,
) -> Option<String> {
    git_worktree_state_and_fingerprint(repo_dir, stat_cache).map(|(fp, _)| fp)
}
