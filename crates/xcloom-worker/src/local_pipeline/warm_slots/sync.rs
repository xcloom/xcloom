//! Content-diff and manifest-accelerated worktree mirroring into a warm slot's `src/` tree.

use super::eligibility::{check_symlink_escape, relative_path_between};
use super::git::sync_slot_local_gitdir;
use super::{should_skip_name, WarmSlotSyncStats, TEMP_SYNC_SEQ};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use xcloom_core::fs_safe::{
    apfs_clone_or_copy, atomic_write_bytes, lexical_normalize, set_mtime_owner_safe,
};

const SLOT_MANIFEST_VERSION: u32 = 1;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct SlotManifestEntry {
    size: u64,
    src_mtime_ns: i128,
    dst_mtime_ns: i128,
    dst_ino: u64,
    mode: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SlotSyncManifest {
    version: u32,
    entries: BTreeMap<String, SlotManifestEntry>,
}

fn slot_manifest_path(slot_src: &Path) -> Option<PathBuf> {
    slot_src.parent().map(|p| p.join("slot.manifest.json"))
}

fn load_slot_manifest(slot_src: &Path) -> SlotSyncManifest {
    let Some(path) = slot_manifest_path(slot_src) else {
        return SlotSyncManifest {
            version: SLOT_MANIFEST_VERSION,
            entries: BTreeMap::new(),
        };
    };
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<SlotSyncManifest>(&raw).ok())
        .filter(|m| m.version == SLOT_MANIFEST_VERSION)
        .unwrap_or_else(|| SlotSyncManifest {
            version: SLOT_MANIFEST_VERSION,
            entries: BTreeMap::new(),
        })
}

fn save_slot_manifest(slot_src: &Path, manifest: &SlotSyncManifest) {
    let Some(path) = slot_manifest_path(slot_src) else {
        return;
    };
    let Ok(bytes) = serde_json::to_vec(manifest) else {
        return;
    };
    let _ = atomic_write_bytes(&path, &bytes);
}

fn mtime_nanos(meta: &fs::Metadata) -> i128 {
    match meta.modified() {
        Ok(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_nanos() as i128,
            Err(e) => -(e.duration().as_nanos() as i128),
        },
        Err(_) => 0,
    }
}

#[cfg(unix)]
fn file_inode(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn file_inode(_meta: &fs::Metadata) -> u64 {
    0
}

#[cfg(unix)]
fn file_mode_bits(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn file_mode_bits(_meta: &fs::Metadata) -> u32 {
    0o644
}

/// Return `true` iff two regular files have identical bytes (streaming 64 KiB comparison).
pub(super) fn files_have_identical_content(a: &Path, b: &Path) -> Result<bool> {
    let mut fa = File::open(a).with_context(|| format!("opening {}", a.display()))?;
    let mut fb = File::open(b).with_context(|| format!("opening {}", b.display()))?;
    let mut buf_a = [0u8; 65536];
    let mut buf_b = [0u8; 65536];
    loop {
        let na = fa.read(&mut buf_a)?;
        let nb = fb.read(&mut buf_b)?;
        if na != nb {
            return Ok(false);
        }
        if na == 0 {
            return Ok(true);
        }
        if buf_a[..na] != buf_b[..nb] {
            return Ok(false);
        }
    }
}

/// Atomically copy/clone `src` into `dst` and explicitly bump `dst`'s `mtime` to at least
/// `SystemTime::now()` (and strictly newer than `prev_dst_mtime` when present) so Xcode/llbuild
/// always detects edits even when switching to an older commit with an older source timestamp.
/// Preserves `0444`/`0555` read-only and `0755` executable modes cleanly.
fn atomic_sync_file_with_bumped_mtime(
    src: &Path,
    dst: &Path,
    prev_dst_mtime: Option<SystemTime>,
) -> Result<()> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow::anyhow!("destination {} has no parent dir", dst.display()))?;
    fs::create_dir_all(parent)?;
    let seq = TEMP_SYNC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".xcloom-slot-tmp-{}-{seq}", std::process::id()));
    apfs_clone_or_copy(src, &tmp)?;
    let now = SystemTime::now();
    let target_mtime = match prev_dst_mtime {
        Some(prev) if prev >= now => prev.checked_add(Duration::from_millis(10)).unwrap_or(now),
        _ => now,
    };
    if let Err(err) = set_mtime_owner_safe(&tmp, target_mtime) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(err)
            .with_context(|| format!("renaming {} -> {}", tmp.display(), dst.display()));
    }
    Ok(())
}

/// On case-insensitive filesystems (macOS APFS default), resolve a case-only rename
/// (`Foo.swift` -> `foo.swift` or `Dir` -> `dir`) via a two-step rename before writing or pruning
/// so `prune_stale_slot_entries` never deletes the renamed entry.
fn reconcile_case_only_rename(
    dst_dir: &Path,
    expected_name: &str,
    dst_exact_names: &mut HashSet<String>,
    dst_lower_to_exact: &mut HashMap<String, String>,
) -> Result<bool> {
    if dst_exact_names.contains(expected_name) {
        return Ok(false);
    }
    let lower = expected_name.to_ascii_lowercase();
    let Some(old_name) = dst_lower_to_exact.get(&lower).cloned() else {
        return Ok(false);
    };
    if old_name == expected_name {
        return Ok(false);
    }
    let seq = TEMP_SYNC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".xcloom-case-tmp-{}-{seq}", std::process::id());
    let old_path = dst_dir.join(&old_name);
    let tmp_path = dst_dir.join(&tmp_name);
    let new_path = dst_dir.join(expected_name);
    fs::rename(&old_path, &tmp_path).with_context(|| {
        format!(
            "case-rename step 1 {} -> {}",
            old_path.display(),
            tmp_path.display()
        )
    })?;
    if let Err(err) = fs::rename(&tmp_path, &new_path) {
        let _ = fs::rename(&tmp_path, &old_path);
        return Err(err).with_context(|| {
            format!(
                "case-rename step 2 {} -> {}",
                tmp_path.display(),
                new_path.display()
            )
        });
    }
    dst_exact_names.remove(&old_name);
    dst_exact_names.insert(expected_name.to_string());
    dst_lower_to_exact.insert(lower, expected_name.to_string());
    Ok(true)
}

pub(super) fn remove_existing_slot_entry(path: &Path) -> Result<()> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if meta.file_type().is_dir() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn prune_stale_slot_entries(
    canon_slot_src: &Path,
    rel_dir: &Path,
    expected_entries: &BTreeSet<PathBuf>,
    expected_dirs: &BTreeSet<PathBuf>,
) -> Result<usize> {
    let abs_dir = if rel_dir.as_os_str().is_empty() {
        canon_slot_src.to_path_buf()
    } else {
        canon_slot_src.join(rel_dir)
    };
    let mut removed = 0usize;
    let mut children: Vec<PathBuf> = Vec::new();
    for ent in fs::read_dir(&abs_dir)? {
        children.push(ent?.path());
    }
    children.sort();

    for child in children {
        let name = child
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.is_empty() || should_skip_name(&name) {
            continue;
        }
        let rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_dir.join(&name)
        };
        let meta = fs::symlink_metadata(&child)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            removed +=
                prune_stale_slot_entries(canon_slot_src, &rel, expected_entries, expected_dirs)?;
            if !expected_dirs.contains(&rel)
                && child.starts_with(canon_slot_src)
                && child != canon_slot_src
            {
                let _ = fs::remove_dir_all(&child);
            }
        } else if !expected_entries.contains(&rel) && child.starts_with(canon_slot_src) {
            fs::remove_file(&child)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Content-diff and timestamp-preserving sync from `repo_dir` into `slot_src`.
///
/// - Uses `slot.manifest.json` fast path to skip re-reading unchanged files when `(size, mtime, ino, mode)` match.
/// - Leaves unchanged files completely untouched (preserving `mtime` and inode).
/// - Clones/copies changed or new files atomically and bumps their `mtime` to `>= now`.
/// - Rewrites valid intra-repo absolute symlinks to relative symlinks and fails closed on escaping symlinks.
/// - Handles case-only renames on case-insensitive APFS before pruning.
/// - Removes stale files/directories strictly confined under `slot_src` (never touching `DerivedData/`).
pub fn sync_worktree_to_slot(repo_dir: &Path, slot_src: &Path) -> Result<WarmSlotSyncStats> {
    let t0 = Instant::now();
    let canon_repo = fs::canonicalize(repo_dir)
        .with_context(|| format!("canonicalizing {}", repo_dir.display()))?;
    fs::create_dir_all(slot_src)
        .with_context(|| format!("creating slot src dir {}", slot_src.display()))?;
    let canon_slot_src = fs::canonicalize(slot_src)
        .with_context(|| format!("canonicalizing {}", slot_src.display()))?;

    let prev_manifest = load_slot_manifest(&canon_slot_src);
    let mut next_manifest = SlotSyncManifest {
        version: SLOT_MANIFEST_VERSION,
        entries: BTreeMap::new(),
    };

    let mut stats = WarmSlotSyncStats::default();
    let mut expected_entries: BTreeSet<PathBuf> = BTreeSet::new();
    let mut expected_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    // Walk `canon_repo` and mirror into `canon_slot_src`.
    let mut dir_stack: Vec<PathBuf> = vec![PathBuf::new()];
    while let Some(rel_dir) = dir_stack.pop() {
        let src_dir = if rel_dir.as_os_str().is_empty() {
            canon_repo.clone()
        } else {
            canon_repo.join(&rel_dir)
        };
        let dst_dir = if rel_dir.as_os_str().is_empty() {
            canon_slot_src.clone()
        } else {
            canon_slot_src.join(&rel_dir)
        };
        fs::create_dir_all(&dst_dir)?;

        // Snapshot actual on-disk spellings in `dst_dir` to detect case-only renames on APFS.
        let mut dst_exact_names: HashSet<String> = HashSet::new();
        let mut dst_lower_to_exact: HashMap<String, String> = HashMap::new();
        if let Ok(dst_rd) = fs::read_dir(&dst_dir) {
            for ent in dst_rd.flatten() {
                let dname = ent.file_name().to_string_lossy().into_owned();
                dst_lower_to_exact.insert(dname.to_ascii_lowercase(), dname.clone());
                dst_exact_names.insert(dname);
            }
        }

        let mut children: Vec<PathBuf> = Vec::new();
        for ent in
            fs::read_dir(&src_dir).with_context(|| format!("reading {}", src_dir.display()))?
        {
            children.push(ent?.path());
        }
        children.sort();

        for src_path in children {
            let name = src_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.is_empty() || should_skip_name(&name) {
                continue;
            }
            let case_renamed = reconcile_case_only_rename(
                &dst_dir,
                &name,
                &mut dst_exact_names,
                &mut dst_lower_to_exact,
            )?;

            let rel_path = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel_dir.join(&name)
            };
            let dst_path = canon_slot_src.join(&rel_path);
            let src_meta = fs::symlink_metadata(&src_path)
                .with_context(|| format!("stat {}", src_path.display()))?;
            let ft = src_meta.file_type();

            if ft.is_symlink() {
                if let Some(reason) = check_symlink_escape(&src_path, &canon_repo)? {
                    bail!("warm slot sync refused escaping symlink: {reason}");
                }
                expected_entries.insert(rel_path);
                let raw_target = fs::read_link(&src_path)?;
                // Rewrite valid intra-repo absolute symlinks to relative symlinks so `slot/src`
                // never dereferences files back in `caller_repo`.
                let effective_target = if raw_target.is_absolute() {
                    let norm_target = lexical_normalize(&raw_target);
                    let src_parent = src_path.parent().unwrap_or(&canon_repo);
                    relative_path_between(src_parent, &norm_target)
                } else {
                    raw_target
                };
                let same_link = !case_renamed
                    && fs::symlink_metadata(&dst_path)
                        .ok()
                        .is_some_and(|m| m.file_type().is_symlink())
                    && fs::read_link(&dst_path).ok().as_deref() == Some(effective_target.as_path());
                if same_link {
                    stats.unchanged_files += 1;
                } else {
                    remove_existing_slot_entry(&dst_path)?;
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(&effective_target, &dst_path)?;
                    #[cfg(not(unix))]
                    fs::copy(&src_path, &dst_path)?;
                    stats.synced_files += 1;
                }
                continue;
            }

            if ft.is_dir() {
                if let Ok(dm) = fs::symlink_metadata(&dst_path)
                    && !dm.file_type().is_dir()
                {
                    fs::remove_file(&dst_path)?;
                }
                expected_dirs.insert(rel_path.clone());
                dir_stack.push(rel_path);
                continue;
            }

            if !ft.is_file() {
                continue;
            }

            let rel_key = rel_path.to_string_lossy().into_owned();
            expected_entries.insert(rel_path);
            let src_size = src_meta.len();
            let src_mtime_ns = mtime_nanos(&src_meta);
            let src_mode = file_mode_bits(&src_meta);

            let existing_dst = fs::symlink_metadata(&dst_path).ok();
            let mut prev_mtime: Option<SystemTime> = None;
            if let Some(ref dm) = existing_dst {
                if dm.file_type().is_file() {
                    prev_mtime = dm.modified().ok();
                    let dst_mtime_ns = mtime_nanos(dm);
                    let dst_ino = file_inode(dm);
                    let dst_mode = file_mode_bits(dm);
                    // Fast path: manifest proves both source and slot files are unchanged.
                    let manifest_hit = !case_renamed
                        && prev_manifest.entries.get(&rel_key).is_some_and(|rec| {
                            rec.size == src_size
                                && rec.src_mtime_ns == src_mtime_ns
                                && rec.mode == src_mode
                                && dm.len() == src_size
                                && rec.dst_mtime_ns == dst_mtime_ns
                                && rec.dst_ino == dst_ino
                                && dst_mode == src_mode
                        });
                    if manifest_hit {
                        next_manifest.entries.insert(
                            rel_key,
                            SlotManifestEntry {
                                size: src_size,
                                src_mtime_ns,
                                dst_mtime_ns,
                                dst_ino,
                                mode: src_mode,
                            },
                        );
                        stats.unchanged_files += 1;
                        continue;
                    }
                    if !case_renamed
                        && dm.len() == src_size
                        && files_have_identical_content(&src_path, &dst_path)?
                    {
                        let effective_mode = if dst_mode != src_mode {
                            // Mode-only change (`chmod`): update permissions in place so `mtime`
                            // and inode stay intact and Xcode/llbuild does not recompile unchanged bytes.
                            #[cfg(unix)]
                            {
                                fs::set_permissions(&dst_path, src_meta.permissions())
                                    .with_context(|| {
                                        format!("updating permissions on {}", dst_path.display())
                                    })?;
                            }
                            src_mode
                        } else {
                            dst_mode
                        };
                        next_manifest.entries.insert(
                            rel_key,
                            SlotManifestEntry {
                                size: src_size,
                                src_mtime_ns,
                                dst_mtime_ns,
                                dst_ino,
                                mode: effective_mode,
                            },
                        );
                        stats.unchanged_files += 1;
                        continue;
                    }
                } else if dm.file_type().is_dir() {
                    fs::remove_dir_all(&dst_path)?;
                } else {
                    fs::remove_file(&dst_path)?;
                }
            }
            atomic_sync_file_with_bumped_mtime(&src_path, &dst_path, prev_mtime)?;
            if let Ok(new_dm) = fs::symlink_metadata(&dst_path) {
                next_manifest.entries.insert(
                    rel_key,
                    SlotManifestEntry {
                        size: src_size,
                        src_mtime_ns,
                        dst_mtime_ns: mtime_nanos(&new_dm),
                        dst_ino: file_inode(&new_dm),
                        mode: file_mode_bits(&new_dm),
                    },
                );
            }
            stats.synced_files += 1;
        }
    }

    // Prune stale files and directories strictly inside `canon_slot_src`.
    stats.removed_files = prune_stale_slot_entries(
        &canon_slot_src,
        Path::new(""),
        &expected_entries,
        &expected_dirs,
    )?;

    // Maintain a constant-path slot-local gitdir (`slot/src/.git` -> `../gitdir`) so Run Script
    // phases running `git rev-parse` / `git describe` / `git status` succeed without passing
    // worktree-specific `GIT_DIR` / `GIT_WORK_TREE` env vars that bust Xcode's environment hash.
    let _ = sync_slot_local_gitdir(&canon_repo, &canon_slot_src);

    save_slot_manifest(&canon_slot_src, &next_manifest);
    stats.sync_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    Ok(stats)
}
