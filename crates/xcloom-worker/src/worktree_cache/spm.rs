//! Shared `Package.resolved`-keyed SwiftPM checkout snapshot seeding and atomic publishing.

use super::gc::ActivityLock;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Shared SwiftPM checkout snapshots kept in the store.
pub const MAX_SPM_SNAPSHOTS: usize = 8;

pub(super) const SPM_HASH_MARKER: &str = ".xcloom-resolved-hash";
const SPM_SNAPSHOT_COMPLETE_MARKER: &str = ".xcloom-snapshot-complete";

/// `Package.resolved` of the workspace/project selected by `container_args`
/// (`-workspace X` / `-project Y`), relative to `repo`.
pub fn package_resolved_path(repo: &Path, container_args: &[String]) -> Option<PathBuf> {
    let mut it = container_args.iter();
    while let Some(a) = it.next() {
        let Some(v) = it.clone().next() else { break };
        let base = repo.join(v);
        let candidate = match a.as_str() {
            "-workspace" => base.join("xcshareddata/swiftpm/Package.resolved"),
            "-project" => base.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved"),
            _ => continue,
        };
        return candidate.is_file().then_some(candidate);
    }
    None
}

/// Locate the authoritative `Package.resolved` for a standalone `Package.swift` directory:
/// checks `<pkg_root>/Package.resolved` first, then walks ancestors up to `confine_root`
/// (inclusive) looking for `<dir>/Package.resolved`, `<dir>/*.xcworkspace/xcshareddata/swiftpm/Package.resolved`,
/// or `<dir>/*.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved`.
pub fn standalone_spm_package_resolved_path(
    pkg_root: &Path,
    confine_root: &Path,
) -> Option<PathBuf> {
    let pkg_canon = fs::canonicalize(pkg_root).unwrap_or_else(|_| pkg_root.to_path_buf());
    let confine_canon =
        fs::canonicalize(confine_root).unwrap_or_else(|_| confine_root.to_path_buf());
    let direct = pkg_canon.join("Package.resolved");
    if direct.is_file() {
        return Some(direct);
    }
    let mut cur = pkg_canon.parent();
    while let Some(dir) = cur {
        if !dir.starts_with(&confine_canon) && dir != confine_canon {
            break;
        }
        let dir_pr = dir.join("Package.resolved");
        if dir_pr.is_file() {
            return Some(dir_pr);
        }
        if let Ok(rd) = fs::read_dir(dir) {
            let mut ws_candidates: Vec<PathBuf> = Vec::new();
            let mut proj_candidates: Vec<PathBuf> = Vec::new();
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_dir() {
                    continue;
                }
                match p.extension().and_then(|s| s.to_str()) {
                    Some("xcworkspace") => {
                        let pr = p.join("xcshareddata/swiftpm/Package.resolved");
                        if pr.is_file() {
                            ws_candidates.push(pr);
                        }
                    }
                    Some("xcodeproj") => {
                        let pr =
                            p.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
                        if pr.is_file() {
                            proj_candidates.push(pr);
                        }
                    }
                    _ => {}
                }
            }
            ws_candidates.sort();
            if let Some(found) = ws_candidates.into_iter().next() {
                return Some(found);
            }
            proj_candidates.sort();
            if let Some(found) = proj_candidates.into_iter().next() {
                return Some(found);
            }
        }
        if dir == confine_canon {
            break;
        }
        cur = dir.parent();
    }
    None
}

/// Content key of a resolved package graph for one Xcode build.
pub fn spm_snapshot_key(resolved: &[u8], xcode_build: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-spm-v1\0");
    h.update(xcode_build.as_bytes());
    h.update([0]);
    h.update(resolved);
    hex::encode(&h.finalize()[..12])
}

pub fn spm_store_dir(cache_base: &Path) -> PathBuf {
    cache_base.join("source-packages")
}

/// True iff `snap` is a completely committed shared `SourcePackages` snapshot (containing both
/// `checkouts/` and the atomic completion marker `.xcloom-snapshot-complete`).
pub fn is_complete_spm_snapshot(snap: &Path) -> bool {
    snap.join("checkouts").is_dir() && snap.join(SPM_SNAPSHOT_COMPLETE_MARKER).is_file()
}

/// Compute the expected SwiftPM snapshot key for `resolved` (`Package.resolved`) and `xcode_build`.
pub fn expected_spm_snapshot_key(
    resolved: Option<&Path>,
    xcode_build: &str,
) -> Result<Option<String>> {
    let Some(resolved) = resolved.filter(|p| p.is_file()) else {
        return Ok(None);
    };
    Ok(Some(spm_snapshot_key(&fs::read(resolved)?, xcode_build)))
}

/// True iff `derived_data/SourcePackages/checkouts` exists AND its `.xcloom-resolved-hash` marker
/// matches `expected_key` exactly (proving checkouts were resolved or seeded for that exact
/// `Package.resolved` + Xcode build rather than left stale from an earlier revision).
pub fn source_packages_matches_key(derived_data: &Path, expected_key: &str) -> bool {
    let local = derived_data.join("SourcePackages");
    local.join("checkouts").is_dir()
        && fs::read_to_string(local.join(SPM_HASH_MARKER))
            .ok()
            .as_deref()
            .map(str::trim)
            == Some(expected_key)
}

/// Remove any existing `.xcloom-resolved-hash` marker inside `derived_data/SourcePackages` before
/// invoking `xcodebuild -resolvePackageDependencies` so an interrupted resolve never leaves a
/// stale marker behind.
pub fn clear_source_packages_marker(derived_data: &Path) {
    let _ = fs::remove_file(derived_data.join("SourcePackages").join(SPM_HASH_MARKER));
}

/// Stamp `derived_data/SourcePackages/.xcloom-resolved-hash` AFTER `xcodebuild` (or
/// `xcodebuild -resolvePackageDependencies`) has freshly verified/resolved checkouts against
/// `resolved` (`Package.resolved`). Never call on unverified checkouts.
pub fn mark_source_packages_verified(
    derived_data: &Path,
    resolved: Option<&Path>,
    xcode_build: &str,
) -> Result<Option<String>> {
    let Some(key) = expected_spm_snapshot_key(resolved, xcode_build)? else {
        return Ok(None);
    };
    let local = derived_data.join("SourcePackages");
    if !local.join("checkouts").is_dir() {
        return Ok(None);
    }
    fs::write(local.join(SPM_HASH_MARKER), &key)?;
    Ok(Some(key))
}

/// Seed `derived_data/SourcePackages` copy-on-write (APFS `clonefile`) from the shared snapshot
/// matching the worktree's current `Package.resolved`. Each worktree keeps a private copy, so
/// concurrent builds never write to the same SwiftPM state. Returns a decision line.
pub fn seed_source_packages(
    cache_base: &Path,
    derived_data: &Path,
    resolved: Option<&Path>,
    xcode_build: &str,
) -> Result<Option<String>> {
    let Some(resolved) = resolved else {
        return Ok(Some(
            "SwiftPM: no Package.resolved yet; packages resolve inside this worktree".into(),
        ));
    };
    let key = spm_snapshot_key(&fs::read(resolved)?, xcode_build);
    let local = derived_data.join("SourcePackages");
    if source_packages_matches_key(derived_data, &key) {
        return Ok(Some(format!(
            "SwiftPM: checkouts already match Package.resolved ({key})"
        )));
    }
    let snap = spm_store_dir(cache_base).join(&key);
    if !is_complete_spm_snapshot(&snap) {
        return Ok(Some(format!(
            "SwiftPM: first build of Package.resolved {key}; checkouts will be published for other worktrees"
        )));
    }
    let tmp = derived_data.join(format!(".SourcePackages.seed-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    xcloom_core::fs_clone::clone_or_copy_entry(&snap, &tmp)
        .with_context(|| format!("cloning SwiftPM snapshot {}", snap.display()))?;
    let _ = fs::remove_file(tmp.join(SPM_SNAPSHOT_COMPLETE_MARKER));
    if local.exists() {
        fs::remove_dir_all(&local).with_context(|| format!("removing {}", local.display()))?;
    }
    fs::rename(&tmp, &local)?;
    fs::write(local.join(SPM_HASH_MARKER), &key)?;
    touch(&snap);
    Ok(Some(format!(
        "SwiftPM: checkouts seeded from shared snapshot {key}"
    )))
}

/// Publish this worktree's verified `SourcePackages` checkouts under the key of `Package.resolved`,
/// atomically, and trim old snapshots.
///
/// Safety invariant: NEVER stamps or overwrites `.xcloom-resolved-hash` on unverified checkouts!
/// Callers must only publish after `derived_data/SourcePackages` was freshly resolved by
/// `xcodebuild` (and marked via [`mark_source_packages_verified`]) or seeded for the exact key.
/// Destination snapshot check, partial-snapshot repair, rename commit, and trim are serialized
/// behind a cross-process `flock` (`.publish.lock` in the snapshot store directory) so concurrent
/// publishers can never race and delete a freshly committed snapshot.
pub fn publish_source_packages(
    cache_base: &Path,
    derived_data: &Path,
    resolved: Option<&Path>,
    xcode_build: &str,
) -> Result<Option<String>> {
    static PUBLISH_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let Some(key) = expected_spm_snapshot_key(resolved, xcode_build)? else {
        return Ok(None);
    };
    let local = derived_data.join("SourcePackages");
    if !source_packages_matches_key(derived_data, &key) {
        return Ok(None);
    }
    let store = spm_store_dir(cache_base);
    let dest = store.join(&key);
    if is_complete_spm_snapshot(&dest) {
        return Ok(None);
    }
    fs::create_dir_all(&store)?;
    let seq = PUBLISH_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = store.join(format!(".tmp-{key}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    xcloom_core::fs_clone::clone_or_copy_entry(&local, &tmp)?;
    fs::write(tmp.join(SPM_SNAPSHOT_COMPLETE_MARKER), &key)?;

    // Serialize destination existence check, partial-snapshot repair, atomic commit, and trim
    // across concurrent threads and processes via `.publish.lock` in `store`.
    let publish_lock_path = store.join(".publish.lock");
    let Some(_publish_lock) = ActivityLock::exclusive_blocking(&publish_lock_path) else {
        let _ = fs::remove_dir_all(&tmp);
        anyhow::bail!(
            "failed to acquire SwiftPM snapshot publish lock {}",
            publish_lock_path.display()
        );
    };

    // Re-check under the lock: a concurrent publisher may have committed a complete snapshot
    // while we were cloning `local -> tmp`. Never touch or replace a complete snapshot.
    if is_complete_spm_snapshot(&dest) {
        let _ = fs::remove_dir_all(&tmp);
        return Ok(None);
    }

    // Repair any interrupted/partial directory at `dest` (lacking `.xcloom-snapshot-complete`)
    // by moving it aside before renaming the new complete snapshot into place.
    if dest.exists() {
        let broken = store.join(format!(".partial-{key}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&broken);
        if fs::rename(&dest, &broken).is_ok() {
            let _ = fs::remove_dir_all(&broken);
        } else {
            let _ = fs::remove_dir_all(&dest);
        }
    }

    if let Err(err) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(err).with_context(|| {
            format!(
                "committing SwiftPM snapshot {} -> {}",
                tmp.display(),
                dest.display()
            )
        });
    }
    trim_dir_entries(&store, MAX_SPM_SNAPSHOTS);
    Ok(Some(format!("SwiftPM: published checkouts snapshot {key}")))
}

/// Atomically publish a verified standalone `SourcePackages` directory (containing `checkouts/`)
/// into `<cache_base>/source-packages/<key>` behind `.publish.lock`, returning the committed
/// snapshot directory path so subsequent worktrees can reuse it directly with zero re-clone.
pub fn publish_source_packages_dir_for_key(
    cache_base: &Path,
    source_packages_dir: &Path,
    key: &str,
) -> Result<PathBuf> {
    static STANDALONE_PUB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let store = spm_store_dir(cache_base);
    let dest = store.join(key);
    if is_complete_spm_snapshot(&dest) {
        touch(&dest);
        return Ok(dest);
    }
    if !source_packages_dir.join("checkouts").is_dir() {
        anyhow::bail!(
            "cannot publish SwiftPM snapshot from {}: missing checkouts/",
            source_packages_dir.display()
        );
    }
    fs::create_dir_all(&store)?;
    let seq = STANDALONE_PUB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = store.join(format!(".tmp-spm-{key}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    xcloom_core::fs_clone::clone_or_copy_entry(source_packages_dir, &tmp)?;
    fs::write(tmp.join(SPM_HASH_MARKER), key)?;
    fs::write(tmp.join(SPM_SNAPSHOT_COMPLETE_MARKER), key)?;

    let publish_lock_path = store.join(".publish.lock");
    let Some(_publish_lock) = ActivityLock::exclusive_blocking(&publish_lock_path) else {
        let _ = fs::remove_dir_all(&tmp);
        anyhow::bail!(
            "failed to acquire SwiftPM snapshot publish lock {}",
            publish_lock_path.display()
        );
    };

    if is_complete_spm_snapshot(&dest) {
        let _ = fs::remove_dir_all(&tmp);
        touch(&dest);
        return Ok(dest);
    }
    if dest.exists() {
        let broken = store.join(format!(".partial-spm-{key}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&broken);
        if fs::rename(&dest, &broken).is_ok() {
            let _ = fs::remove_dir_all(&broken);
        } else {
            let _ = fs::remove_dir_all(&dest);
        }
    }
    if let Err(err) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(err).with_context(|| {
            format!(
                "committing standalone SwiftPM snapshot {} -> {}",
                tmp.display(),
                dest.display()
            )
        });
    }
    trim_dir_entries(&store, MAX_SPM_SNAPSHOTS);
    Ok(dest)
}

fn touch(p: &Path) {
    if let Ok(f) = fs::File::open(p) {
        let _ = f.set_modified(SystemTime::now());
    }
}

/// Keep the `keep` most recently modified child directories of `dir` (dot-entries ignored).
fn trim_dir_entries(dir: &Path, keep: usize) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut entries: Vec<(SystemTime, PathBuf)> = rd
        .flatten()
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            m.is_dir()
                .then(|| (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), e.path()))
        })
        .collect();
    entries.sort_by_key(|e| std::cmp::Reverse(e.0));
    for (_, p) in entries.into_iter().skip(keep) {
        let _ = fs::remove_dir_all(p);
    }
}
