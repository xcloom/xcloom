//! `DepSnapshotStore` implementation: atomic snapshot capture, confined restore, and LRU GC.

use super::fs_ops::{
    clone_directory_tree, copy_recursive_fallback, is_pid_definitely_dead, write_manifest_atomic,
    KeyLockGuard,
};
use super::verify::{
    compute_tree_content_digest, compute_tree_stat_signature, resolve_workspace_root_for_dep,
    restore_record_target_is_valid, validate_restore_target,
    verify_existing_target_safe_to_replace, verify_snapshot_stamp, verify_source_matches_lockfile,
    verify_tree_confinement_for_kind, write_restore_record_atomic,
};
use super::{
    io_err, mismatch, next_unique_nonce, unsafe_target, DepKind, DepSnapshotKey,
    DepSnapshotManifest, DepSnapshotStamp, GcReport, RestoreOutcome, SnapshotCaptureOutcome,
    SnapshotError, STAMP_FILE_NAME,
};
use crate::prepare::PrepareTrustPolicy;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Content-addressed dependency snapshot store backed by APFS `clonefile(2)` on macOS
/// and recursive copy on non-macOS platforms.
pub struct DepSnapshotStore {
    root: PathBuf,
    snapshots_dir: PathBuf,
    staging_dir: PathBuf,
    restores_dir: PathBuf,
    locks_dir: PathBuf,
    last_tick: AtomicU64,
}

impl DepSnapshotStore {
    /// Opens or initializes a snapshot store at `root` for a trusted build.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, SnapshotError> {
        let root = root.into();
        let snapshots_dir = root.join("snapshots");
        let staging_dir = root.join("staging");
        let restores_dir = root.join("restores");
        let locks_dir = root.join("locks");
        for dir in [&snapshots_dir, &staging_dir, &restores_dir, &locks_dir] {
            fs::create_dir_all(dir).map_err(|s| io_err(dir, s))?;
        }

        let mut max_seen = 0u64;
        if let Ok(entries) = fs::read_dir(&snapshots_dir) {
            for entry in entries.flatten() {
                let manifest_path = entry.path().join("manifest.json");
                if let Ok(raw) = fs::read_to_string(&manifest_path)
                    && let Ok(manifest) = serde_json::from_str::<DepSnapshotManifest>(&raw)
                {
                    max_seen = max_seen.max(manifest.last_accessed_unix_nanos);
                }
            }
        }

        Ok(Self {
            root,
            snapshots_dir,
            staging_dir,
            restores_dir,
            locks_dir,
            last_tick: AtomicU64::new(max_seen),
        })
    }

    /// Opens the snapshot store only when `policy` represents a trusted build.
    /// Untrusted builds are explicitly rejected from both reading and writing.
    pub fn open_for_trust_policy(
        root: impl Into<PathBuf>,
        policy: &PrepareTrustPolicy,
    ) -> Result<Self, SnapshotError> {
        let root = root.into();
        if policy.is_untrusted() {
            return Err(SnapshotError::UntrustedBuildForbidden { store_root: root });
        }
        Self::open(root)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn snapshots_dir(&self) -> &Path {
        &self.snapshots_dir
    }

    /// Captures `source_dep_dir` atomically into the store under `key`.
    ///
    /// Verifies that `source_dep_dir` matches `lockfile_path`, allows monorepo
    /// workspace-internal symlinks inside `node_modules/` while rejecting any
    /// symlink escaping the dependency/workspace root, and synchronizes with
    /// concurrent restores/GC via per-key `flock` advisory locks.
    pub fn capture_snapshot(
        &self,
        key: &DepSnapshotKey,
        lockfile_path: &Path,
        source_dep_dir: &Path,
    ) -> Result<SnapshotCaptureOutcome, SnapshotError> {
        let lockfile_bytes = fs::read(lockfile_path).map_err(|s| io_err(lockfile_path, s))?;
        let actual_lock_sha = hex::encode(Sha256::digest(&lockfile_bytes));
        if actual_lock_sha != key.lockfile_sha256 {
            return Err(mismatch(
                key.kind,
                source_dep_dir,
                format!(
                    "lockfile {} digest {actual_lock_sha} does not match key lockfile_sha256 {}",
                    lockfile_path.display(),
                    key.lockfile_sha256
                ),
            ));
        }

        let src_meta =
            fs::symlink_metadata(source_dep_dir).map_err(|s| io_err(source_dep_dir, s))?;
        if src_meta.file_type().is_symlink() || !src_meta.is_dir() {
            return Err(SnapshotError::InvalidInput(format!(
                "source dependency path {} must be a real directory",
                source_dep_dir.display()
            )));
        }
        let canonical_src =
            fs::canonicalize(source_dep_dir).map_err(|s| io_err(source_dep_dir, s))?;

        verify_source_matches_lockfile(key, &lockfile_bytes, &canonical_src)?;
        let ws_root = resolve_workspace_root_for_dep(key.kind, &canonical_src);
        verify_tree_confinement_for_kind(key.kind, &canonical_src, ws_root.as_deref(), None)?;

        // Lock ordering: `.staging` shared lock before any per-key lock.
        let _staging_guard = self.acquire_lock(".staging", false)?;
        let shared_key_guard = self.acquire_lock(&key.key, false)?;

        let stage_prefix = format!(".stage-{}-", next_unique_nonce());
        let stage_dir = tempfile::Builder::new()
            .prefix(&stage_prefix)
            .tempdir_in(&self.staging_dir)
            .map_err(|s| io_err(&self.staging_dir, s))?;
        let staged_tree = stage_dir.path().join("tree");
        let used_apfs_clonefile = clone_directory_tree(&canonical_src, &staged_tree)?;

        let legacy_stamp = staged_tree.join(STAMP_FILE_NAME);
        if legacy_stamp.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&legacy_stamp);
        }

        let tree_stats = compute_tree_content_digest(&staged_tree)?;
        let now = self.next_timestamp_nanos();
        let manifest = DepSnapshotManifest {
            key: key.key.clone(),
            kind: key.kind,
            lockfile_path: key.lockfile_path.clone(),
            lockfile_sha256: key.lockfile_sha256.clone(),
            env_tag: key.env_tag.clone(),
            tree_digest: tree_stats.digest.clone(),
            file_count: tree_stats.file_count,
            total_bytes: tree_stats.total_bytes,
            created_unix_nanos: now,
            last_accessed_unix_nanos: now,
        };
        write_manifest_atomic(&stage_dir.path().join("manifest.json"), &manifest)?;

        // Release shared key lock before acquiring exclusive key lock for replacement
        // (avoids flock SH->EX upgrade deadlocks).
        drop(shared_key_guard);
        let _exclusive_key_guard = self.acquire_lock(&key.key, true)?;

        let final_dir = self.snapshots_dir.join(&key.key);
        let kept_stage = stage_dir.keep();
        if final_dir.exists() {
            let backup = self
                .staging_dir
                .join(format!(".replace-{}", next_unique_nonce()));
            fs::rename(&final_dir, &backup).map_err(|s| io_err(&final_dir, s))?;
            match fs::rename(&kept_stage, &final_dir) {
                Ok(()) => {
                    let _ = fs::remove_dir_all(&backup);
                }
                Err(source) => {
                    let _ = fs::rename(&backup, &final_dir);
                    let _ = fs::remove_dir_all(&kept_stage);
                    return Err(io_err(&final_dir, source));
                }
            }
        } else if let Err(source) = fs::rename(&kept_stage, &final_dir) {
            let _ = fs::remove_dir_all(&kept_stage);
            return Err(io_err(&final_dir, source));
        }

        Ok(SnapshotCaptureOutcome {
            key: key.clone(),
            tree_digest: tree_stats.digest,
            file_count: tree_stats.file_count,
            total_bytes: tree_stats.total_bytes,
            used_apfs_clonefile,
        })
    }

    /// Restores the snapshot matching `key` into `target_dep_dir` inside `repo_root`,
    /// enforcing repository-root, target-name, and existing-directory guards,
    /// holding a per-key shared `flock` against concurrent GC, verifying stored
    /// tree integrity (and re-verifying the restored tree digest after any
    /// cross-volume / fallback copy), and persisting a store-side restore record
    /// under `<store_root>/restores/`.
    ///
    /// Returns `Ok(None)` on a clean cache miss (after validating the target path).
    pub fn restore_snapshot(
        &self,
        key: &DepSnapshotKey,
        repo_root: &Path,
        target_dep_dir: &Path,
    ) -> Result<Option<RestoreOutcome>, SnapshotError> {
        self.restore_snapshot_impl(key, repo_root, target_dep_dir, false)
    }

    pub(super) fn restore_snapshot_impl(
        &self,
        key: &DepSnapshotKey,
        repo_root: &Path,
        target_dep_dir: &Path,
        force_fallback_copy: bool,
    ) -> Result<Option<RestoreOutcome>, SnapshotError> {
        self.restore_snapshot_with_stage_hook(
            key,
            repo_root,
            target_dep_dir,
            force_fallback_copy,
            |_| {},
        )
    }

    pub(super) fn restore_snapshot_with_stage_hook<F>(
        &self,
        key: &DepSnapshotKey,
        repo_root: &Path,
        target_dep_dir: &Path,
        force_fallback_copy: bool,
        after_copy_hook: F,
    ) -> Result<Option<RestoreOutcome>, SnapshotError>
    where
        F: FnOnce(&Path),
    {
        let validated = validate_restore_target(&self.root, key.kind, repo_root, target_dep_dir)?;

        // Hold per-key shared lock so concurrent GC or replacement cannot delete
        // this snapshot while we verify and clone/copy it across volumes.
        let _key_guard = self.acquire_lock(&key.key, false)?;

        let snap_dir = self.snapshots_dir.join(&key.key);
        let manifest_path = snap_dir.join("manifest.json");
        let snap_tree = snap_dir.join("tree");
        if !manifest_path.exists() || !snap_tree.is_dir() {
            return Ok(None);
        }

        let manifest_raw =
            fs::read_to_string(&manifest_path).map_err(|s| io_err(&manifest_path, s))?;
        let mut manifest: DepSnapshotManifest =
            serde_json::from_str(&manifest_raw).map_err(|err| {
                SnapshotError::ManifestCorrupted {
                    path: manifest_path.clone(),
                    detail: err.to_string(),
                }
            })?;
        if manifest.key != key.key
            || manifest.kind != key.kind
            || manifest.lockfile_sha256 != key.lockfile_sha256
        {
            return Err(SnapshotError::ManifestCorrupted {
                path: manifest_path,
                detail: format!(
                    "manifest key/kind/lockfile_sha256 mismatch for requested key {}",
                    key.key
                ),
            });
        }

        fs::create_dir_all(&validated.target_parent)
            .map_err(|s| io_err(&validated.target_parent, s))?;
        let canonical_parent = fs::canonicalize(&validated.target_parent)
            .map_err(|s| io_err(&validated.target_parent, s))?;
        if !canonical_parent.starts_with(&validated.canonical_repo) {
            return Err(unsafe_target(
                target_dep_dir,
                format!(
                    "target parent {} escapes repository root {}",
                    canonical_parent.display(),
                    validated.canonical_repo.display()
                ),
            ));
        }
        let safe_target = canonical_parent.join(key.kind.default_dir_name());

        let canonical_snap_tree =
            fs::canonicalize(&snap_tree).map_err(|s| io_err(&snap_tree, s))?;
        let ws_root = if key.kind == DepKind::NodeModules {
            Some(validated.canonical_repo.as_path())
        } else {
            None
        };
        verify_tree_confinement_for_kind(
            key.kind,
            &canonical_snap_tree,
            ws_root,
            Some(&safe_target),
        )?;
        let actual_stats = compute_tree_content_digest(&canonical_snap_tree)?;
        if actual_stats.digest != manifest.tree_digest {
            return Err(SnapshotError::DigestMismatch {
                key: key.key.clone(),
                expected: manifest.tree_digest,
                actual: actual_stats.digest,
            });
        }

        verify_existing_target_safe_to_replace(&self.root, key.kind, &safe_target)?;

        // Clean up any stale `.xcloom-restore-*` directories left behind by a previously
        // killed restore in `canonical_parent` (only when no other restore is active there),
        // then hold a shared target-parent lock while our own staging directory is live.
        let target_lock_name = target_parent_lock_name(&canonical_parent);
        if let Some(_cleanup_guard) = self.try_acquire_exclusive_lock(&target_lock_name)? {
            cleanup_stale_restore_temp_dirs(&canonical_parent);
        }
        let _target_shared_guard = self.acquire_lock(&target_lock_name, false)?;

        let stage_path = canonical_parent.join(format!(".xcloom-restore-{}", next_unique_nonce()));
        let mut guard = CleanupGuard::new(stage_path.clone());
        let used_apfs_clonefile = if force_fallback_copy {
            copy_recursive_fallback(&canonical_snap_tree, &stage_path)?;
            false
        } else {
            clone_directory_tree(&canonical_snap_tree, &stage_path)?
        };
        after_copy_hook(&stage_path);

        // Re-verify the restored tree digest after cross-volume / recursive fallback copy
        // before swapping into `safe_target` or persisting a store-side restore record.
        if !used_apfs_clonefile {
            let restored_stats = compute_tree_content_digest(&stage_path)?;
            if restored_stats.digest != manifest.tree_digest {
                return Err(SnapshotError::DigestMismatch {
                    key: key.key.clone(),
                    expected: manifest.tree_digest,
                    actual: restored_stats.digest,
                });
            }
        }

        if safe_target.symlink_metadata().is_ok() {
            verify_existing_target_safe_to_replace(&self.root, key.kind, &safe_target)?;
            fs::remove_dir_all(&safe_target).map_err(|s| io_err(&safe_target, s))?;
        }
        fs::rename(&stage_path, &safe_target).map_err(|s| io_err(&safe_target, s))?;
        guard.disarm();

        let canonical_target =
            fs::canonicalize(&safe_target).map_err(|s| io_err(&safe_target, s))?;
        let tree_stat_signature = compute_tree_stat_signature(&canonical_target)?;
        let stamp = DepSnapshotStamp {
            canonical_target_path: canonical_target.clone(),
            kind: key.kind,
            lockfile_path: key.lockfile_path.clone(),
            lockfile_sha256: key.lockfile_sha256.clone(),
            snapshot_key: key.key.clone(),
            tree_digest: manifest.tree_digest.clone(),
            tree_stat_signature,
        };
        write_restore_record_atomic(&self.restores_dir, &stamp)?;

        manifest.last_accessed_unix_nanos = self.next_timestamp_nanos();
        write_manifest_atomic(&snap_dir.join("manifest.json"), &manifest)?;

        Ok(Some(RestoreOutcome {
            key: key.clone(),
            restored_dir: canonical_target,
            stamp,
            tree_digest: manifest.tree_digest,
            file_count: manifest.file_count,
            total_bytes: manifest.total_bytes,
            used_apfs_clonefile,
        }))
    }

    /// Verifies `dep_dir` against its store-side restore record and current `lockfile_path`.
    pub fn verify_stamp(
        &self,
        dep_dir: &Path,
        lockfile_path: &Path,
    ) -> Result<Option<DepSnapshotStamp>, SnapshotError> {
        verify_snapshot_stamp(&self.root, dep_dir, lockfile_path)
    }

    /// Prunes least-recently-used snapshots until stored bytes are `<= max_bytes`,
    /// taking per-key exclusive `flock` locks so active restores are never disrupted.
    ///
    /// Also cleans stale/orphaned entries in `<store_root>/staging/` (including leftover
    /// `.replace-*` backups) under an exclusive staging lock and removes orphaned
    /// `<store_root>/restores/*.json` records whose snapshot key no longer exists or
    /// whose target directory is gone.
    pub fn gc_snapshots(&self, max_bytes: u64) -> Result<GcReport, SnapshotError> {
        let mut entries = Vec::new();
        for dir_entry in
            fs::read_dir(&self.snapshots_dir).map_err(|s| io_err(&self.snapshots_dir, s))?
        {
            let path = dir_entry
                .map_err(|s| io_err(&self.snapshots_dir, s))?
                .path();
            if !path.is_dir() {
                continue;
            }
            let manifest_path = path.join("manifest.json");
            let Some(manifest) = fs::read_to_string(&manifest_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<DepSnapshotManifest>(&raw).ok())
            else {
                continue;
            };
            entries.push((manifest, path));
        }

        entries.sort_by(|a, b| {
            a.0.last_accessed_unix_nanos
                .cmp(&b.0.last_accessed_unix_nanos)
                .then_with(|| a.0.key.cmp(&b.0.key))
        });

        let mut remaining_bytes: u64 = entries.iter().map(|(m, _)| m.total_bytes).sum();
        let mut evicted_keys = Vec::new();
        let mut reclaimed_bytes = 0u64;
        let mut remaining_snapshots = entries.len();

        for (manifest, path) in entries {
            if remaining_bytes <= max_bytes {
                break;
            }
            // Exclusive per-key lock ensures any in-flight restore completes before eviction.
            let _key_guard = self.acquire_lock(&manifest.key, true)?;
            if path.exists() {
                fs::remove_dir_all(&path).map_err(|s| io_err(&path, s))?;
            }
            remaining_bytes = remaining_bytes.saturating_sub(manifest.total_bytes);
            reclaimed_bytes = reclaimed_bytes.saturating_add(manifest.total_bytes);
            remaining_snapshots = remaining_snapshots.saturating_sub(1);
            evicted_keys.push(manifest.key);
        }

        // Phase 2: Prune stale/orphaned entries in `<store_root>/staging/` under exclusive staging lock.
        let mut pruned_staging_entries = 0usize;
        {
            let _staging_guard = self.acquire_lock(".staging", true)?;
            if self.staging_dir.is_dir() {
                for entry in
                    fs::read_dir(&self.staging_dir).map_err(|s| io_err(&self.staging_dir, s))?
                {
                    let entry = entry.map_err(|s| io_err(&self.staging_dir, s))?;
                    let path = entry.path();
                    let meta = match fs::symlink_metadata(&path) {
                        Ok(m) => m,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(source) => return Err(io_err(&path, source)),
                    };
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        fs::remove_dir_all(&path).map_err(|s| io_err(&path, s))?;
                    } else {
                        fs::remove_file(&path).map_err(|s| io_err(&path, s))?;
                    }
                    pruned_staging_entries += 1;
                }
            }
        }

        // Phase 3: Prune dead or stale `<store_root>/restores/*.json` records whose
        // target directory no longer exists or fails verification. Valid restore records
        // for intact worktrees are ALWAYS preserved even after their source snapshot is
        // evicted by GC so product-reuse / `verify_snapshot_stamp` stays valid.
        let mut pruned_restore_records = 0usize;
        if self.restores_dir.is_dir() {
            for entry in
                fs::read_dir(&self.restores_dir).map_err(|s| io_err(&self.restores_dir, s))?
            {
                let entry = entry.map_err(|s| io_err(&self.restores_dir, s))?;
                let path = entry.path();
                let file_name = entry.file_name();
                let name_str = file_name.to_string_lossy();
                // Skip in-flight atomic temp files.
                if name_str.starts_with('.') && name_str.contains(".tmp.") {
                    continue;
                }
                if !name_str.ends_with(".json") {
                    continue;
                }
                let meta = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(source) => return Err(io_err(&path, source)),
                };
                if meta.is_dir() {
                    continue;
                }
                let parsed = fs::read(&path)
                    .ok()
                    .and_then(|raw| serde_json::from_slice::<DepSnapshotStamp>(&raw).ok());
                let should_prune = match parsed {
                    None => true,
                    Some(record) => {
                        let _key_guard = self.acquire_lock(&record.snapshot_key, false)?;
                        !restore_record_target_is_valid(&record, &meta)
                    }
                };
                if should_prune {
                    match fs::remove_file(&path) {
                        Ok(()) => pruned_restore_records += 1,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(source) => return Err(io_err(&path, source)),
                    }
                }
            }
        }

        Ok(GcReport {
            evicted_keys,
            reclaimed_bytes,
            remaining_bytes,
            remaining_snapshots,
            pruned_staging_entries,
            pruned_restore_records,
        })
    }

    pub(super) fn acquire_lock(
        &self,
        lock_name: &str,
        exclusive: bool,
    ) -> Result<KeyLockGuard, SnapshotError> {
        let lock_path = self.lock_file_path(lock_name)?;
        KeyLockGuard::acquire(&lock_path, exclusive)
    }

    fn try_acquire_exclusive_lock(
        &self,
        lock_name: &str,
    ) -> Result<Option<KeyLockGuard>, SnapshotError> {
        let lock_path = self.lock_file_path(lock_name)?;
        KeyLockGuard::try_acquire_exclusive(&lock_path)
    }

    fn lock_file_path(&self, lock_name: &str) -> Result<PathBuf, SnapshotError> {
        fs::create_dir_all(&self.locks_dir).map_err(|s| io_err(&self.locks_dir, s))?;
        let safe_name: String = lock_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        Ok(self.locks_dir.join(format!("{safe_name}.lock")))
    }

    fn next_timestamp_nanos(&self) -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        let mut prev = self.last_tick.load(Ordering::Relaxed);
        loop {
            let next = now.max(prev.saturating_add(1));
            match self.last_tick.compare_exchange_weak(
                prev,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }
}

fn target_parent_lock_name(canonical_parent: &Path) -> String {
    let digest = hex::encode(Sha256::digest(
        canonical_parent.as_os_str().as_encoded_bytes(),
    ));
    format!("target-{}", &digest[..16])
}

/// Parses the PID from a directory name matching the exact `next_unique_nonce()`
/// staging format `.xcloom-restore-<pid>-<nanos>-<seq>` where all three segments
/// are strictly ASCII decimal integers (`pid > 0`).
///
/// Rejects any user directory such as `.xcloom-restore-notes` or
/// `.xcloom-restore-backup-2026`.
fn parse_restore_temp_dir_pid(dir_name: &str) -> Option<u32> {
    let rest = dir_name.strip_prefix(".xcloom-restore-")?;
    let mut parts = rest.split('-');
    let pid_str = parts.next()?;
    let nanos_str = parts.next()?;
    let seq_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if [pid_str, nanos_str, seq_str]
        .iter()
        .any(|seg| seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let pid = pid_str.parse::<u32>().ok()?;
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let _nanos = nanos_str.parse::<u128>().ok()?;
    let _seq = seq_str.parse::<u64>().ok()?;
    Some(pid)
}

/// Removes stale `.xcloom-restore-<pid>-<nanos>-<seq>` temporary staging directories
/// inside `canonical_parent` ONLY when the name matches the exact 3-integer nonce
/// format AND `kill(pid, 0)` confirms `ESRCH` (owner process is dead).
///
/// Never deletes user directories (such as `.xcloom-restore-notes`) or active staging
/// directories belonging to another live process or another `--store` instance.
fn cleanup_stale_restore_temp_dirs(canonical_parent: &Path) {
    let Ok(entries) = fs::read_dir(canonical_parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let Some(pid) = parse_restore_temp_dir_pid(&name_str) else {
            continue;
        };
        if !is_pid_definitely_dead(pid) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

struct CleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl CleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if self.armed && self.path.symlink_metadata().is_ok() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
