//! Store-side restore record persistence, stat/content digest verification,
//! repository/target path guards, lockfile-source matching, and symlink confinement.

use super::fs_ops::{
    metadata_mtime, metadata_unix_identity, normalize_rel_for_hash, sha256_file, walk_tree_sorted,
    write_json_atomic,
};
use super::{
    io_err, is_lower_hex_64, is_valid_snapshot_key_for, mismatch, sanitize_lockfile_label,
    unsafe_target, DepKind, DepSnapshotKey, DepSnapshotStamp, DepSnapshotStore, SnapshotError,
    MAX_RECORD_BYTES, REPO_ROOT_LOCKFILES,
};
use crate::detect::{find_js_workspace_root, lexical_resolve, verify_npm_hidden_lockfile_bytes};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Returns true iff `record`'s target directory still exists on disk and still passes
/// symlink-confinement and stat-signature verification against `record`.
pub(super) fn restore_record_target_is_valid(
    record: &DepSnapshotStamp,
    record_meta: &fs::Metadata,
) -> bool {
    let Ok(dir_meta) = fs::symlink_metadata(&record.canonical_target_path) else {
        return false;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return false;
    }
    let Ok(canonical_dep) = fs::canonicalize(&record.canonical_target_path) else {
        return false;
    };
    if canonical_dep != record.canonical_target_path {
        return false;
    }
    let ws_root = resolve_workspace_root_for_dep(record.kind, &canonical_dep);
    if verify_tree_confinement_for_kind(record.kind, &canonical_dep, ws_root.as_deref(), None)
        .is_err()
    {
        return false;
    }
    let (rec_ctime_secs, rec_ctime_nanos, _, _) = metadata_unix_identity(record_meta);
    let Ok((actual_sig, has_racy_ctime)) =
        compute_tree_stat_signature_inner(&canonical_dep, Some((rec_ctime_secs, rec_ctime_nanos)))
    else {
        return false;
    };
    if actual_sig != record.tree_stat_signature {
        return false;
    }
    if has_racy_ctime {
        let Ok(actual_content) = compute_tree_content_digest(&canonical_dep) else {
            return false;
        };
        if actual_content.digest != record.tree_digest {
            return false;
        }
    }
    true
}

/// Verifies `dep_dir` against its store-side restore record under `store_root`
/// and the current on-disk `lockfile_path`.
///
/// Looks up `<store_root>/restores/<sha256(canonicalize(dep_dir))>.json`, checks
/// `current_lockfile_sha256 == record.lockfile_sha256`, verifies symlink
/// confinement and `tree_stat_signature` (falling back to full tree content
/// digest on coarse-jiffy filesystems when a file shares the restore record's
/// `st_ctime`), and returns the store-recorded [`DepSnapshotStamp`] carrying the
/// store-recorded `tree_digest`.
///
/// # Coarse-jiffy edge note
///
/// The coarse `st_ctime` fallback triggers when a file's `st_ctime` equals the
/// restore record file's `st_ctime`. A narrow theoretical window remains if an
/// external process performs a same-size in-place overwrite with restored mtime
/// inside the brief interval after `compute_tree_stat_signature` completes and
/// before the restore record is written, and the kernel timer tick advances
/// between that file modification and the record write (leaving the file's
/// `st_ctime` strictly earlier than the record's `st_ctime`).
///
/// Never reads or trusts any worktree-resident JSON stamp file.
pub fn verify_snapshot_stamp(
    store_root: &Path,
    dep_dir: &Path,
    lockfile_path: &Path,
) -> Result<Option<DepSnapshotStamp>, SnapshotError> {
    let lockfile_bytes = fs::read(lockfile_path).map_err(|s| io_err(lockfile_path, s))?;
    let current_lockfile_sha256 = hex::encode(Sha256::digest(&lockfile_bytes));

    let dir_meta = match fs::symlink_metadata(dep_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(io_err(dep_dir, source)),
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Ok(None);
    }
    let canonical_dep = fs::canonicalize(dep_dir).map_err(|s| io_err(dep_dir, s))?;

    let Some((record, record_meta)) = load_restore_record(store_root, &canonical_dep)? else {
        return Ok(None);
    };
    if record.lockfile_sha256 != current_lockfile_sha256 {
        return Ok(None);
    }
    let ws_root = resolve_workspace_root_for_dep(record.kind, &canonical_dep);
    if verify_tree_confinement_for_kind(record.kind, &canonical_dep, ws_root.as_deref(), None)
        .is_err()
    {
        return Ok(None);
    }

    let (rec_ctime_secs, rec_ctime_nanos, _, _) = metadata_unix_identity(&record_meta);
    let (actual_sig, has_racy_ctime) =
        compute_tree_stat_signature_inner(&canonical_dep, Some((rec_ctime_secs, rec_ctime_nanos)))?;
    if actual_sig != record.tree_stat_signature {
        return Ok(None);
    }
    // Racy-timestamp check (analogous to racy-git): on coarse-jiffy filesystems
    // (e.g. Linux HZ=250), an in-place same-length overwrite with restored mtime
    // inside the same kernel timer tick as the restore record leaves `st_ctime`
    // unchanged. Fall back to full content digest only when a file shares the
    // restore record's exact `st_ctime` (never triggers on nanosecond APFS).
    // Note: this does not cover the theoretical window where an external process
    // modifies a file after `compute_tree_stat_signature` finishes and before the
    // restore record is written if the clock tick advances between the two.
    if has_racy_ctime {
        let actual_content = compute_tree_content_digest(&canonical_dep)?;
        if actual_content.digest != record.tree_digest {
            return Ok(None);
        }
    }

    Ok(Some(record))
}

/// Returns true when `store_root` has a stored restore record file for `dep_dir`
/// (even if that record is now stale due to lockfile drift or local edits).
pub(crate) fn has_restore_record(store_root: &Path, dep_dir: &Path) -> bool {
    let Ok(canonical_dep) = fs::canonicalize(dep_dir) else {
        return false;
    };
    load_restore_record(store_root, &canonical_dep)
        .ok()
        .flatten()
        .is_some()
}

/// Convenience wrapper verifying `dep_dir` against `store`.
pub fn verify_snapshot_stamp_with_store(
    store: &DepSnapshotStore,
    dep_dir: &Path,
    lockfile_path: &Path,
) -> Result<Option<DepSnapshotStamp>, SnapshotError> {
    store.verify_stamp(dep_dir, lockfile_path)
}

/// Convenience wrapper over [`verify_snapshot_stamp`] returning `Option<DepSnapshotStamp>`.
pub fn read_snapshot_stamp(
    store_root: &Path,
    dep_dir: &Path,
    lockfile_path: &Path,
) -> Option<DepSnapshotStamp> {
    verify_snapshot_stamp(store_root, dep_dir, lockfile_path)
        .ok()
        .flatten()
}

/// Computes a deterministic, strictly **stat-only** SHA-256 signature over every
/// entry under `dep_dir`:
/// `(relative_path, entry_kind [file|dir|symlink], size_bytes, mtime_secs,
/// mtime_nanos, ctime_secs, ctime_nanos, ino, mode, symlink_target)`.
///
/// Including Unix `st_ctime` (unforgeable by unprivileged userspace), `st_ino`
/// (catches atomic temp-file + `rename` swaps), and `st_mode` (catches `chmod`)
/// defeats same-size `utimensat`/`cp -p`, permission-only, and atomic-rename tampers.
pub fn compute_tree_stat_signature(dep_dir: &Path) -> Result<String, SnapshotError> {
    let (sig, _) = compute_tree_stat_signature_inner(dep_dir, None)?;
    Ok(sig)
}

fn compute_tree_stat_signature_inner(
    dep_dir: &Path,
    record_ctime: Option<(i64, i64)>,
) -> Result<(String, bool), SnapshotError> {
    let mut has_racy_ctime = false;
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-dep-stat-sig-v2\0");
    walk_tree_sorted(dep_dir, Path::new(""), &mut |rel, full, meta| {
        let ft = meta.file_type();
        let (kind, symlink_target) = if ft.is_symlink() {
            let link = fs::read_link(full).map_err(|s| io_err(full, s))?;
            ("symlink", Some(link.to_string_lossy().into_owned()))
        } else if ft.is_dir() {
            ("dir", None)
        } else {
            ("file", None)
        };
        let (mtime_secs, mtime_nanos) = metadata_mtime(meta);
        let (ctime_secs, ctime_nanos, ino, mode) = metadata_unix_identity(meta);
        if let Some((rc_s, rc_ns)) = record_ctime
            && kind == "file"
            && (ctime_secs, ctime_nanos) == (rc_s, rc_ns)
        {
            has_racy_ctime = true;
        }
        hasher.update(normalize_rel_for_hash(rel).as_bytes());
        hasher.update(b"\0");
        hasher.update(kind.as_bytes());
        hasher.update(b"\0");
        hasher.update(meta.len().to_le_bytes());
        hasher.update(mtime_secs.to_le_bytes());
        hasher.update(mtime_nanos.to_le_bytes());
        hasher.update(ctime_secs.to_le_bytes());
        hasher.update(ctime_nanos.to_le_bytes());
        hasher.update(ino.to_le_bytes());
        hasher.update(mode.to_le_bytes());
        if let Some(target) = symlink_target {
            hasher.update(b"L\0");
            hasher.update(target.as_bytes());
            hasher.update(b"\0");
        } else {
            hasher.update(b"-\0");
        }
        Ok(())
    })?;
    Ok((hex::encode(hasher.finalize()), has_racy_ctime))
}

pub(super) fn restore_record_path(store_root: &Path, canonical_target: &Path) -> PathBuf {
    let key = hex::encode(Sha256::digest(
        canonical_target.as_os_str().as_encoded_bytes(),
    ));
    store_root.join("restores").join(format!("{key}.json"))
}

pub(super) fn write_restore_record_atomic(
    restores_dir: &Path,
    record: &DepSnapshotStamp,
) -> Result<(), SnapshotError> {
    fs::create_dir_all(restores_dir).map_err(|s| io_err(restores_dir, s))?;
    let key = hex::encode(Sha256::digest(
        record.canonical_target_path.as_os_str().as_encoded_bytes(),
    ));
    write_json_atomic(&restores_dir.join(format!("{key}.json")), record)
}

fn load_restore_record(
    store_root: &Path,
    canonical_target: &Path,
) -> Result<Option<(DepSnapshotStamp, fs::Metadata)>, SnapshotError> {
    let path = restore_record_path(store_root, canonical_target);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(io_err(&path, source)),
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_RECORD_BYTES {
        return Ok(None);
    }
    let Ok(raw) = fs::read(&path) else {
        return Ok(None);
    };
    let Ok(record) = serde_json::from_slice::<DepSnapshotStamp>(&raw) else {
        return Ok(None);
    };
    if record.canonical_target_path != canonical_target
        || sanitize_lockfile_label(&record.lockfile_path).is_err()
        || !is_lower_hex_64(&record.lockfile_sha256)
        || !is_lower_hex_64(&record.tree_digest)
        || !is_lower_hex_64(&record.tree_stat_signature)
        || !is_valid_snapshot_key_for(&record.snapshot_key, record.kind, &record.lockfile_sha256)
    {
        return Ok(None);
    }
    Ok(Some((record, meta)))
}

pub(super) struct ValidatedRestoreTarget {
    pub(super) canonical_repo: PathBuf,
    pub(super) target_parent: PathBuf,
}

fn validate_repo_root(repo_root: &Path, target_dep_dir: &Path) -> Result<PathBuf, SnapshotError> {
    let repo_meta = fs::metadata(repo_root).map_err(|source| {
        unsafe_target(
            target_dep_dir,
            format!(
                "repository root {} is not accessible: {source}",
                repo_root.display()
            ),
        )
    })?;
    if !repo_meta.is_dir() {
        return Err(unsafe_target(
            target_dep_dir,
            format!("repository root {} is not a directory", repo_root.display()),
        ));
    }
    let canonical_repo = fs::canonicalize(repo_root).map_err(|s| io_err(repo_root, s))?;

    if canonical_repo.parent().is_none() || canonical_repo == Path::new("/") {
        return Err(unsafe_target(
            target_dep_dir,
            format!(
                "refusing filesystem root {} as repository root",
                canonical_repo.display()
            ),
        ));
    }

    if let Some(home) = current_home_dir() {
        for candidate in [fs::canonicalize(&home).ok(), Some(home)]
            .into_iter()
            .flatten()
        {
            if candidate.starts_with(&canonical_repo) {
                return Err(unsafe_target(
                    target_dep_dir,
                    format!(
                        "refusing home directory or ancestor {} as repository root",
                        canonical_repo.display()
                    ),
                ));
            }
        }
    }

    if !has_repo_root_marker(&canonical_repo) {
        return Err(unsafe_target(
            target_dep_dir,
            format!(
                "repository root {} lacks `.git` or a recognized root lockfile",
                canonical_repo.display()
            ),
        ));
    }

    Ok(canonical_repo)
}

pub(super) fn current_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
}

fn has_repo_root_marker(canonical_repo: &Path) -> bool {
    let git_path = canonical_repo.join(".git");
    if fs::symlink_metadata(&git_path)
        .map(|m| !m.file_type().is_symlink() && (m.is_dir() || m.is_file()))
        .unwrap_or(false)
    {
        return true;
    }
    REPO_ROOT_LOCKFILES
        .iter()
        .any(|name| is_real_regular_file(&canonical_repo.join(name)))
}

pub(super) fn validate_restore_target(
    store_root: &Path,
    kind: DepKind,
    repo_root: &Path,
    target_dep_dir: &Path,
) -> Result<ValidatedRestoreTarget, SnapshotError> {
    let canonical_repo = validate_repo_root(repo_root, target_dep_dir)?;

    let expected_name = kind.default_dir_name();
    if target_dep_dir.components().next_back() != Some(Component::Normal(OsStr::new(expected_name)))
    {
        return Err(unsafe_target(
            target_dep_dir,
            format!(
                "target directory name must equal `{expected_name}` for dependency kind `{kind}`"
            ),
        ));
    }

    let raw_parent = target_dep_dir.parent().ok_or_else(|| {
        unsafe_target(target_dep_dir, "target dependency directory has no parent")
    })?;
    let abs_parent = if raw_parent.is_absolute() {
        raw_parent.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|s| io_err(Path::new("."), s))?;
        if raw_parent.as_os_str().is_empty() {
            cwd
        } else {
            cwd.join(raw_parent)
        }
    };

    let mut probe = abs_parent.clone();
    let mut non_existent_tail = Vec::new();
    while !probe.exists() && fs::symlink_metadata(&probe).is_err() {
        let Some(last) = probe.components().next_back() else {
            return Err(unsafe_target(
                target_dep_dir,
                format!(
                    "target parent {} has no existing ancestor",
                    abs_parent.display()
                ),
            ));
        };
        match last {
            Component::Normal(seg) => non_existent_tail.push(seg.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(unsafe_target(
                    target_dep_dir,
                    format!(
                        "target parent {} contains disallowed path traversal component",
                        target_dep_dir.display()
                    ),
                ));
            }
        }
        let Some(p) = probe.parent() else {
            return Err(unsafe_target(
                target_dep_dir,
                format!(
                    "target parent {} escapes repository root {}",
                    abs_parent.display(),
                    canonical_repo.display()
                ),
            ));
        };
        probe = p.to_path_buf();
    }

    let canonical_ancestor = fs::canonicalize(&probe).map_err(|source| {
        unsafe_target(
            target_dep_dir,
            format!(
                "cannot canonicalize target ancestor {}: {source}",
                probe.display()
            ),
        )
    })?;
    if !canonical_ancestor.starts_with(&canonical_repo) {
        return Err(unsafe_target(
            target_dep_dir,
            format!(
                "target parent {} (resolved to {}) is outside repository root {}",
                raw_parent.display(),
                canonical_ancestor.display(),
                canonical_repo.display()
            ),
        ));
    }

    let mut resolved_parent = canonical_ancestor;
    for seg in non_existent_tail.into_iter().rev() {
        resolved_parent.push(seg);
    }
    if !resolved_parent.starts_with(&canonical_repo) {
        return Err(unsafe_target(
            target_dep_dir,
            format!(
                "target parent {} is outside repository root {}",
                resolved_parent.display(),
                canonical_repo.display()
            ),
        ));
    }

    verify_existing_target_safe_to_replace(store_root, kind, &resolved_parent.join(expected_name))?;

    Ok(ValidatedRestoreTarget {
        canonical_repo,
        target_parent: resolved_parent,
    })
}

pub(super) fn verify_existing_target_safe_to_replace(
    store_root: &Path,
    kind: DepKind,
    target_dep_dir: &Path,
) -> Result<(), SnapshotError> {
    let meta = match fs::symlink_metadata(target_dep_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(io_err(target_dep_dir, source)),
    };

    if meta.file_type().is_symlink() {
        return Err(unsafe_target(
            target_dep_dir,
            "refusing to delete symlink at target dependency path",
        ));
    }
    if !meta.is_dir() {
        return Err(unsafe_target(
            target_dep_dir,
            "refusing to delete non-directory file at target dependency path",
        ));
    }

    let mut entries = fs::read_dir(target_dep_dir).map_err(|s| io_err(target_dep_dir, s))?;
    if entries.next().is_none() {
        return Ok(());
    }

    // A matching store-side restore record proves this exact directory is xcloom-managed.
    if let Ok(canonical_target) = fs::canonicalize(target_dep_dir)
        && let Ok(Some((record, _))) = load_restore_record(store_root, &canonical_target)
        && record.kind == kind
    {
        return Ok(());
    }

    if has_genuine_dep_marker(kind, target_dep_dir) {
        return Ok(());
    }

    Err(unsafe_target(
        target_dep_dir,
        format!(
            "refusing to delete non-empty directory without a store-side restore record or genuine `{kind}` lock/state marker"
        ),
    ))
}

fn is_real_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

fn is_non_empty_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

fn is_non_empty_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false)
        && fs::read_dir(path)
            .ok()
            .and_then(|mut it| it.next())
            .is_some()
}

/// Checks for a genuine dependency-manager lock/state file.
/// Never accepts an empty (or non-empty) `.bin/` directory as a deletion marker.
fn has_genuine_dep_marker(kind: DepKind, dir: &Path) -> bool {
    match kind {
        DepKind::Pods => is_non_empty_regular_file(&dir.join("Manifest.lock")),
        DepKind::NodeModules => {
            is_non_empty_regular_file(&dir.join(".package-lock.json"))
                || is_non_empty_regular_file(&dir.join(".yarn-state.yml"))
                || is_non_empty_regular_file(&dir.join(".yarn-integrity"))
                || is_non_empty_regular_file(&dir.join(".modules.yaml"))
                || is_non_empty_regular_file(&dir.join(".pnpm/lock.yaml"))
        }
    }
}

pub(super) fn verify_source_matches_lockfile(
    key: &DepSnapshotKey,
    lockfile_bytes: &[u8],
    canonical_src: &Path,
) -> Result<(), SnapshotError> {
    match key.kind {
        DepKind::Pods => {
            let manifest_lock = canonical_src.join("Manifest.lock");
            if !is_real_regular_file(&manifest_lock) {
                return Err(mismatch(
                    DepKind::Pods,
                    canonical_src,
                    "Pods/Manifest.lock is missing or is not a regular file",
                ));
            }
            let manifest_bytes = fs::read(&manifest_lock).map_err(|s| io_err(&manifest_lock, s))?;
            let manifest_sha = hex::encode(Sha256::digest(&manifest_bytes));
            if manifest_sha != key.lockfile_sha256 {
                return Err(mismatch(
                    DepKind::Pods,
                    canonical_src,
                    format!(
                        "Pods/Manifest.lock sha256 ({manifest_sha}) does not match Podfile.lock sha256 ({})",
                        key.lockfile_sha256
                    ),
                ));
            }
            Ok(())
        }
        DepKind::NodeModules => {
            let lock_name = Path::new(&key.lockfile_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            match lock_name {
                "package-lock.json" | "npm-shrinkwrap.json" => {
                    verify_npm_hidden_lockfile(lockfile_bytes, canonical_src)
                }
                "pnpm-lock.yaml" => {
                    let pnpm_lock = canonical_src.join(".pnpm/lock.yaml");
                    if pnpm_lock.symlink_metadata().is_ok() {
                        if !is_real_regular_file(&pnpm_lock) {
                            return Err(mismatch(
                                DepKind::NodeModules,
                                canonical_src,
                                "node_modules/.pnpm/lock.yaml is not a regular file",
                            ));
                        }
                        let bytes = fs::read(&pnpm_lock).map_err(|s| io_err(&pnpm_lock, s))?;
                        let sha = hex::encode(Sha256::digest(&bytes));
                        if sha != key.lockfile_sha256 {
                            return Err(mismatch(
                                DepKind::NodeModules,
                                canonical_src,
                                format!(
                                    "node_modules/.pnpm/lock.yaml sha256 ({sha}) does not match pnpm-lock.yaml ({})",
                                    key.lockfile_sha256
                                ),
                            ));
                        }
                        return Ok(());
                    }
                    if !is_non_empty_regular_file(&canonical_src.join(".modules.yaml")) {
                        return Err(mismatch(
                            DepKind::NodeModules,
                            canonical_src,
                            "node_modules lacks both .pnpm/lock.yaml and non-empty .modules.yaml for pnpm-lock.yaml",
                        ));
                    }
                    Ok(())
                }
                "yarn.lock" => {
                    if is_non_empty_regular_file(&canonical_src.join(".yarn-state.yml"))
                        || is_non_empty_regular_file(&canonical_src.join(".yarn-integrity"))
                        || is_non_empty_real_dir(&canonical_src.join(".bin"))
                    {
                        Ok(())
                    } else {
                        Err(mismatch(
                            DepKind::NodeModules,
                            canonical_src,
                            "node_modules lacks Yarn markers (.yarn-state.yml, .yarn-integrity, or non-empty .bin)",
                        ))
                    }
                }
                "bun.lock" | "bun.lockb" => {
                    if is_non_empty_regular_file(&canonical_src.join(".bun-tag"))
                        || is_non_empty_real_dir(&canonical_src.join(".bin"))
                        || is_non_empty_real_dir(&canonical_src.join(".cache"))
                    {
                        Ok(())
                    } else {
                        Err(mismatch(
                            DepKind::NodeModules,
                            canonical_src,
                            "node_modules lacks Bun markers (.bun-tag, non-empty .bin, or non-empty .cache)",
                        ))
                    }
                }
                _ if has_genuine_dep_marker(DepKind::NodeModules, canonical_src) => Ok(()),
                _ => Err(mismatch(
                    DepKind::NodeModules,
                    canonical_src,
                    "node_modules lacks a recognizable package-manager marker",
                )),
            }
        }
    }
}

fn verify_npm_hidden_lockfile(
    lockfile_bytes: &[u8],
    canonical_src: &Path,
) -> Result<(), SnapshotError> {
    verify_npm_hidden_lockfile_bytes(lockfile_bytes, canonical_src)
        .map_err(|detail| mismatch(DepKind::NodeModules, canonical_src, detail))
}

pub(super) struct TreeContentStats {
    pub(super) digest: String,
    pub(super) file_count: u64,
    pub(super) total_bytes: u64,
}

pub(super) fn compute_tree_content_digest(root: &Path) -> Result<TreeContentStats, SnapshotError> {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-dep-tree-v1\0");
    let mut file_count = 0u64;
    let mut total_bytes = 0u64;

    walk_tree_sorted(root, Path::new(""), &mut |rel, full_path, meta| {
        let ft = meta.file_type();
        hasher.update(normalize_rel_for_hash(rel).as_bytes());
        hasher.update(b"\0");
        if ft.is_symlink() {
            let target = fs::read_link(full_path).map_err(|s| io_err(full_path, s))?;
            hasher.update(b"L\0");
            hasher.update(target.to_string_lossy().as_bytes());
            hasher.update(b"\0");
            file_count += 1;
        } else if ft.is_dir() {
            hasher.update(b"D\0");
        } else {
            hasher.update(b"F\0");
            hasher.update(sha256_file(full_path)?);
            hasher.update(meta.len().to_le_bytes());
            file_count += 1;
            total_bytes = total_bytes.saturating_add(meta.len());
        }
        Ok(())
    })?;

    Ok(TreeContentStats {
        digest: hex::encode(hasher.finalize()),
        file_count,
        total_bytes,
    })
}

/// Finds the enclosing JS monorepo/workspace root for `canonical_dep` when `kind`
/// is `DepKind::NodeModules`, allowing workspace-internal symlinks such as
/// `node_modules/<pkg> -> ../packages/<pkg>` while keeping strict root confinement.
pub(super) fn resolve_workspace_root_for_dep(
    kind: DepKind,
    canonical_dep: &Path,
) -> Option<PathBuf> {
    if kind != DepKind::NodeModules {
        return None;
    }
    let parent = canonical_dep.parent()?;
    find_js_workspace_root(parent)
}

/// Returns true when `resolved` is a workspace package directory (contains `package.json`)
/// or resides inside one under `workspace_root`.
fn is_workspace_package_target(resolved: &Path, workspace_root: &Path) -> bool {
    if !resolved.starts_with(workspace_root) {
        return false;
    }
    let mut cursor = if resolved.is_dir() {
        Some(resolved)
    } else {
        resolved.parent()
    };
    while let Some(dir) = cursor {
        if !dir.starts_with(workspace_root) || dir == workspace_root {
            break;
        }
        if is_real_regular_file(&dir.join("package.json")) {
            return true;
        }
        cursor = dir.parent();
    }
    false
}

/// Ensures every symlink inside `canonical_root` is relative and confined within `canonical_root`.
pub(super) fn verify_tree_confinement(canonical_root: &Path) -> Result<(), SnapshotError> {
    verify_tree_confinement_for_kind(DepKind::Pods, canonical_root, None, None)
}

/// Ensures every symlink inside `canonical_root` is relative and either confined within
/// `canonical_root` or, for `DepKind::NodeModules` inside a monorepo workspace, confined
/// strictly within `workspace_root` (pointing to a workspace package when verified live).
pub(super) fn verify_tree_confinement_for_kind(
    kind: DepKind,
    canonical_root: &Path,
    workspace_root: Option<&Path>,
    restore_target_dep_root: Option<&Path>,
) -> Result<(), SnapshotError> {
    walk_tree_sorted(canonical_root, Path::new(""), &mut |rel, path, meta| {
        if meta.file_type().is_symlink() {
            let target = fs::read_link(path).map_err(|s| io_err(path, s))?;
            if target.is_absolute() {
                return Err(SnapshotError::SymlinkEscape {
                    path: path.to_path_buf(),
                    target,
                    root: workspace_root.unwrap_or(canonical_root).to_path_buf(),
                });
            }

            let internal_lexical =
                lexical_resolve(path.parent().unwrap_or(canonical_root), &target);
            let stays_in_dep_root = internal_lexical.starts_with(canonical_root)
                && fs::canonicalize(path)
                    .map(|resolved| resolved.starts_with(canonical_root))
                    .unwrap_or(true);

            if stays_in_dep_root {
                return Ok(());
            }

            if kind == DepKind::NodeModules
                && let Some(ws_root) = workspace_root
            {
                let effective_link = restore_target_dep_root.unwrap_or(canonical_root).join(rel);
                let effective_parent = effective_link.parent().unwrap_or(ws_root);
                let ws_lexical = lexical_resolve(effective_parent, &target);
                if ws_lexical.starts_with(ws_root) {
                    if restore_target_dep_root.is_some() {
                        // Snapshot store tree check before restore: verify the target
                        // (if already present in the destination repo) stays inside `ws_root`.
                        let live_ok = fs::canonicalize(&ws_lexical)
                            .map(|resolved| resolved.starts_with(ws_root))
                            .unwrap_or(true);
                        if live_ok {
                            return Ok(());
                        }
                    } else if let Ok(resolved) = fs::canonicalize(path)
                        && resolved.starts_with(ws_root)
                        && is_workspace_package_target(&resolved, ws_root)
                    {
                        return Ok(());
                    }
                }
                return Err(SnapshotError::SymlinkEscape {
                    path: path.to_path_buf(),
                    target,
                    root: ws_root.to_path_buf(),
                });
            }

            return Err(SnapshotError::SymlinkEscape {
                path: path.to_path_buf(),
                target,
                root: canonical_root.to_path_buf(),
            });
        }
        Ok(())
    })
}
