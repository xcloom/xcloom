//! APFS copy-on-write container snapshotting, atomic branch-store state and markers,
//! UserDefaults domain collection, and per-`(udid, bundle_id)` exclusive process locking.

use super::runtime_build::validate_sim_bundle_id;
#[cfg(target_os = "macos")]
use super::SWITCH_NONCE;
use super::{
    BRANCH_MARKER_SCHEMA_VERSION, BRANCH_STAGE_TMP_SUBDIR, CONTAINER_MANAGED_SUBDIRS,
    RUNTIME_MARKER_FILENAME, SNAPSHOT_MARKER_FILENAME, STORE_MARKER_FILENAME,
};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};
use xcloom_branches::{sha256_hex, BranchSandboxManager};
use xcloom_sim::runtime_launch::list_preferences_dir_domains;
use xcloom_sim::validate_explicit_sim_udid;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct ContainerReplaceCounts {
    pub(super) files_hydrated: usize,
    pub(super) clonefile_count: usize,
    pub(super) copy_fallback_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BranchStoreState {
    Active {
        branch_id: String,
        pid: u32,
        updated_at_ms: u128,
        udid: Option<String>,
        bundle_id: Option<String>,
    },
    Switching {
        from_branch: Option<String>,
        to_branch: String,
        started_at_ms: u128,
        udid: Option<String>,
        bundle_id: Option<String>,
    },
}

pub(super) fn try_apfs_clonefile_entry(src: &Path, dst: &Path) -> bool {
    xcloom_core::fs_clone::try_apfs_clonefile(src, dst)
}

pub(super) fn stage_file_cow(src: &Path, dst: &Path) -> Result<()> {
    xcloom_core::fs_clone::clone_or_copy_entry(src, dst)
}

pub(super) fn copy_snapshot_subdir(
    src_dir: &Path,
    dst_dir: &Path,
    skip_top_level_name: Option<&str>,
    rel_prefix: &str,
    skipped_symlinks: &mut BTreeSet<String>,
) -> Result<()> {
    let src_meta = fs::symlink_metadata(src_dir)
        .with_context(|| format!("stat snapshot source {}", src_dir.display()))?;
    if src_meta.file_type().is_symlink() {
        skipped_symlinks.insert(rel_prefix.to_string());
        return Ok(());
    }
    if !src_meta.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst_dir)
        .with_context(|| format!("creating snapshot dir {}", dst_dir.display()))?;
    for entry in fs::read_dir(src_dir)
        .with_context(|| format!("reading container subdir {}", src_dir.display()))?
    {
        let entry = entry?;
        let name_os = entry.file_name();
        if let Some(skip_name) = skip_top_level_name
            && name_os.to_str() == Some(skip_name)
        {
            continue;
        }
        let sp = entry.path();
        let dp = dst_dir.join(&name_os);
        let rel = format!("{rel_prefix}/{}", name_os.to_string_lossy());
        let meta = match fs::symlink_metadata(&sp) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let ft = meta.file_type();
        // Never follow or materialize symlinks into branch snapshots, and report every skipped path.
        if ft.is_symlink() {
            skipped_symlinks.insert(rel);
            continue;
        }
        if ft.is_dir() {
            copy_snapshot_subdir(&sp, &dp, None, &rel, skipped_symlinks)?;
        } else if ft.is_file() && !try_apfs_clonefile_entry(&sp, &dp) {
            fs::copy(&sp, &dp).with_context(|| {
                format!("copying snapshot file {} -> {}", sp.display(), dp.display())
            })?;
            fs::set_permissions(&dp, meta.permissions())?;
        }
    }
    Ok(())
}

pub(super) fn next_local_nonce() -> u64 {
    #[cfg(target_os = "macos")]
    {
        SWITCH_NONCE.fetch_add(1, Ordering::Relaxed)
    }
    #[cfg(not(target_os = "macos"))]
    {
        static NON_MAC_NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        NON_MAC_NONCE.fetch_add(1, Ordering::Relaxed)
    }
}

/// Atomically snapshot all app-owned Data container roots (`Documents/`, `Library/`, `tmp/`
/// excluding `tmp/xcloom-branch/`) into `dest_dir` via APFS `clonefile(2)`.
///
/// Returns the relative paths of any symlinks skipped during the snapshot so callers surface
/// them explicitly in warnings.
pub(super) fn snapshot_container_atomic(
    container_root: &Path,
    dest_dir: &Path,
) -> Result<Vec<String>> {
    let parent = dest_dir
        .parent()
        .ok_or_else(|| anyhow::anyhow!("invalid snapshot destination {}", dest_dir.display()))?;
    fs::create_dir_all(parent)
        .with_context(|| format!("creating snapshot parent {}", parent.display()))?;
    let nonce = next_local_nonce();
    let leaf = dest_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("branch");
    let staging = parent.join(format!(
        ".xcloom-snap-{leaf}-{}-{nonce}",
        std::process::id()
    ));
    let trash = parent.join(format!(
        ".xcloom-trash-{leaf}-{}-{nonce}",
        std::process::id()
    ));
    let mut skipped_symlinks = BTreeSet::new();

    for sub in CONTAINER_MANAGED_SUBDIRS {
        fs::create_dir_all(staging.join(sub))
            .with_context(|| format!("creating staging {sub} under {}", staging.display()))?;
        let src_sub = container_root.join(sub);
        if let Ok(meta) = fs::symlink_metadata(&src_sub) {
            if meta.file_type().is_symlink() {
                skipped_symlinks.insert(sub.to_string());
            } else if meta.is_dir() {
                let skip = (sub == "tmp").then_some(BRANCH_STAGE_TMP_SUBDIR);
                copy_snapshot_subdir(
                    &src_sub,
                    &staging.join(sub),
                    skip,
                    sub,
                    &mut skipped_symlinks,
                )?;
            }
        }
    }

    let had_existing = fs::symlink_metadata(dest_dir).is_ok();
    if had_existing {
        fs::rename(dest_dir, &trash).with_context(|| {
            format!(
                "moving prior branch snapshot aside {} -> {}",
                dest_dir.display(),
                trash.display()
            )
        })?;
    }

    if let Err(err) = fs::rename(&staging, dest_dir) {
        if had_existing {
            let _rb = fs::rename(&trash, dest_dir);
        }
        let _rm = fs::remove_dir_all(&staging);
        return Err(err).with_context(|| {
            format!(
                "committing branch snapshot {} -> {}",
                staging.display(),
                dest_dir.display()
            )
        });
    }

    if had_existing {
        let _rm = fs::remove_dir_all(&trash);
    }
    Ok(skipped_symlinks.into_iter().collect())
}

pub(super) fn verify_tree_no_symlinks(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat snapshot entry {}", path.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        bail!(
            "refusing to restore symlink '{}' from branch snapshot",
            path.display()
        );
    }
    if ft.is_dir() {
        for entry in fs::read_dir(path)
            .with_context(|| format!("reading snapshot dir {}", path.display()))?
        {
            let entry = entry?;
            verify_tree_no_symlinks(&entry.path())?;
        }
    }
    Ok(())
}

pub(super) fn clear_directory_children(dir: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| format!("stat container directory {}", dir.display()));
        }
    };
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to clear symlinked container directory {}",
            dir.display()
        );
    }
    if !meta.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let p = entry.path();
        let em = fs::symlink_metadata(&p)?;
        if em.is_dir() && !em.file_type().is_symlink() {
            fs::remove_dir_all(&p)
                .with_context(|| format!("removing stale dir {}", p.display()))?;
        } else {
            fs::remove_file(&p).with_context(|| format!("removing stale entry {}", p.display()))?;
        }
    }
    Ok(())
}

pub(super) fn clone_tree_into_empty_dir(
    src_dir: &Path,
    dst_dir: &Path,
    container_root: &Path,
    counts: &mut ContainerReplaceCounts,
) -> Result<()> {
    if let Ok(dst_meta) = fs::symlink_metadata(dst_dir)
        && dst_meta.file_type().is_symlink()
    {
        bail!(
            "refusing to hydrate through destination symlink '{}'",
            dst_dir.display()
        );
    }
    fs::create_dir_all(dst_dir)
        .with_context(|| format!("creating destination dir {}", dst_dir.display()))?;
    let canon_dst = fs::canonicalize(dst_dir)?;
    if !canon_dst.starts_with(container_root) {
        bail!(
            "destination directory '{}' escapes container root '{}'",
            dst_dir.display(),
            container_root.display()
        );
    }

    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let sp = entry.path();
        let dp = dst_dir.join(entry.file_name());
        let meta = fs::symlink_metadata(&sp)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            bail!("refusing to restore symlink '{}'", sp.display());
        }
        if ft.is_dir() {
            clone_tree_into_empty_dir(&sp, &dp, container_root, counts)?;
        } else if ft.is_file() {
            if try_apfs_clonefile_entry(&sp, &dp) {
                counts.clonefile_count += 1;
            } else {
                fs::copy(&sp, &dp)
                    .with_context(|| format!("copying {} -> {}", sp.display(), dp.display()))?;
                fs::set_permissions(&dp, meta.permissions())?;
                counts.copy_fallback_count += 1;
            }
            counts.files_hydrated += 1;
        }
    }
    Ok(())
}

/// Replace all app-owned Data container roots (`Documents/`, `Library/`, `tmp/`) from
/// `snapshot_dir` using APFS `clonefile(2)` (full replacement, zero cross-branch overlay),
/// preserving Apple's top-level container metadata untouched.
pub(super) fn replace_container_from_snapshot(
    snapshot_dir: &Path,
    container_root: &Path,
) -> Result<ContainerReplaceCounts> {
    if !snapshot_dir.is_dir() {
        bail!(
            "branch snapshot directory does not exist: {}",
            snapshot_dir.display()
        );
    }
    if !container_root.is_dir() {
        bail!(
            "simulator container directory does not exist: {}",
            container_root.display()
        );
    }
    let canon_container = fs::canonicalize(container_root)
        .with_context(|| format!("canonicalizing container {}", container_root.display()))?;

    // Reject any symlink or unreadable subtree in the snapshot BEFORE mutating the live container.
    for sub in CONTAINER_MANAGED_SUBDIRS {
        let src_sub = snapshot_dir.join(sub);
        match fs::symlink_metadata(&src_sub) {
            Ok(_) => verify_tree_no_symlinks(&src_sub)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("accessing branch snapshot subdir {}", src_sub.display())
                });
            }
        }
    }

    let mut counts = ContainerReplaceCounts::default();
    for sub in CONTAINER_MANAGED_SUBDIRS {
        let dst_sub = container_root.join(sub);
        match fs::symlink_metadata(&dst_sub) {
            Ok(_) => clear_directory_children(&dst_sub)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(&dst_sub)
                    .with_context(|| format!("creating container subdir {}", dst_sub.display()))?;
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("accessing container subdir {}", dst_sub.display()));
            }
        }
        let src_sub = snapshot_dir.join(sub);
        match fs::symlink_metadata(&src_sub) {
            Ok(m) if m.is_dir() => {
                clone_tree_into_empty_dir(&src_sub, &dst_sub, &canon_container, &mut counts)?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("accessing branch snapshot subdir {}", src_sub.display())
                });
            }
        }
    }
    Ok(counts)
}

pub(super) fn read_branch_store_state(state_file: &Path) -> Option<BranchStoreState> {
    let raw = fs::read_to_string(state_file).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let udid = val["udid"].as_str().map(ToString::to_string);
    let bundle_id = val["bundle_id"].as_str().map(ToString::to_string);
    match val["state"].as_str() {
        Some("switching") => {
            let to_branch = val["to_branch"].as_str()?.to_string();
            BranchSandboxManager::validate_branch_id(&to_branch).ok()?;
            let from_branch = val["from_branch"]
                .as_str()
                .filter(|s| BranchSandboxManager::validate_branch_id(s).is_ok())
                .map(ToString::to_string);
            let started_at_ms = val["started_at_ms"].as_u64().map(u128::from).unwrap_or(0);
            Some(BranchStoreState::Switching {
                from_branch,
                to_branch,
                started_at_ms,
                udid,
                bundle_id,
            })
        }
        Some("active") | None => {
            let branch_id = val["branch_id"].as_str()?.to_string();
            BranchSandboxManager::validate_branch_id(&branch_id).ok()?;
            let pid = val["pid"].as_u64().unwrap_or(0) as u32;
            let updated_at_ms = val["updated_at_ms"].as_u64().map(u128::from).unwrap_or(0);
            Some(BranchStoreState::Active {
                branch_id,
                pid,
                updated_at_ms,
                udid,
                bundle_id,
            })
        }
        _ => None,
    }
}

pub(super) fn write_branch_store_state(state_file: &Path, state: &BranchStoreState) -> Result<()> {
    let payload = match state {
        BranchStoreState::Active {
            branch_id,
            pid,
            updated_at_ms,
            udid,
            bundle_id,
        } => json!({
            "state": "active",
            "branch_id": branch_id,
            "pid": pid,
            "updated_at_ms": updated_at_ms,
            "udid": udid,
            "bundle_id": bundle_id,
        }),
        BranchStoreState::Switching {
            from_branch,
            to_branch,
            started_at_ms,
            udid,
            bundle_id,
        } => json!({
            "state": "switching",
            "from_branch": from_branch,
            "to_branch": to_branch,
            "started_at_ms": started_at_ms,
            "udid": udid,
            "bundle_id": bundle_id,
        }),
    };
    write_atomic_json_file(state_file, &payload)
        .with_context(|| format!("committing branch store state {}", state_file.display()))
}

pub(super) fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StoreRootMarker {
    pub(super) udid: String,
    pub(super) bundle_id: String,
}

pub(super) fn write_atomic_json_file(path: &Path, payload: &Value) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(payload)?;
    let nonce = next_local_nonce();
    let tmp_path = path.with_extension(format!("json.tmp.{}.{nonce}", std::process::id()));
    fs::write(&tmp_path, bytes).with_context(|| format!("writing {}", tmp_path.display()))?;
    fs::rename(&tmp_path, path)
        .with_context(|| format!("committing {} -> {}", tmp_path.display(), path.display()))?;
    Ok(())
}

pub(super) fn read_regular_json_marker(path: &Path) -> Result<Value> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat marker file {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "marker {} must be a regular non-symlink file",
            path.display()
        );
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading marker file {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parsing marker JSON {}", path.display()))
}

pub(super) fn write_store_root_marker(
    store_root: &Path,
    udid: &str,
    bundle_id: &str,
) -> Result<()> {
    let marker_path = store_root.join(STORE_MARKER_FILENAME);
    if marker_path.exists() {
        let existing = validate_store_root_marker(store_root)?;
        if !existing.udid.eq_ignore_ascii_case(udid) || existing.bundle_id != bundle_id {
            bail!(
                "store {} belongs to simulator '{}' / bundle '{}' (refusing to reuse for '{}' / '{}')",
                store_root.display(),
                existing.udid,
                existing.bundle_id,
                udid,
                bundle_id
            );
        }
        return Ok(());
    }
    write_atomic_json_file(
        &marker_path,
        &json!({
            "schema_version": BRANCH_MARKER_SCHEMA_VERSION,
            "kind": "xcloom_branch_sim_store",
            "udid": udid,
            "bundle_id": bundle_id,
        }),
    )
}

pub(super) fn validate_store_root_marker(store_root: &Path) -> Result<StoreRootMarker> {
    let marker_path = store_root.join(STORE_MARKER_FILENAME);
    let val = read_regular_json_marker(&marker_path).with_context(|| {
        format!(
            "refusing to treat {} as an XCLoom simulator branch store: missing or unreadable {}",
            store_root.display(),
            STORE_MARKER_FILENAME
        )
    })?;
    if val["schema_version"].as_u64() != Some(BRANCH_MARKER_SCHEMA_VERSION)
        || val["kind"].as_str() != Some("xcloom_branch_sim_store")
    {
        bail!("invalid store marker schema in {}", marker_path.display());
    }
    let udid = val["udid"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("store marker {} missing `udid`", marker_path.display()))?;
    let udid = validate_explicit_sim_udid(udid)?.to_string();
    let bundle_id = val["bundle_id"].as_str().ok_or_else(|| {
        anyhow::anyhow!("store marker {} missing `bundle_id`", marker_path.display())
    })?;
    let bundle_id = validate_sim_bundle_id(bundle_id)?.to_string();
    Ok(StoreRootMarker { udid, bundle_id })
}

pub(super) fn write_snapshot_marker(
    snapshot_dir: &Path,
    role: &str,
    branch_id: Option<&str>,
    udid: &str,
    bundle_id: &str,
) -> Result<()> {
    write_atomic_json_file(
        &snapshot_dir.join(SNAPSHOT_MARKER_FILENAME),
        &json!({
            "schema_version": BRANCH_MARKER_SCHEMA_VERSION,
            "kind": "xcloom_branch_sim_snapshot",
            "role": role,
            "branch_id": branch_id,
            "udid": udid,
            "bundle_id": bundle_id,
        }),
    )
}

fn check_marker_owner(
    marker_path: &Path,
    label: &str,
    val: &Value,
    expected_udid: &str,
    expected_bundle_id: &str,
) -> Result<()> {
    let marker_udid = val["udid"].as_str().unwrap_or("");
    let marker_bundle = val["bundle_id"].as_str().unwrap_or("");
    if !marker_udid.eq_ignore_ascii_case(expected_udid) || marker_bundle != expected_bundle_id {
        bail!(
            "{label} marker {} belongs to ({}, {}), not ({}, {})",
            marker_path.display(),
            marker_udid,
            marker_bundle,
            expected_udid,
            expected_bundle_id
        );
    }
    Ok(())
}

pub(super) fn validate_snapshot_marker(
    snapshot_dir: &Path,
    expected_role: &str,
    expected_branch_id: Option<&str>,
    expected_udid: &str,
    expected_bundle_id: &str,
) -> Result<()> {
    let marker_path = snapshot_dir.join(SNAPSHOT_MARKER_FILENAME);
    let val = read_regular_json_marker(&marker_path)?;
    if val["schema_version"].as_u64() != Some(BRANCH_MARKER_SCHEMA_VERSION)
        || val["kind"].as_str() != Some("xcloom_branch_sim_snapshot")
        || val["role"].as_str() != Some(expected_role)
    {
        bail!(
            "invalid snapshot marker schema in {}",
            marker_path.display()
        );
    }
    let marker_branch = val["branch_id"].as_str();
    if marker_branch != expected_branch_id {
        bail!(
            "snapshot marker {} branch_id {:?} does not match expected {:?}",
            marker_path.display(),
            marker_branch,
            expected_branch_id
        );
    }
    check_marker_owner(
        &marker_path,
        "snapshot",
        &val,
        expected_udid,
        expected_bundle_id,
    )
}

#[cfg(target_os = "macos")]
pub(super) fn write_runtime_cache_marker(
    runtime_dir: &Path,
    udid: &str,
    bundle_id: &str,
) -> Result<()> {
    write_atomic_json_file(
        &runtime_dir.join(RUNTIME_MARKER_FILENAME),
        &json!({
            "schema_version": BRANCH_MARKER_SCHEMA_VERSION,
            "kind": "xcloom_branch_sim_runtime_cache",
            "udid": udid,
            "bundle_id": bundle_id,
        }),
    )
}

pub(super) fn validate_runtime_cache_marker(
    runtime_dir: &Path,
    expected_udid: &str,
    expected_bundle_id: &str,
) -> Result<()> {
    let marker_path = runtime_dir.join(RUNTIME_MARKER_FILENAME);
    let val = read_regular_json_marker(&marker_path)?;
    if val["schema_version"].as_u64() != Some(BRANCH_MARKER_SCHEMA_VERSION)
        || val["kind"].as_str() != Some("xcloom_branch_sim_runtime_cache")
    {
        bail!(
            "invalid runtime cache marker schema in {}",
            marker_path.display()
        );
    }
    check_marker_owner(
        &marker_path,
        "runtime cache",
        &val,
        expected_udid,
        expected_bundle_id,
    )
}

pub(super) fn default_branch_sim_lock_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("XCLOOM_BRANCH_LOCK_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    xcloom_core::cache_root::home_state_dir().join("branch-sim-locks")
}

/// Advisory per-`(udid, bundle_id)` exclusive non-blocking lock (`std::fs::File::try_lock`)
/// preventing concurrent `switch-sim` or `clean-store` operations from interleaving on the same
/// simulator app container.
pub(super) struct BranchSimProcessLock {
    _lock: xcloom_core::fs_safe::LockedFile,
}

impl BranchSimProcessLock {
    pub(super) fn try_acquire(lock_dir: &Path, udid: &str, bundle_id: &str) -> Result<Self> {
        fs::create_dir_all(lock_dir)
            .with_context(|| format!("creating branch lock dir {}", lock_dir.display()))?;
        let key_hash =
            sha256_hex(format!("{}\0{}", udid.to_ascii_uppercase(), bundle_id).as_bytes());
        let lock_path = lock_dir.join(format!("{key_hash}.lock"));
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("opening branch lock file {}", lock_path.display()))?;
        let Some(lock) =
            xcloom_core::fs_safe::LockedFile::try_lock_exclusive(file).with_context(|| {
                format!(
                    "acquiring exclusive lock on {} for '{udid}' / '{bundle_id}'",
                    lock_path.display()
                )
            })?
        else {
            bail!(
                "another branch switch or clean-store is already in progress for '{udid}' / '{bundle_id}'"
            );
        };
        Ok(Self { _lock: lock })
    }
}

/// Collect the union of all UserDefaults domains known across the live container (captured BEFORE
/// container replacement), `seed/`, and all snapshots under `branches/`, always including `bundle_id`.
pub(super) fn collect_known_store_pref_domains(
    bundle_id: &str,
    container_path: &Path,
    seed_dir: &Path,
    branches_root: &Path,
) -> Vec<String> {
    let mut domains = BTreeSet::new();
    domains.insert(bundle_id.to_string());
    if let Ok(found) =
        list_preferences_dir_domains(&container_path.join("Library/Preferences"), None)
    {
        domains.extend(found);
    }
    if let Ok(found) = list_preferences_dir_domains(&seed_dir.join("Library/Preferences"), None) {
        domains.extend(found);
    }
    if let Ok(entries) = fs::read_dir(branches_root) {
        for entry in entries.flatten() {
            let prefs = entry.path().join("Library/Preferences");
            if let Ok(found) = list_preferences_dir_domains(&prefs, None) {
                domains.extend(found);
            }
        }
    }
    domains.into_iter().collect()
}
