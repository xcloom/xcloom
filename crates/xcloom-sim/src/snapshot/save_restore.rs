//! Transactional container and simulator app snapshot save, verification, restore, and seeding.

#[cfg(target_os = "macos")]
use super::cow::sim_keychain_dir_from_container;
use super::cow::{
    capture_keychain_files, clone_container_tree, clone_entry_or_copy, compute_snapshot_tree_stats,
    restore_keychain_files_transactional, verify_tree_confined_no_symlinks, DirCleanupGuard,
    SnapshotTreeStats,
};
use super::store::{
    current_unix_secs, next_staging_nonce, validate_snapshot_name, RestoreContainerSnapshotOptions,
    RestoreSimSnapshotOptions, RestoreSnapshotReport, SaveContainerSnapshotOptions,
    SaveSimSnapshotOptions, SimSnapshotMeta, SimSnapshotStore, SNAPSHOT_MANIFEST_FILENAME,
};
use crate::runtime_launch::launch_env::validate_bundle_id;
#[cfg(target_os = "macos")]
use crate::runtime_launch::resolve_sim_app_data_container;
use crate::udid::validate_explicit_sim_udid;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use xcloom_core::simctl_runner::SimctlCommand;

/// Save a snapshot directly from a local application data container directory.
///
/// Pure filesystem operation (does not invoke `xcrun simctl`), making it directly
/// testable and usable from offline workflows.
pub fn save_container_snapshot(
    store: &SimSnapshotStore,
    opts: &SaveContainerSnapshotOptions,
) -> Result<SimSnapshotMeta> {
    validate_snapshot_name(&opts.name)?;
    let bundle_id = validate_bundle_id(&opts.bundle_id)?.to_string();
    if let Some(ref udid) = opts.source_udid {
        let _ = validate_explicit_sim_udid(udid)?;
    }

    let container_meta = fs::symlink_metadata(&opts.container_path).with_context(|| {
        format!(
            "stat application container '{}'",
            opts.container_path.display()
        )
    })?;
    if container_meta.file_type().is_symlink() {
        bail!(
            "refusing to snapshot symlink container '{}'",
            opts.container_path.display()
        );
    }
    if !container_meta.file_type().is_dir() {
        bail!(
            "application container '{}' is not a directory",
            opts.container_path.display()
        );
    }
    let canonical_container = fs::canonicalize(&opts.container_path).with_context(|| {
        format!(
            "canonicalizing application container '{}'",
            opts.container_path.display()
        )
    })?;

    let exclude_tmp = !opts.include_tmp;
    verify_tree_confined_no_symlinks(&canonical_container, &canonical_container, exclude_tmp)?;

    let canonical_store_root = store.ensure_canonical_root()?;
    let final_dir = canonical_store_root.join(&opts.name);
    if let Ok(existing_meta) = fs::symlink_metadata(&final_dir) {
        if existing_meta.file_type().is_symlink() {
            bail!(
                "refusing to overwrite symlink at snapshot path '{}'",
                final_dir.display()
            );
        }
        if !opts.overwrite {
            bail!(
                "snapshot '{}' already exists in {} (set overwrite to replace)",
                opts.name,
                canonical_store_root.display()
            );
        }
    }

    let nonce = next_staging_nonce();
    let staging_dir = canonical_store_root.join(format!(".tmp-save-{}-{nonce}", opts.name));
    fs::create_dir_all(&staging_dir)
        .with_context(|| format!("creating staging dir {}", staging_dir.display()))?;
    let mut staging_guard = DirCleanupGuard::new(staging_dir.clone());

    let staged_data = staging_dir.join("data");
    let data_cloned = clone_container_tree(&canonical_container, &staged_data, exclude_tmp)?;

    let (includes_keychain, kc_cloned) = if opts.include_keychain {
        if let Some(ref kc_dir) = opts.keychain_dir {
            capture_keychain_files(kc_dir, &staging_dir.join("keychain"))?
        } else {
            (false, true)
        }
    } else {
        (false, true)
    };

    let staged_kc = if includes_keychain {
        Some(staging_dir.join("keychain"))
    } else {
        None
    };
    let stats = compute_snapshot_tree_stats(&staged_data, staged_kc.as_deref())?;

    let meta = SimSnapshotMeta {
        name: opts.name.clone(),
        bundle_id,
        created_at_unix: opts.created_at_unix.unwrap_or_else(current_unix_secs),
        source_udid: opts.source_udid.clone(),
        container_bytes: stats.total_bytes,
        file_count: stats.file_count,
        includes_keychain,
        note: opts
            .note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from),
        digest_sha256: stats.digest_sha256,
        clonefile_used: data_cloned && kc_cloned,
    };

    let manifest_bytes =
        serde_json::to_vec_pretty(&meta).context("serializing snapshot manifest")?;
    fs::write(staging_dir.join(SNAPSHOT_MANIFEST_FILENAME), manifest_bytes)
        .context("writing staged snapshot.json")?;

    // Atomically publish staged snapshot into `<store_root>/<name>`.
    if fs::symlink_metadata(&final_dir).is_ok() {
        let old_backup = canonical_store_root.join(format!(".tmp-old-{}-{nonce}", opts.name));
        fs::rename(&final_dir, &old_backup).with_context(|| {
            format!(
                "moving existing snapshot '{}' aside for overwrite",
                opts.name
            )
        })?;
        if let Err(err) = fs::rename(&staging_dir, &final_dir) {
            let _ = fs::rename(&old_backup, &final_dir);
            return Err(err).with_context(|| {
                format!(
                    "publishing replacement snapshot '{}' (restored previous snapshot)",
                    opts.name
                )
            });
        }
        staging_guard.disarm();
        let _ = fs::remove_dir_all(&old_backup);
    } else {
        fs::rename(&staging_dir, &final_dir)
            .with_context(|| format!("publishing snapshot '{}'", opts.name))?;
        staging_guard.disarm();
    }

    Ok(meta)
}

fn load_and_verify_snapshot(
    store: &SimSnapshotStore,
    name: &str,
) -> Result<(PathBuf, SimSnapshotMeta, SnapshotTreeStats)> {
    validate_snapshot_name(name)?;
    let Some(canonical_root) = store.existing_canonical_root()? else {
        bail!(
            "snapshot '{}' not found (store {} does not exist)",
            name,
            store.root().display()
        );
    };

    let snap_dir = canonical_root.join(name);
    let snap_meta = match fs::symlink_metadata(&snap_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "snapshot '{}' not found in {}",
                name,
                canonical_root.display()
            );
        }
        Err(err) => {
            return Err(err).with_context(|| format!("stat snapshot {}", snap_dir.display()));
        }
    };
    if snap_meta.file_type().is_symlink() {
        bail!(
            "refusing to follow symlink for snapshot '{}' at '{}'",
            name,
            snap_dir.display()
        );
    }
    if !snap_meta.file_type().is_dir() {
        bail!(
            "snapshot '{}' at '{}' is not a directory",
            name,
            snap_dir.display()
        );
    }
    let canonical_snap = fs::canonicalize(&snap_dir)
        .with_context(|| format!("canonicalizing snapshot {}", snap_dir.display()))?;
    if canonical_snap.parent() != Some(canonical_root.as_path()) {
        bail!(
            "snapshot '{}' escapes store root '{}'",
            name,
            canonical_root.display()
        );
    }

    let manifest_path = canonical_snap.join(SNAPSHOT_MANIFEST_FILENAME);
    let manifest_fs_meta = fs::symlink_metadata(&manifest_path)
        .with_context(|| format!("missing manifest for snapshot '{name}'"))?;
    if manifest_fs_meta.file_type().is_symlink() || !manifest_fs_meta.file_type().is_file() {
        bail!(
            "manifest '{}' for snapshot '{}' must be a regular non-symlink file",
            manifest_path.display(),
            name
        );
    }
    let raw = fs::read_to_string(&manifest_path)
        .with_context(|| format!("reading manifest {}", manifest_path.display()))?;
    let meta: SimSnapshotMeta = serde_json::from_str(&raw)
        .with_context(|| format!("parsing manifest {}", manifest_path.display()))?;
    if meta.name != name {
        bail!(
            "snapshot manifest name mismatch: expected '{name}', found '{}'",
            meta.name
        );
    }

    let data_dir = canonical_snap.join("data");
    let data_fs_meta = fs::symlink_metadata(&data_dir)
        .with_context(|| format!("missing data directory for snapshot '{name}'"))?;
    if data_fs_meta.file_type().is_symlink() || !data_fs_meta.file_type().is_dir() {
        bail!(
            "snapshot '{}' data path '{}' must be a non-symlink directory",
            name,
            data_dir.display()
        );
    }
    let canonical_data = fs::canonicalize(&data_dir)
        .with_context(|| format!("canonicalizing {}", data_dir.display()))?;
    if !canonical_data.starts_with(&canonical_snap) {
        bail!("snapshot '{}' data directory escapes snapshot root", name);
    }
    verify_tree_confined_no_symlinks(&canonical_data, &canonical_data, false)?;

    let keychain_dir = if meta.includes_keychain {
        let kc = canonical_snap.join("keychain");
        let kc_meta = fs::symlink_metadata(&kc)
            .with_context(|| format!("missing keychain directory for snapshot '{name}'"))?;
        if kc_meta.file_type().is_symlink() || !kc_meta.file_type().is_dir() {
            bail!(
                "snapshot '{}' keychain path '{}' must be a non-symlink directory",
                name,
                kc.display()
            );
        }
        let canonical_kc =
            fs::canonicalize(&kc).with_context(|| format!("canonicalizing {}", kc.display()))?;
        if !canonical_kc.starts_with(&canonical_snap) {
            bail!(
                "snapshot '{}' keychain directory escapes snapshot root",
                name
            );
        }
        verify_tree_confined_no_symlinks(&canonical_kc, &canonical_kc, false)?;
        Some(canonical_kc)
    } else {
        None
    };

    let stats = compute_snapshot_tree_stats(&canonical_data, keychain_dir.as_deref())?;
    if stats.digest_sha256 != meta.digest_sha256 {
        bail!(
            "snapshot '{}' integrity verification failed (expected digest {}, computed {})",
            name,
            meta.digest_sha256,
            stats.digest_sha256
        );
    }

    Ok((canonical_snap, meta, stats))
}

/// Restore a saved snapshot onto an application data container path using sibling staging,
/// atomic swap with backup, and automatic rollback if any step fails.
pub fn restore_container_snapshot(
    store: &SimSnapshotStore,
    opts: &RestoreContainerSnapshotOptions,
) -> Result<RestoreSnapshotReport> {
    restore_container_snapshot_with_swap(store, opts, |staging, target| {
        fs::rename(staging, target).with_context(|| {
            format!(
                "moving staged snapshot {} -> {}",
                staging.display(),
                target.display()
            )
        })
    })
}

pub(super) fn restore_container_snapshot_with_swap<F>(
    store: &SimSnapshotStore,
    opts: &RestoreContainerSnapshotOptions,
    swap_into_live: F,
) -> Result<RestoreSnapshotReport>
where
    F: FnOnce(&Path, &Path) -> Result<()>,
{
    let (canonical_snap, meta, stats) = load_and_verify_snapshot(store, &opts.name)?;
    if let Some(ref expected) = opts.expected_bundle_id {
        let expected_trimmed = validate_bundle_id(expected)?;
        if meta.bundle_id != expected_trimmed {
            bail!(
                "snapshot '{}' belongs to bundle '{}', cannot restore into '{}'",
                meta.name,
                meta.bundle_id,
                expected_trimmed
            );
        }
    }

    let live_meta = fs::symlink_metadata(&opts.container_path).with_context(|| {
        format!(
            "stat target application container '{}'",
            opts.container_path.display()
        )
    })?;
    if live_meta.file_type().is_symlink() {
        bail!(
            "refusing to restore into symlink container '{}'",
            opts.container_path.display()
        );
    }
    if !live_meta.file_type().is_dir() {
        bail!(
            "target application container '{}' is not a directory",
            opts.container_path.display()
        );
    }
    let canonical_live = fs::canonicalize(&opts.container_path).with_context(|| {
        format!(
            "canonicalizing target application container '{}'",
            opts.container_path.display()
        )
    })?;
    let container_parent = canonical_live.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "target container '{}' has no parent directory",
            canonical_live.display()
        )
    })?;
    let container_name = canonical_live
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "target container '{}' has invalid directory name",
                canonical_live.display()
            )
        })?;

    // Pre-check keychain target confinement before mutating live container.
    let should_restore_keychain = opts.restore_keychain && meta.includes_keychain;
    if should_restore_keychain
        && let Some(ref kc_dir) = opts.keychain_dir
        && let Ok(kc_meta) = fs::symlink_metadata(kc_dir)
        && kc_meta.file_type().is_symlink()
    {
        bail!(
            "refusing to restore keychain into symlink directory '{}'",
            kc_dir.display()
        );
    }

    let nonce = next_staging_nonce();
    let staging_dir =
        container_parent.join(format!(".xcloom-restore-stage-{container_name}-{nonce}"));
    let backup_dir =
        container_parent.join(format!(".xcloom-restore-backup-{container_name}-{nonce}"));

    let mut staging_guard = DirCleanupGuard::new(staging_dir.clone());
    let snap_data = canonical_snap.join("data");
    let data_cloned = clone_entry_or_copy(&snap_data, &staging_dir)?;

    // Ensure an empty `tmp/` directory always exists in the restored container so
    // `NSTemporaryDirectory()` and `URLSession` downloads never fail with `ENOENT`.
    let staged_tmp = staging_dir.join("tmp");
    if fs::symlink_metadata(&staged_tmp).is_err() {
        fs::create_dir(&staged_tmp).with_context(|| {
            format!(
                "creating empty tmp directory in staged container {}",
                staged_tmp.display()
            )
        })?;
        if let Ok(live_tmp_meta) = fs::symlink_metadata(canonical_live.join("tmp"))
            && live_tmp_meta.file_type().is_dir()
            && !live_tmp_meta.file_type().is_symlink()
        {
            let _ = fs::set_permissions(&staged_tmp, live_tmp_meta.permissions());
        }
    }

    // Preserve the live container's MobileContainerManager identity plist when present so
    // restoring across devices or after an app reinstall never clobbers the container identity.
    const MCM_METADATA_PLIST: &str = ".com.apple.mobile_container_manager.metadata.plist";
    let live_mcm = canonical_live.join(MCM_METADATA_PLIST);
    if let Ok(live_mcm_meta) = fs::symlink_metadata(&live_mcm)
        && live_mcm_meta.file_type().is_file()
        && !live_mcm_meta.file_type().is_symlink()
    {
        let staged_mcm = staging_dir.join(MCM_METADATA_PLIST);
        if fs::symlink_metadata(&staged_mcm).is_ok() {
            let _ = fs::remove_file(&staged_mcm);
        }
        fs::copy(&live_mcm, &staged_mcm).with_context(|| {
            format!(
                "preserving container metadata plist {} -> {}",
                live_mcm.display(),
                staged_mcm.display()
            )
        })?;
        let _ = fs::set_permissions(&staged_mcm, live_mcm_meta.permissions());
    }

    // Preserve live container root directory permissions on the staged replacement.
    let _ = fs::set_permissions(&staging_dir, live_meta.permissions());

    // Step 1: Move live container aside into sibling backup directory.
    fs::rename(&canonical_live, &backup_dir).with_context(|| {
        format!(
            "moving live container {} -> backup {}",
            canonical_live.display(),
            backup_dir.display()
        )
    })?;

    // Step 2: Move staged snapshot into live container path, rolling back on failure.
    if let Err(swap_err) = swap_into_live(&staging_dir, &canonical_live) {
        let rollback_res = fs::rename(&backup_dir, &canonical_live);
        match rollback_res {
            Ok(()) => {
                return Err(swap_err).context(
                    "container restore swap failed; original live container was rolled back cleanly",
                );
            }
            Err(rb_err) => {
                bail!(
                    "container restore swap failed ({swap_err:#}) AND rollback from {} failed ({rb_err})",
                    backup_dir.display()
                );
            }
        }
    }
    staging_guard.disarm();

    // Step 3: Optionally restore simulator Keychain SQLite files; roll back container on failure.
    let mut restored_keychain = false;
    let mut kc_cloned = true;
    if should_restore_keychain && let Some(ref kc_dir) = opts.keychain_dir {
        let snap_kc = canonical_snap.join("keychain");
        match restore_keychain_files_transactional(&snap_kc, kc_dir) {
            Ok(cloned) => {
                restored_keychain = true;
                kc_cloned = cloned;
            }
            Err(kc_err) => {
                let failed_dir = container_parent
                    .join(format!(".xcloom-restore-failed-{container_name}-{nonce}"));
                let _ = fs::rename(&canonical_live, &failed_dir);
                let rb_res = fs::rename(&backup_dir, &canonical_live);
                let _ = fs::remove_dir_all(&failed_dir);
                match rb_res {
                    Ok(()) => {
                        return Err(kc_err).context(
                                "keychain restore failed; live application container was rolled back cleanly",
                            );
                    }
                    Err(rb_err) => {
                        bail!(
                                "keychain restore failed ({kc_err:#}) AND container rollback from {} failed ({rb_err})",
                                backup_dir.display()
                            );
                    }
                }
            }
        }
    }

    // Step 4: Clean up backup directory after commit succeeds.
    let _ = fs::remove_dir_all(&backup_dir);

    Ok(RestoreSnapshotReport {
        name: meta.name,
        bundle_id: meta.bundle_id,
        container_path: canonical_live,
        restored_files: stats.file_count,
        restored_bytes: stats.total_bytes,
        restored_keychain,
        clonefile_used: data_cloned && kc_cloned,
        digest_sha256: stats.digest_sha256,
        warnings: Vec::new(),
    })
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn parse_sim_device_state_from_json(raw: &[u8], udid: &str) -> Result<Option<String>> {
    let val: serde_json::Value =
        serde_json::from_slice(raw).context("parsing `xcrun simctl list devices -j` JSON")?;
    let Some(devices_by_rt) = val.get("devices").and_then(|v| v.as_object()) else {
        bail!("`xcrun simctl list devices -j` JSON missing 'devices' object");
    };
    for list in devices_by_rt.values() {
        let Some(arr) = list.as_array() else {
            continue;
        };
        for dev in arr {
            let Some(dev_udid) = dev.get("udid").and_then(|v| v.as_str()).map(str::trim) else {
                continue;
            };
            if dev_udid.eq_ignore_ascii_case(udid) {
                let state = dev
                    .get("state")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Unknown");
                return Ok(Some(state.to_string()));
            }
        }
    }
    Ok(None)
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn ensure_sim_shutdown_for_keychain(
    udid: &str,
    state: Option<&str>,
    action: &str,
) -> Result<()> {
    match state {
        Some(s) if s.eq_ignore_ascii_case("Shutdown") => Ok(()),
        Some(other) => bail!(
            "refusing keychain snapshot {action} on simulator '{udid}' while in state '{other}'; shut down the simulator first (`xcrun simctl shutdown {udid}`) so live securityd WAL and device-wide Keychain data cannot be corrupted"
        ),
        None => bail!(
            "refusing keychain snapshot {action} on simulator '{udid}': simulator was not found in `xcrun simctl list devices -j` (must be confirmed Shutdown)"
        ),
    }
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn is_ignorable_terminate_failure(exit_code: Option<i32>, stderr: &str) -> bool {
    let low = stderr.to_ascii_lowercase();
    low.contains("found nothing to terminate")
        || low.contains("no such process")
        || low.contains("no matching processes")
        || low.contains("not running")
        || (low.contains("invalid device state") && low.contains("shutdown"))
        || low.contains("current state: shutdown")
        || exit_code == Some(3)
}

#[cfg(target_os = "macos")]
fn query_sim_device_state_via_simctl(udid: &str) -> Result<Option<String>> {
    let out = SimctlCommand::list_devices()
        .output()
        .context("running xcrun simctl list devices -j")?;
    if !out.status.success() {
        bail!(
            "xcrun simctl list devices -j failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    parse_sim_device_state_from_json(&out.stdout, udid)
}

#[cfg(target_os = "macos")]
fn terminate_sim_app_ignore_not_running(udid: &str, bundle_id: &str) -> Result<()> {
    let out = SimctlCommand::terminate(udid, bundle_id)
        .output()
        .context("running xcrun simctl terminate")?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if is_ignorable_terminate_failure(out.status.code(), &stderr) {
        return Ok(());
    }
    bail!(
        "xcrun simctl terminate {udid} {bundle_id} failed (exit {:?}): {}",
        out.status.code(),
        stderr.trim()
    )
}

/// Capture an installed simulator app's data container (and optional Keychain) via `xcrun simctl`.
///
/// Validates an explicit canonical UUID, refuses Keychain capture unless the simulator is
/// `Shutdown`, terminates the app when booted (surfacing unexpected errors), flushes live
/// `cfprefsd` UserDefaults into `Library/Preferences/` via `defaults export`, resolves the confined
/// app data container via `xcrun simctl get_app_container <udid> <bundle_id> data`, and saves a
/// verified APFS `clonefile(2)` snapshot into `store`.
#[cfg(target_os = "macos")]
pub fn save_sim_app_snapshot(
    store: &SimSnapshotStore,
    udid: &str,
    bundle_id: &str,
    opts: &SaveSimSnapshotOptions,
) -> Result<SimSnapshotMeta> {
    let udid = validate_explicit_sim_udid(udid)?;
    let bundle_id = validate_bundle_id(bundle_id)?;
    validate_snapshot_name(&opts.name)?;

    let sim_state = query_sim_device_state_via_simctl(udid)?;
    if opts.include_keychain {
        ensure_sim_shutdown_for_keychain(udid, sim_state.as_deref(), "save")?;
    }
    let is_shutdown = sim_state
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("Shutdown"));
    let is_booted = sim_state
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("Booted"));
    if !is_shutdown {
        terminate_sim_app_ignore_not_running(udid, bundle_id)?;
    }

    let container_path = resolve_sim_app_data_container(udid, bundle_id)?;
    if is_booted && !opts.include_keychain {
        // Export live `cfprefsd` binary plists into the terminated app's `Library/Preferences/`
        // before cloning so un-flushed in-memory UserDefaults are captured in the snapshot.
        let prefs_dir = container_path.join("Library/Preferences");
        if let Err(err) = crate::runtime_launch::export_all_sim_user_defaults(
            udid,
            bundle_id,
            &container_path,
            &prefs_dir,
            &[],
        ) {
            eprintln!(
                "xcloom: warning: unable to export live simulator UserDefaults before snapshot save on {udid} ({err:#}); cloning on-disk Preferences as-is"
            );
        }
    }
    let keychain_dir = sim_keychain_dir_from_container(&container_path);

    save_container_snapshot(
        store,
        &SaveContainerSnapshotOptions {
            name: opts.name.clone(),
            bundle_id: bundle_id.to_string(),
            container_path,
            source_udid: Some(udid.to_string()),
            keychain_dir,
            include_keychain: opts.include_keychain,
            include_tmp: opts.include_tmp,
            overwrite: opts.overwrite,
            note: opts.note.clone(),
            created_at_unix: None,
        },
    )
}

/// Non-macOS stub returning an explicit error when `xcrun simctl` is unavailable.
#[cfg(not(target_os = "macos"))]
pub fn save_sim_app_snapshot(
    _store: &SimSnapshotStore,
    udid: &str,
    bundle_id: &str,
    opts: &SaveSimSnapshotOptions,
) -> Result<SimSnapshotMeta> {
    let _ = validate_explicit_sim_udid(udid)?;
    let _ = validate_bundle_id(bundle_id)?;
    validate_snapshot_name(&opts.name)?;
    bail!("saving simulator app snapshots via xcrun simctl requires macOS")
}

/// Restore a saved snapshot onto an installed simulator app via `xcrun simctl`.
///
/// Validates an explicit canonical UUID, refuses Keychain restore unless the simulator is
/// `Shutdown`, terminates the app when booted (surfacing unexpected errors), resolves the confined
/// app data container via `xcrun simctl get_app_container <udid> <bundle_id> data`, verifies
/// snapshot integrity and bundle ID match, performs an atomic swap with empty `tmp/` recreation
/// and rollback on failure, and flushes `cfprefsd` when restoring onto a booted simulator.
#[cfg(target_os = "macos")]
pub fn restore_sim_app_snapshot(
    store: &SimSnapshotStore,
    udid: &str,
    bundle_id: &str,
    opts: &RestoreSimSnapshotOptions,
) -> Result<RestoreSnapshotReport> {
    let udid = validate_explicit_sim_udid(udid)?;
    let bundle_id = validate_bundle_id(bundle_id)?;
    validate_snapshot_name(&opts.name)?;

    let sim_state = query_sim_device_state_via_simctl(udid)?;
    if opts.restore_keychain {
        ensure_sim_shutdown_for_keychain(udid, sim_state.as_deref(), "restore")?;
    }
    let is_shutdown = sim_state
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("Shutdown"));
    let is_booted = sim_state
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("Booted"));
    if !is_shutdown {
        terminate_sim_app_ignore_not_running(udid, bundle_id)?;
    }

    let container_path = resolve_sim_app_data_container(udid, bundle_id)?;
    let keychain_dir = sim_keychain_dir_from_container(&container_path);
    let existing_domains = if is_booted && !opts.restore_keychain {
        crate::runtime_launch::list_preferences_dir_domains(
            &container_path.join("Library/Preferences"),
            None,
        )
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut report = restore_container_snapshot(
        store,
        &RestoreContainerSnapshotOptions {
            name: opts.name.clone(),
            container_path: container_path.clone(),
            expected_bundle_id: Some(bundle_id.to_string()),
            keychain_dir,
            restore_keychain: opts.restore_keychain,
        },
    )?;

    if is_booted && !opts.restore_keychain {
        let restored_prefs = container_path.join("Library/Preferences");
        match crate::runtime_launch::sync_all_sim_user_defaults_from_snapshot_lenient(
            udid,
            bundle_id,
            &container_path,
            &restored_prefs,
            &existing_domains,
        ) {
            Ok((_imported, warns)) => {
                report.warnings.extend(warns);
            }
            Err(err) => {
                let warn = format!(
                    "unable to synchronize simulator UserDefaults via defaults import on {udid} after restore ({err:#}); cached cfprefsd values may persist until simulator restart"
                );
                eprintln!("xcloom: warning: {warn}");
                report.warnings.push(warn);
            }
        }
    }

    Ok(report)
}

/// Non-macOS stub returning an explicit error when `xcrun simctl` is unavailable.
#[cfg(not(target_os = "macos"))]
pub fn restore_sim_app_snapshot(
    _store: &SimSnapshotStore,
    udid: &str,
    bundle_id: &str,
    opts: &RestoreSimSnapshotOptions,
) -> Result<RestoreSnapshotReport> {
    let _ = validate_explicit_sim_udid(udid)?;
    let _ = validate_bundle_id(bundle_id)?;
    validate_snapshot_name(&opts.name)?;
    bail!("restoring simulator app snapshots via xcrun simctl requires macOS")
}

pub(super) fn seed_snapshot_restore_options(seed_name: &str) -> RestoreSimSnapshotOptions {
    RestoreSimSnapshotOptions {
        name: seed_name.to_string(),
        // Never implicitly roll back device-wide simulator Keychain on `run --seed` / `matrix --seed`.
        restore_keychain: false,
    }
}

/// Apply a named seed snapshot onto an installed simulator app before `run` or `matrix`.
///
/// Always keeps `restore_keychain: false` so seeding an app container never rolls back the
/// device-wide simulator Keychain while a simulator is booted.
pub fn apply_seed_snapshot(
    store: &SimSnapshotStore,
    udid: &str,
    bundle_id: &str,
    seed_name: &str,
) -> Result<RestoreSnapshotReport> {
    let opts = seed_snapshot_restore_options(seed_name);
    restore_sim_app_snapshot(store, udid, bundle_id, &opts)
}
