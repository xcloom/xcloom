use super::audit::{metadata_mtime_secs, scan_developer_disk_with_probe};
use super::simctl::{query_live_simctl_inventory, read_sim_device_plist, SimDevicePlistRead};
use super::types::{
    format_bytes_human, DiskCategory, DiskPruneError, DiskPruneOptions, DiskPruneReport,
    PruneSafety, SimctlDeviceInventory, SkippedPruneEntry, SIM_ORPHAN_NOTE_PREFIX,
};
use crate::config::{guard_no_real_host_user_path_in_tests, is_cargo_test_process};
use crate::fs_safe::confined_join;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Verify that `target` is strictly confined inside `root`, contains no `..` components,
/// is not equal to `root`, exists on disk, and has zero symlink components at or below `root`.
///
/// Returns the canonicalized safe path under `canon_root`.
pub(crate) fn verify_confined_no_symlink(root: &Path, target: &Path) -> Result<PathBuf> {
    for comp in target.components() {
        if matches!(comp, Component::ParentDir) {
            bail!(
                "refusing path '{}' containing parent traversal ('..')",
                target.display()
            );
        }
    }

    let root_meta = fs::symlink_metadata(root)
        .with_context(|| format!("checking root directory '{}'", root.display()))?;
    if root_meta.file_type().is_symlink() {
        bail!(
            "refusing symlink root directory '{}' (no symlink traversal)",
            root.display()
        );
    }
    if !root_meta.file_type().is_dir() {
        bail!("root '{}' is not a directory", root.display());
    }

    let canon_root = fs::canonicalize(root)
        .with_context(|| format!("canonicalizing root '{}'", root.display()))?;

    let rel = if let Ok(r) = target.strip_prefix(root) {
        r.to_path_buf()
    } else if let Ok(r) = target.strip_prefix(&canon_root) {
        r.to_path_buf()
    } else {
        bail!(
            "refusing path '{}' outside verified root '{}'",
            target.display(),
            canon_root.display()
        );
    };

    let mut clean_rel = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => clean_rel.push(seg),
            Component::CurDir => {}
            _ => bail!(
                "refusing non-normal path component in '{}'",
                target.display()
            ),
        }
    }
    if clean_rel.as_os_str().is_empty() {
        bail!(
            "refusing operation on root directory itself ('{}')",
            canon_root.display()
        );
    }

    let cur = confined_join(root, &clean_rel)?;
    // Verify the target leaf itself exists and is not a symlink before any destructive op.
    let leaf_meta = fs::symlink_metadata(&cur)
        .with_context(|| format!("inspecting path component '{}'", cur.display()))?;
    if leaf_meta.file_type().is_symlink() {
        bail!(
            "refusing symlink component '{}' (no symlink traversal)",
            cur.display()
        );
    }
    Ok(cur)
}

/// Remove a regular file or directory tree without ever following symlinks.
///
/// Refuses top-level symlinks via `symlink_metadata`, unlinks regular files, and delegates
/// directory trees to Rust's `std::fs::remove_dir_all` (which uses `openat`/`unlinkat` with
/// `O_NOFOLLOW`, preventing CVE-2022-21658 symlink-swap races).
pub(crate) fn remove_dir_tree_no_follow(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting '{}' before deletion", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to delete top-level symlink '{}' (no symlink traversal)",
            path.display()
        );
    }
    if !meta.file_type().is_dir() {
        fs::remove_file(path).with_context(|| format!("removing file '{}'", path.display()))?;
        return Ok(());
    }
    fs::remove_dir_all(path)
        .with_context(|| format!("removing directory tree '{}'", path.display()))?;
    Ok(())
}

/// Prune eligible developer disk entries safely, defaulting to dry-run preview unless
/// `options.dry_run == false`.
pub fn prune_developer_disk(options: &DiskPruneOptions) -> Result<DiskPruneReport> {
    prune_developer_disk_with_probe(options, || {
        if is_cargo_test_process() {
            Ok(SimctlDeviceInventory::default())
        } else {
            query_live_simctl_inventory()
        }
    })
}

pub(super) fn prune_developer_disk_with_probe<F>(
    options: &DiskPruneOptions,
    simctl_probe: F,
) -> Result<DiskPruneReport>
where
    F: FnOnce() -> Result<SimctlDeviceInventory>,
{
    let mut explicit_categories: Vec<DiskCategory> = Vec::new();
    for raw in &options.categories {
        let cat = DiskCategory::parse(raw)?;
        if !explicit_categories.contains(&cat) {
            explicit_categories.push(cat);
        }
    }

    let mut scan_opts = options.scan.clone();
    if !explicit_categories.is_empty() {
        scan_opts.categories = explicit_categories.clone();
    }

    let audit = scan_developer_disk_with_probe(&scan_opts, simctl_probe)?;
    let now_secs = audit.scanned_epoch_secs;
    let min_age_secs = options
        .older_than_days
        .map(|d| d.saturating_mul(24 * 60 * 60));

    let mut freed_bytes = 0u64;
    let mut freed_logical_bytes = 0u64;
    let mut would_free_bytes = 0u64;
    let mut deleted_paths: Vec<PathBuf> = Vec::new();
    let mut planned_paths: Vec<PathBuf> = Vec::new();
    let mut skipped_protected: Vec<SkippedPruneEntry> = Vec::new();
    let mut errors: Vec<DiskPruneError> = Vec::new();

    for cat_report in &audit.categories {
        let cat = cat_report.category;
        let explicitly_selected = explicit_categories.contains(&cat);

        for entry in &cat_report.entries {
            if let Some(skip_reason) =
                skip_reason_for_safety(&entry.safety, options.safe_only, explicitly_selected)
            {
                skipped_protected.push(SkippedPruneEntry {
                    category: cat,
                    path: entry.path.clone(),
                    reason: skip_reason,
                    allocated_bytes: entry.allocated_bytes,
                    logical_bytes: entry.logical_bytes,
                });
                continue;
            }

            if let Some(min_age) = min_age_secs {
                let too_recent = match entry.modified_epoch_secs {
                    Some(mtime) => mtime >= now_secs || now_secs.saturating_sub(mtime) < min_age,
                    None => true,
                };
                if too_recent {
                    let days = options.older_than_days.unwrap_or(0);
                    skipped_protected.push(SkippedPruneEntry {
                        category: cat,
                        path: entry.path.clone(),
                        reason: format!("newer than --older-than-days {days} threshold"),
                        allocated_bytes: entry.allocated_bytes,
                        logical_bytes: entry.logical_bytes,
                    });
                    continue;
                }
            }

            // Re-verify confinement and zero-symlink invariants right before planning/deleting.
            let verified_path = match verify_confined_no_symlink(&entry.root_dir, &entry.path) {
                Ok(p) => p,
                Err(err) => {
                    errors.push(DiskPruneError {
                        category: cat,
                        path: entry.path.clone(),
                        message: format!("{err:#}"),
                    });
                    continue;
                }
            };

            planned_paths.push(entry.path.clone());
            would_free_bytes = would_free_bytes.saturating_add(entry.allocated_bytes);

            if options.dry_run {
                continue;
            }

            // TOCTOU safety guard for orphaned simulator directories: re-confirm `device.plist`
            // did not appear concurrently and directory mtime is still past the grace window.
            if cat == DiskCategory::SimDevicesUnavailable
                && entry
                    .note
                    .as_deref()
                    .is_some_and(|n| n.starts_with(SIM_ORPHAN_NOTE_PREFIX))
            {
                let still_missing = matches!(
                    read_sim_device_plist(&verified_path),
                    SimDevicePlistRead::Missing
                );
                let fresh_mtime = fs::symlink_metadata(&verified_path)
                    .ok()
                    .and_then(|m| metadata_mtime_secs(&m))
                    .is_none_or(|mtime| {
                        mtime >= now_secs
                            || now_secs.saturating_sub(mtime) < options.scan.sim_orphan_min_age_secs
                    });
                if !still_missing || fresh_mtime {
                    skipped_protected.push(SkippedPruneEntry {
                        category: cat,
                        path: entry.path.clone(),
                        reason: "simulator directory changed concurrently before deletion"
                            .to_string(),
                        allocated_bytes: entry.allocated_bytes,
                        logical_bytes: entry.logical_bytes,
                    });
                    continue;
                }
            }

            let _slot_locks = if cat == DiskCategory::DerivedData
                && entry.note.as_deref() == Some("warm build slots pool")
            {
                let Some(locks) = crate::cache_root::try_lock_warm_slot_pool(&verified_path) else {
                    skipped_protected.push(SkippedPruneEntry {
                        category: cat,
                        path: entry.path.clone(),
                        reason: "warm build slot became actively locked before deletion"
                            .to_string(),
                        allocated_bytes: entry.allocated_bytes,
                        logical_bytes: entry.logical_bytes,
                    });
                    continue;
                };
                Some(locks)
            } else {
                None
            };

            guard_no_real_host_user_path_in_tests(&verified_path, "disk::prune_developer_disk");
            match remove_dir_tree_no_follow(&verified_path) {
                Ok(()) => {
                    deleted_paths.push(entry.path.clone());
                    freed_bytes = freed_bytes.saturating_add(entry.allocated_bytes);
                    freed_logical_bytes = freed_logical_bytes.saturating_add(entry.logical_bytes);
                }
                Err(err) => {
                    errors.push(DiskPruneError {
                        category: cat,
                        path: entry.path.clone(),
                        message: format!("{err:#}"),
                    });
                }
            }
        }
    }

    Ok(DiskPruneReport {
        dry_run: options.dry_run,
        safe_only: options.safe_only,
        freed_bytes,
        freed_logical_bytes,
        would_free_bytes,
        human_freed: format_bytes_human(freed_bytes),
        human_would_free: format_bytes_human(would_free_bytes),
        deleted_paths,
        planned_paths,
        skipped_protected,
        errors,
    })
}

fn skip_reason_for_safety(
    safety: &PruneSafety,
    safe_only: bool,
    explicitly_selected: bool,
) -> Option<String> {
    match safety {
        PruneSafety::Caution { reason } if safe_only || !explicitly_selected => {
            Some(reason.clone())
        }
        PruneSafety::Protected { reason } => Some(reason.clone()),
        PruneSafety::ManualReview if safe_only || !explicitly_selected => {
            if safe_only {
                Some("manual review required (protected under prune --safe)".to_string())
            } else {
                Some(
                    "manual review required (pass explicit --category archives to opt in)"
                        .to_string(),
                )
            }
        }
        _ => None,
    }
}
