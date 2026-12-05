use super::derived_data::{
    check_recent_protection, match_active_worktree_for_derived_data, ActiveWorktreeMatcher,
};
use super::simctl::{
    looks_like_uuid, normalize_udid, preview_entry_contains_booted_sim,
    query_live_simctl_inventory, read_sim_device_plist, sim_devices_roots_contain_valid_plist,
    SimDevicePlistRead,
};
use super::types::{
    format_bytes_human, DiskAuditReport, DiskCategory, DiskCategoryReport, DiskEntry,
    DiskScanOptions, PruneSafety, SimctlDeviceInventory, SIM_ORPHAN_NOTE_PREFIX,
};
use crate::config::is_cargo_test_process;
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn current_epoch_secs(override_now: Option<u64>) -> u64 {
    override_now.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    })
}

fn metadata_allocated_bytes(meta: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.blocks().saturating_mul(512)
    }
    #[cfg(not(unix))]
    {
        meta.len()
    }
}

pub(super) fn metadata_mtime_secs(meta: &fs::Metadata) -> Option<u64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

#[derive(Debug, Default, Clone, Copy)]
struct WalkStats {
    logical_bytes: u64,
    allocated_bytes: u64,
    file_count: u64,
    symlink_count: u64,
    latest_mtime_secs: Option<u64>,
}

impl WalkStats {
    fn observe_mtime(&mut self, ts: Option<u64>) {
        if let Some(t) = ts {
            self.latest_mtime_secs = Some(match self.latest_mtime_secs {
                Some(prev) => prev.max(t),
                None => t,
            });
        }
    }
}

/// Measure `entry_path` without ever following symlinks.
///
/// Deduplicates multi-hardlink inodes `(dev, ino)` on Unix so APFS/POSIX hardlinks are not
/// double-counted, and uses `st_blocks * 512` for allocated bytes alongside `st_size` logical bytes.
fn walk_entry_no_follow(entry_path: &Path) -> Result<WalkStats> {
    let root_meta = fs::symlink_metadata(entry_path)
        .with_context(|| format!("reading symlink_metadata for {}", entry_path.display()))?;
    let mut stats = WalkStats::default();
    stats.observe_mtime(metadata_mtime_secs(&root_meta));

    if root_meta.file_type().is_symlink() {
        stats.logical_bytes = root_meta.len();
        stats.allocated_bytes = metadata_allocated_bytes(&root_meta);
        stats.symlink_count = 1;
        return Ok(stats);
    }

    if !root_meta.file_type().is_dir() {
        stats.logical_bytes = root_meta.len();
        stats.allocated_bytes = metadata_allocated_bytes(&root_meta);
        stats.file_count = 1;
        return Ok(stats);
    }

    #[cfg(unix)]
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut stack: Vec<PathBuf> = vec![entry_path.to_path_buf()];

    while let Some(dir_path) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir_path) else {
            continue;
        };
        for item in rd.flatten() {
            let child = item.path();
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            stats.observe_mtime(metadata_mtime_secs(&meta));
            let ft = meta.file_type();
            if ft.is_symlink() {
                stats.symlink_count += 1;
                stats.logical_bytes = stats.logical_bytes.saturating_add(meta.len());
                stats.allocated_bytes = stats
                    .allocated_bytes
                    .saturating_add(metadata_allocated_bytes(&meta));
                continue;
            }
            if ft.is_dir() {
                stack.push(child);
                continue;
            }

            stats.file_count += 1;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 && !seen_inodes.insert((meta.dev(), meta.ino())) {
                    continue;
                }
            }
            stats.logical_bytes = stats.logical_bytes.saturating_add(meta.len());
            stats.allocated_bytes = stats
                .allocated_bytes
                .saturating_add(metadata_allocated_bytes(&meta));
        }
    }

    Ok(stats)
}

/// Bytes and files under one path.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PathUsage {
    /// Bytes the files take on disk (`st_blocks * 512`).
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
}

/// Measure `path` the way the disk audit does: symlinks are not followed and hardlinked files
/// count once. Unreadable sub-directories are skipped.
pub fn measure_path(path: &Path) -> Result<PathUsage> {
    let s = walk_entry_no_follow(path)?;
    Ok(PathUsage {
        allocated_bytes: s.allocated_bytes,
        logical_bytes: s.logical_bytes,
        file_count: s.file_count,
    })
}

struct ScanContext<'a> {
    options: &'a DiskScanOptions,
    now_secs: u64,
    booted_udids: BTreeSet<String>,
    unavailable_udids: BTreeSet<String>,
    available_runtimes: Option<BTreeSet<String>>,
    known_sim_udids: Option<BTreeSet<String>>,
    sim_names: BTreeMap<String, String>,
    simctl_probe_failed: bool,
    worktree_matchers: Vec<ActiveWorktreeMatcher>,
}

impl<'a> ScanContext<'a> {
    fn build<F>(options: &'a DiskScanOptions, simctl_probe: F, warnings: &mut Vec<String>) -> Self
    where
        F: FnOnce() -> Result<SimctlDeviceInventory>,
    {
        let now_secs = current_epoch_secs(options.now_epoch_secs);
        let mut booted_udids: BTreeSet<String> = options
            .booted_udids
            .iter()
            .map(|s| normalize_udid(s))
            .filter(|s| !s.is_empty())
            .collect();
        let mut unavailable_udids: BTreeSet<String> = options
            .unavailable_udids
            .iter()
            .map(|s| normalize_udid(s))
            .filter(|s| !s.is_empty())
            .collect();
        let mut available_runtimes = options
            .available_runtimes
            .clone()
            .filter(|set| !set.is_empty());
        let mut known_sim_udids: Option<BTreeSet<String>> =
            options.known_sim_udids.as_ref().map(|set| {
                set.iter()
                    .map(|s| normalize_udid(s))
                    .filter(|s| !s.is_empty())
                    .collect()
            });
        let mut sim_names: BTreeMap<String, String> = BTreeMap::new();
        let mut simctl_probe_failed = false;

        if options.query_simctl {
            match simctl_probe() {
                Ok(inv) => {
                    let sim_roots = options
                        .roots
                        .roots_for_category(DiskCategory::SimDevicesUnavailable);
                    if inv.known_udids.is_empty()
                        && sim_devices_roots_contain_valid_plist(&sim_roots)
                    {
                        simctl_probe_failed = true;
                        known_sim_udids = None;
                        available_runtimes = None;
                        warnings.push(
                            "simctl returned 0 devices while valid simulator device.plist files exist on disk (fail-safe simulator protection active)"
                                .to_string(),
                        );
                    } else {
                        booted_udids.extend(inv.booted_udids);
                        unavailable_udids.extend(inv.unavailable_udids);
                        sim_names = inv.device_names;
                        match known_sim_udids {
                            Some(ref mut known) => known.extend(inv.known_udids),
                            None => known_sim_udids = Some(inv.known_udids),
                        }
                        if available_runtimes.is_none() && !inv.available_runtimes.is_empty() {
                            available_runtimes = Some(inv.available_runtimes);
                        }
                    }
                }
                Err(err) => {
                    simctl_probe_failed = true;
                    known_sim_udids = None;
                    available_runtimes = None;
                    warnings.push(format!(
                        "simctl inventory unavailable (fail-safe simulator protection active): {err}"
                    ));
                }
            }
        }

        let worktree_matchers = ActiveWorktreeMatcher::from_roots(&options.active_worktree_roots);
        Self {
            options,
            now_secs,
            booted_udids,
            unavailable_udids,
            available_runtimes,
            known_sim_udids,
            sim_names,
            simctl_probe_failed,
            worktree_matchers,
        }
    }

    fn classify_derived_data(
        &self,
        root: &Path,
        child: &Path,
        name: &str,
        stats: WalkStats,
    ) -> (PruneSafety, Option<String>) {
        let is_warm_slots = root.file_name().and_then(|s| s.to_str()) == Some("warm-slots");
        if is_warm_slots {
            if crate::cache_root::warm_slot_pool_is_locked(child) {
                return (
                    PruneSafety::Protected {
                        reason: "warm build slot is currently in use".to_string(),
                    },
                    Some("warm build slots pool".to_string()),
                );
            }
            if let Some(prot) = check_recent_protection(
                stats.latest_mtime_secs,
                self.now_secs,
                self.options.protect_recent_secs,
            ) {
                return (prot, Some("warm build slots pool".to_string()));
            }
            return (PruneSafety::Safe, Some("warm build slots pool".to_string()));
        }

        if let Some(m) =
            match_active_worktree_for_derived_data(child, name, &self.worktree_matchers)
        {
            return (
                PruneSafety::Protected {
                    reason: format!("matches active worktree '{}'", m.raw.display()),
                },
                None,
            );
        }
        if let Some(prot) = check_recent_protection(
            stats.latest_mtime_secs,
            self.now_secs,
            self.options.protect_recent_secs,
        ) {
            return (prot, None);
        }
        (PruneSafety::Safe, None)
    }

    /// Returns `None` when the simulator directory is available and healthy (excluded from the
    /// `SimDevicesUnavailable` report), or `Some((safety, note))` when reported.
    fn classify_sim_device(
        &self,
        child: &Path,
        name: &str,
        stats: WalkStats,
    ) -> Option<(PruneSafety, Option<String>)> {
        let plist_read = read_sim_device_plist(child);
        let plist_info = match plist_read {
            SimDevicePlistRead::Present(ref info) => Some(info),
            SimDevicePlistRead::Missing | SimDevicePlistRead::Unreadable => None,
        };
        let udid_from_dir = normalize_udid(name);
        let udid = plist_info
            .and_then(|p| p.udid.clone())
            .unwrap_or_else(|| udid_from_dir.clone());
        let is_booted = self.booted_udids.contains(&udid_from_dir)
            || self.booted_udids.contains(&udid)
            || matches!(plist_info.and_then(|p| p.state), Some(2..=4));
        if is_booted {
            let label = plist_info
                .and_then(|p| p.name.clone())
                .or_else(|| self.sim_names.get(&udid).cloned());
            return Some((
                PruneSafety::Protected {
                    reason: "simulator currently booted".to_string(),
                },
                label,
            ));
        }

        let is_known_to_simctl = self
            .known_sim_udids
            .as_ref()
            .is_some_and(|k| k.contains(&udid_from_dir) || k.contains(&udid));
        let is_marked_unavailable = self.unavailable_udids.contains(&udid_from_dir)
            || self.unavailable_udids.contains(&udid);

        let (is_unavailable, needs_caution, reason_note) = match plist_read {
            // Never classify a simulator directory as an orphan solely because `device.plist` was
            // unreadable, corrupt, or locked.
            SimDevicePlistRead::Unreadable => (false, false, None),
            SimDevicePlistRead::Missing => {
                let older_than_orphan_guard = stats.latest_mtime_secs.is_some_and(|mtime| {
                    mtime < self.now_secs
                        && self.now_secs.saturating_sub(mtime)
                            >= self.options.sim_orphan_min_age_secs
                });
                if looks_like_uuid(name)
                    && !self.simctl_probe_failed
                    && self.known_sim_udids.is_some()
                    && !is_known_to_simctl
                    && older_than_orphan_guard
                {
                    (
                        true,
                        false,
                        Some(format!(
                            "{SIM_ORPHAN_NOTE_PREFIX} (missing device.plist, absent from simctl)"
                        )),
                    )
                } else {
                    (false, false, None)
                }
            }
            SimDevicePlistRead::Present(ref info) => {
                if info.is_deleted {
                    (
                        true,
                        false,
                        Some("simulator marked isDeleted=true".to_string()),
                    )
                } else if is_marked_unavailable {
                    // Known devices marked unavailable by simctl (or when runtimes are unmounted /
                    // switching Xcode) require caution and must never be auto-pruned as Safe.
                    let caution = is_known_to_simctl
                        || self
                            .available_runtimes
                            .as_ref()
                            .is_none_or(|r| r.is_empty());
                    (
                        true,
                        caution,
                        Some(format!(
                            "unavailable simulator ({})",
                            info.runtime.as_deref().unwrap_or("runtime unavailable")
                        )),
                    )
                } else if is_known_to_simctl {
                    // Explicitly reported as available by `simctl list devices -j`.
                    (false, false, None)
                } else if let Some(runtimes) =
                    self.available_runtimes.as_ref().filter(|r| !r.is_empty())
                {
                    let rt = info.runtime.as_deref().unwrap_or("");
                    if rt.is_empty() || !runtimes.contains(rt) {
                        (
                            true,
                            false,
                            Some(format!(
                                "unavailable runtime '{}'",
                                if rt.is_empty() { "<missing>" } else { rt }
                            )),
                        )
                    } else {
                        (false, false, None)
                    }
                } else {
                    (false, false, None)
                }
            }
        };

        if !is_unavailable {
            return None;
        }
        if self.simctl_probe_failed {
            return Some((
                PruneSafety::Protected {
                    reason: "simctl probe unavailable (fail-safe simulator protection)".to_string(),
                },
                reason_note,
            ));
        }
        if needs_caution {
            return Some((
                PruneSafety::Caution {
                    reason: "simulator marked unavailable by simctl (runtime may be unmounted or belong to another Xcode; protected under prune --safe)"
                        .to_string(),
                },
                reason_note,
            ));
        }
        Some((PruneSafety::Safe, reason_note))
    }

    fn classify_entry(
        &self,
        cat: DiskCategory,
        root: &Path,
        child: &Path,
        name: &str,
        stats: WalkStats,
    ) -> Option<(PruneSafety, Option<String>)> {
        match cat {
            DiskCategory::DerivedData => Some(self.classify_derived_data(root, child, name, stats)),
            DiskCategory::SimDevicesUnavailable => self.classify_sim_device(child, name, stats),
            DiskCategory::SimCaches => {
                if self.simctl_probe_failed {
                    Some((
                        PruneSafety::Protected {
                            reason:
                                "simctl probe unavailable (fail-safe simulator cache protection)"
                                    .to_string(),
                        },
                        None,
                    ))
                } else if !self.booted_udids.is_empty() {
                    Some((
                        PruneSafety::Protected {
                            reason: "simulator currently booted".to_string(),
                        },
                        None,
                    ))
                } else if let Some(prot) = check_recent_protection(
                    stats.latest_mtime_secs,
                    self.now_secs,
                    self.options.protect_recent_secs,
                ) {
                    Some((prot, None))
                } else {
                    Some((PruneSafety::Safe, None))
                }
            }
            DiskCategory::IosDeviceSupport => {
                let safety = check_recent_protection(
                    stats.latest_mtime_secs,
                    self.now_secs,
                    self.options.protect_recent_secs,
                )
                .unwrap_or(PruneSafety::Safe);
                Some((safety, None))
            }
            DiskCategory::XcodePreviews => {
                if let Some(udid) =
                    preview_entry_contains_booted_sim(child, name, &self.booted_udids)
                {
                    Some((
                        PruneSafety::Protected {
                            reason: "preview simulator currently booted".to_string(),
                        },
                        Some(format!("contains booted preview simulator {udid}")),
                    ))
                } else if self.simctl_probe_failed {
                    Some((
                        PruneSafety::Protected {
                            reason:
                                "simctl probe unavailable (fail-safe preview simulator protection)"
                                    .to_string(),
                        },
                        None,
                    ))
                } else if let Some(prot) = check_recent_protection(
                    stats.latest_mtime_secs,
                    self.now_secs,
                    self.options.protect_recent_secs,
                ) {
                    Some((prot, None))
                } else {
                    Some((PruneSafety::Safe, None))
                }
            }
            DiskCategory::Archives => Some((
                PruneSafety::ManualReview,
                Some("Xcode archive requires explicit review before deletion".into()),
            )),
            DiskCategory::SwiftpmCache => {
                if let Some(m) = self
                    .worktree_matchers
                    .iter()
                    .find(|m| m.matches_entry_name(name))
                {
                    Some((
                        PruneSafety::Protected {
                            reason: format!("matches active worktree '{}'", m.raw.display()),
                        },
                        None,
                    ))
                } else {
                    Some((PruneSafety::Safe, None))
                }
            }
            DiskCategory::XcloomCas => {
                if let Some(m) = self
                    .worktree_matchers
                    .iter()
                    .find(|m| m.matches_entry_name(name))
                {
                    Some((
                        PruneSafety::Protected {
                            reason: format!("matches active worktree '{}'", m.raw.display()),
                        },
                        None,
                    ))
                } else if let Some(prot) = check_recent_protection(
                    stats.latest_mtime_secs,
                    self.now_secs,
                    self.options.protect_recent_secs,
                ) {
                    Some((prot, None))
                } else {
                    Some((PruneSafety::Safe, None))
                }
            }
        }
    }
}

/// Resolve a category root for scanning. Returns `None` when the root is absent, non-directory,
/// or a symlink that must be skipped.
fn resolve_scan_root(
    cat: DiskCategory,
    root: &Path,
    warnings: &mut Vec<String>,
) -> Option<(PathBuf, bool)> {
    let root_meta = fs::symlink_metadata(root).ok()?;
    if !root_meta.file_type().is_symlink() {
        return root_meta
            .file_type()
            .is_dir()
            .then(|| (root.to_path_buf(), false));
    }
    if cat == DiskCategory::DerivedData {
        if let Ok(target) = fs::canonicalize(root)
            && target.is_dir()
        {
            warnings.push(format!(
                    "category 'derived_data' root '{}' is a symlink -> '{}'; scanning target read-only (entries protected from automatic prune)",
                    root.display(),
                    target.display()
                ));
            return Some((target, true));
        }
        warnings.push(format!(
            "category '{}' root '{}' is a symlink to a missing or non-directory target; skipping without following",
            cat.as_str(),
            root.display()
        ));
        return None;
    }
    warnings.push(format!(
        "category '{}' root '{}' is a symlink; skipping without following",
        cat.as_str(),
        root.display()
    ));
    None
}

fn scan_category(
    ctx: &ScanContext<'_>,
    cat: DiskCategory,
    warnings: &mut Vec<String>,
) -> DiskCategoryReport {
    let roots = ctx.options.roots.roots_for_category(cat);
    let mut cat_exists = false;
    let mut entries: Vec<DiskEntry> = Vec::new();

    for root in &roots {
        let Some((scan_root, root_is_symlink)) = resolve_scan_root(cat, root, warnings) else {
            continue;
        };
        cat_exists = true;

        let Ok(rd) = fs::read_dir(&scan_root) else {
            warnings.push(format!(
                "unable to read directory '{}' for category '{}'",
                scan_root.display(),
                cat.as_str()
            ));
            continue;
        };

        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        children.sort();

        for child in children {
            let name = child
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.is_empty() || name == ".DS_Store" {
                continue;
            }
            let Ok(child_meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            let is_symlink = child_meta.file_type().is_symlink();

            // Skip CoreSimulator root metadata plist files (never simulator devices).
            if cat == DiskCategory::SimDevicesUnavailable
                && !is_symlink
                && !child_meta.file_type().is_dir()
            {
                continue;
            }
            let Ok(stats) = walk_entry_no_follow(&child) else {
                continue;
            };
            let entry_path = if root_is_symlink {
                root.join(&name)
            } else {
                child.clone()
            };

            let (safety, note) = if is_symlink {
                (
                    PruneSafety::Protected {
                        reason: "symlink entry refused (no symlink traversal)".to_string(),
                    },
                    Some("symlink not followed".to_string()),
                )
            } else if root_is_symlink {
                (
                    PruneSafety::Protected {
                        reason: "derived_data root is a symlink (read-only scan; never deleted automatically)".to_string(),
                    },
                    Some(format!("symlinked root -> {}", scan_root.display())),
                )
            } else {
                let Some(verdict) = ctx.classify_entry(cat, root, &child, &name, stats) else {
                    continue;
                };
                verdict
            };

            entries.push(DiskEntry {
                category: cat,
                name,
                path: entry_path,
                root_dir: root.clone(),
                logical_bytes: stats.logical_bytes,
                allocated_bytes: stats.allocated_bytes,
                human_size: format_bytes_human(stats.allocated_bytes),
                file_count: stats.file_count,
                symlink_count: stats.symlink_count,
                modified_epoch_secs: stats.latest_mtime_secs,
                safety,
                note,
            });
        }
    }

    // Largest allocated entries first for immediate triage.
    entries.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut logical_bytes = 0u64;
    let mut allocated_bytes = 0u64;
    let mut reclaimable_logical_bytes = 0u64;
    let mut reclaimable_allocated_bytes = 0u64;
    let mut safe_count = 0usize;
    let mut caution_count = 0usize;
    let mut protected_count = 0usize;
    let mut manual_review_count = 0usize;

    for ent in &entries {
        logical_bytes = logical_bytes.saturating_add(ent.logical_bytes);
        allocated_bytes = allocated_bytes.saturating_add(ent.allocated_bytes);
        match &ent.safety {
            PruneSafety::Safe => {
                safe_count += 1;
                reclaimable_logical_bytes =
                    reclaimable_logical_bytes.saturating_add(ent.logical_bytes);
                reclaimable_allocated_bytes =
                    reclaimable_allocated_bytes.saturating_add(ent.allocated_bytes);
            }
            PruneSafety::Caution { .. } => caution_count += 1,
            PruneSafety::Protected { .. } => protected_count += 1,
            PruneSafety::ManualReview => manual_review_count += 1,
        }
    }

    DiskCategoryReport {
        category: cat,
        id: cat.as_str().to_string(),
        display_name: cat.display_name().to_string(),
        roots,
        exists: cat_exists,
        item_count: entries.len(),
        logical_bytes,
        allocated_bytes,
        human_allocated: format_bytes_human(allocated_bytes),
        human_logical: format_bytes_human(logical_bytes),
        reclaimable_logical_bytes,
        reclaimable_allocated_bytes,
        human_reclaimable: format_bytes_human(reclaimable_allocated_bytes),
        safe_count,
        caution_count,
        protected_count,
        manual_review_count,
        entries,
    }
}

/// Perform a read-only audit of macOS/Apple developer and XCLoom caches.
pub fn scan_developer_disk(options: &DiskScanOptions) -> Result<DiskAuditReport> {
    scan_developer_disk_with_probe(options, || {
        if is_cargo_test_process() {
            Ok(SimctlDeviceInventory::default())
        } else {
            query_live_simctl_inventory()
        }
    })
}

pub(super) fn scan_developer_disk_with_probe<F>(
    options: &DiskScanOptions,
    simctl_probe: F,
) -> Result<DiskAuditReport>
where
    F: FnOnce() -> Result<SimctlDeviceInventory>,
{
    let mut warnings: Vec<String> = Vec::new();
    let ctx = ScanContext::build(options, simctl_probe, &mut warnings);

    let selected_categories: Vec<DiskCategory> = if options.categories.is_empty() {
        DiskCategory::ALL.to_vec()
    } else {
        let mut dedup = Vec::new();
        for cat in &options.categories {
            if !dedup.contains(cat) {
                dedup.push(*cat);
            }
        }
        dedup
    };

    let mut category_reports = Vec::with_capacity(selected_categories.len());
    let mut total_logical_bytes = 0u64;
    let mut total_allocated_bytes = 0u64;
    let mut total_reclaimable_logical_bytes = 0u64;
    let mut total_reclaimable_allocated_bytes = 0u64;
    let mut total_items = 0usize;

    for cat in selected_categories {
        let report = scan_category(&ctx, cat, &mut warnings);
        total_logical_bytes = total_logical_bytes.saturating_add(report.logical_bytes);
        total_allocated_bytes = total_allocated_bytes.saturating_add(report.allocated_bytes);
        total_reclaimable_logical_bytes =
            total_reclaimable_logical_bytes.saturating_add(report.reclaimable_logical_bytes);
        total_reclaimable_allocated_bytes =
            total_reclaimable_allocated_bytes.saturating_add(report.reclaimable_allocated_bytes);
        total_items += report.item_count;
        category_reports.push(report);
    }

    Ok(DiskAuditReport {
        scanned_epoch_secs: ctx.now_secs,
        total_logical_bytes,
        total_allocated_bytes,
        human_total_allocated: format_bytes_human(total_allocated_bytes),
        human_total_logical: format_bytes_human(total_logical_bytes),
        total_reclaimable_logical_bytes,
        total_reclaimable_allocated_bytes,
        human_total_reclaimable: format_bytes_human(total_reclaimable_allocated_bytes),
        total_items,
        categories: category_reports,
        warnings,
    })
}
