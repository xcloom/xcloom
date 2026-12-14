//! Exclusive slot leasing, affinity ranking, pool status inspection, and pool cleanup.

use super::{
    now_unix_s, WarmSlotCleanOutcome, WarmSlotConfig, WarmSlotMetadata, WarmSlotStatusEntry,
    MAX_WARM_SLOTS_MAX, MIN_WARM_SLOTS_MAX,
};
use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Exclusive RAII lease on one warm build slot. Releases `flock(2)` and updates `slot.lock` on Drop.
pub struct WarmSlotLease {
    slot_index: usize,
    src_dir: PathBuf,
    derived_data_dir: PathBuf,
    lock_file: xcloom_core::fs_safe::LockedFile,
    worktree_path: PathBuf,
    git_head: String,
    affinity_hit: bool,
}

impl WarmSlotLease {
    pub fn slot_index(&self) -> usize {
        self.slot_index
    }

    pub fn src_dir(&self) -> &Path {
        &self.src_dir
    }

    pub fn derived_data_dir(&self) -> &Path {
        &self.derived_data_dir
    }

    pub fn affinity_hit(&self) -> bool {
        self.affinity_hit
    }
}

impl Drop for WarmSlotLease {
    fn drop(&mut self) {
        let meta = WarmSlotMetadata {
            pid: 0,
            worktree_path: self.worktree_path.display().to_string(),
            git_head: self.git_head.clone(),
            last_used_unix_s: now_unix_s(),
        };
        let _ = write_slot_metadata(self.lock_file.file_mut(), &meta);
        // `self.lock_file: LockedFile` drops immediately after this method and calls `unlock_file`.
    }
}

pub(super) fn open_slot_lock_file(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating warm slot directory {}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_CLOEXEC);
    }
    opts.open(path)
        .with_context(|| format!("opening warm slot lock {}", path.display()))
}

fn read_slot_metadata_from_file(file: &mut File) -> Option<WarmSlotMetadata> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut buf = String::new();
    file.read_to_string(&mut buf).ok()?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

pub(super) fn read_slot_metadata_path(path: &Path) -> Option<WarmSlotMetadata> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

pub(super) fn write_slot_metadata(file: &mut File, meta: &WarmSlotMetadata) -> Result<()> {
    let payload = serde_json::to_vec(meta)?;
    file.seek(SeekFrom::Start(0))?;
    file.set_len(0)?;
    file.write_all(&payload)?;
    file.flush()?;
    Ok(())
}

/// Acquire an exclusive [`WarmSlotLease`] across `0..cfg.max_slots` using non-blocking `flock(2)`.
///
/// Among free slots, ranks strictly in anti-thrashing priority order:
/// 1. Exact `worktree_path` match (caller's own warm slot, `affinity_hit = true`).
/// 2. Exact `git_head` match (`affinity_hit = true`).
/// 3. Unused slot (no `DerivedData/` yet — spreads distinct worktrees across slots).
/// 4. Least recently used warm slot (`LRU`, smallest `last_used_unix_s`).
///
/// If all slots are busy, waits with bounded backoff (printing a status line naming active
/// holders' PIDs and worktrees when `!quiet`) up to `cfg.wait_timeout`, returning `Ok(None)` if
/// the wait budget elapses so callers can fall back in-place.
pub fn acquire_warm_slot(
    pool_dir: &Path,
    caller_repo: &Path,
    git_head: &str,
    cfg: &WarmSlotConfig,
    quiet: bool,
) -> Result<Option<WarmSlotLease>> {
    fs::create_dir_all(pool_dir)
        .with_context(|| format!("creating warm slots pool {}", pool_dir.display()))?;
    let max_slots = cfg.max_slots.clamp(MIN_WARM_SLOTS_MAX, MAX_WARM_SLOTS_MAX);
    let caller_repo_canon =
        fs::canonicalize(caller_repo).unwrap_or_else(|_| caller_repo.to_path_buf());
    let caller_repo_str = caller_repo_canon.display().to_string();
    let started = Instant::now();
    let mut backoff = Duration::from_millis(100);
    let mut last_notice: Option<Instant> = None;

    loop {
        struct Candidate {
            idx: usize,
            slot_dir: PathBuf,
            file: xcloom_core::fs_safe::LockedFile,
            meta: Option<WarmSlotMetadata>,
            tier: u8,
            affinity_hit: bool,
        }

        let mut free: Vec<Candidate> = Vec::new();
        let mut busy: Vec<(usize, Option<WarmSlotMetadata>)> = Vec::new();

        for idx in 0..max_slots {
            let slot_dir = pool_dir.join(format!("slot-{idx}"));
            let lock_path = slot_dir.join("slot.lock");
            let file = open_slot_lock_file(&lock_path)?;
            if let Ok(Some(mut locked)) = xcloom_core::fs_safe::LockedFile::try_lock_exclusive(file)
            {
                let meta = read_slot_metadata_from_file(locked.file_mut());
                let is_warm = slot_dir.join("DerivedData").is_dir();
                let exact_worktree_match = meta.as_ref().is_some_and(|m| {
                    !m.worktree_path.is_empty() && m.worktree_path == caller_repo_str
                });
                let exact_head_match = !git_head.is_empty()
                    && meta
                        .as_ref()
                        .is_some_and(|m| !m.git_head.is_empty() && m.git_head == git_head);
                let (tier, affinity_hit) = if exact_worktree_match {
                    (0u8, true)
                } else if exact_head_match {
                    (1u8, true)
                } else if !is_warm {
                    (2u8, false)
                } else {
                    (3u8, false)
                };
                free.push(Candidate {
                    idx,
                    slot_dir,
                    file: locked,
                    meta,
                    tier,
                    affinity_hit,
                });
            } else {
                busy.push((idx, read_slot_metadata_path(&lock_path)));
            }
        }

        if !free.is_empty() {
            free.sort_by(|a, b| {
                a.tier
                    .cmp(&b.tier)
                    .then_with(|| {
                        let ta = a.meta.as_ref().map(|m| m.last_used_unix_s).unwrap_or(0);
                        let tb = b.meta.as_ref().map(|m| m.last_used_unix_s).unwrap_or(0);
                        if a.tier <= 1 {
                            // Affinity tiers prefer the most recently used matching slot.
                            tb.cmp(&ta)
                        } else {
                            // Eviction tier (tier 3) uses LRU (smallest last_used_unix_s first).
                            ta.cmp(&tb)
                        }
                    })
                    .then_with(|| a.idx.cmp(&b.idx))
            });
            let mut winner = free.remove(0);
            drop(free);
            let src_dir = winner.slot_dir.join("src");
            let derived_data_dir = winner.slot_dir.join("DerivedData");
            fs::create_dir_all(&src_dir)?;
            fs::create_dir_all(&derived_data_dir)?;
            let meta = WarmSlotMetadata {
                pid: std::process::id(),
                worktree_path: caller_repo_str,
                git_head: git_head.to_string(),
                last_used_unix_s: now_unix_s(),
            };
            write_slot_metadata(winner.file.file_mut(), &meta)?;
            return Ok(Some(WarmSlotLease {
                slot_index: winner.idx,
                src_dir,
                derived_data_dir,
                lock_file: winner.file,
                worktree_path: caller_repo_canon,
                git_head: git_head.to_string(),
                affinity_hit: winner.affinity_hit,
            }));
        }

        if started.elapsed() >= cfg.wait_timeout {
            return Ok(None);
        }

        let should_log = last_notice
            .map(|t| t.elapsed() >= Duration::from_secs(5))
            .unwrap_or(true);
        if !quiet && should_log {
            let holders: Vec<String> = busy
                .iter()
                .map(|(idx, m)| match m {
                    Some(meta) if meta.pid > 0 && !meta.worktree_path.is_empty() => {
                        format!("slot-{idx}: pid {} ({})", meta.pid, meta.worktree_path)
                    }
                    Some(meta) if meta.pid > 0 => format!("slot-{idx}: pid {}", meta.pid),
                    _ => format!("slot-{idx}: active"),
                })
                .collect();
            eprintln!(
                "xcloom (local): all {max_slots} warm build slot(s) busy ({}); waiting for a free slot...",
                holders.join(", ")
            );
            last_notice = Some(Instant::now());
        }

        let remaining = cfg.wait_timeout.saturating_sub(started.elapsed());
        let step = backoff.min(remaining);
        if !step.is_zero() {
            std::thread::sleep(step);
        }
        backoff = (backoff * 2).min(Duration::from_secs(1));
    }
}

/// Inspect warm build slots inside `pool_dir` without acquiring or mutating slot metadata.
pub fn list_warm_slot_pool_status(pool_dir: &Path, max_slots: usize) -> Vec<WarmSlotStatusEntry> {
    let mut indices: BTreeSet<usize> = (0..max_slots).collect();
    if let Ok(rd) = fs::read_dir(pool_dir) {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str()
                && let Some(rest) = name.strip_prefix("slot-")
                && let Ok(idx) = rest.parse::<usize>()
            {
                indices.insert(idx);
            }
        }
    }
    let mut out = Vec::new();
    for idx in indices {
        let slot_dir = pool_dir.join(format!("slot-{idx}"));
        if !slot_dir.is_dir() {
            continue;
        }
        let lock_path = slot_dir.join("slot.lock");
        let meta = read_slot_metadata_path(&lock_path).unwrap_or_default();
        let locked = if lock_path.is_file() {
            match OpenOptions::new().read(true).open(&lock_path) {
                Ok(f) => match xcloom_core::fs_safe::LockedFile::try_lock_exclusive(f) {
                    Ok(Some(lock)) => {
                        drop(lock);
                        false
                    }
                    Ok(None) | Err(_) => true,
                },
                Err(_) => false,
            }
        } else {
            false
        };
        let dd_dir = slot_dir.join("DerivedData");
        let warm = dd_dir.is_dir();
        let derived_data_bytes = if warm { dir_bytes_approx(&dd_dir) } else { 0 };
        out.push(WarmSlotStatusEntry {
            slot_index: idx,
            slot_dir,
            locked,
            warm,
            pid: if locked { meta.pid } else { 0 },
            worktree_path: meta.worktree_path,
            git_head: meta.git_head,
            last_used_unix_s: meta.last_used_unix_s,
            derived_data_bytes,
        });
    }
    out
}

/// Remove unlocked `slot-*` directories inside `pool_dir` for `xcloom clean`, skipping any slot
/// currently locked by an active build.
pub fn clean_warm_slot_pool(pool_dir: &Path, dry_run: bool) -> WarmSlotCleanOutcome {
    let mut out = WarmSlotCleanOutcome::default();
    let Ok(meta) = fs::symlink_metadata(pool_dir) else {
        return out;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return out;
    }
    let Ok(rd) = fs::read_dir(pool_dir) else {
        return out;
    };
    let mut slots: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with("slot-"))
        })
        .collect();
    slots.sort();

    let mut any_skipped = false;
    for slot_dir in slots {
        let Ok(sm) = fs::symlink_metadata(&slot_dir) else {
            continue;
        };
        if sm.file_type().is_symlink() || !sm.file_type().is_dir() {
            continue;
        }
        let slot_name = slot_dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let lock_path = slot_dir.join("slot.lock");
        let _held_lock = if lock_path.is_file() {
            match open_slot_lock_file(&lock_path) {
                Ok(f) => match xcloom_core::fs_safe::LockedFile::try_lock_exclusive(f) {
                    Ok(Some(lock)) => Some(lock),
                    Ok(None) | Err(_) => {
                        any_skipped = true;
                        out.skipped_notes.push(format!(
                            "warm build slot '{slot_name}' is actively locked by another build; skipped"
                        ));
                        continue;
                    }
                },
                Err(_) => None,
            }
        } else {
            None
        };
        let sz = dir_bytes_approx(&slot_dir);
        if dry_run || fs::remove_dir_all(&slot_dir).is_ok() {
            out.removed.push((slot_dir, sz));
        }
    }
    if !dry_run && !any_skipped {
        // Remove the empty pool container directory when every slot was cleaned.
        let is_empty = fs::read_dir(pool_dir)
            .map(|mut it| it.next().is_none())
            .unwrap_or(false);
        if is_empty {
            let _ = fs::remove_dir(pool_dir);
        }
    }
    out
}

fn dir_bytes_approx(p: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.file_type().is_file() {
        return meta.len();
    }
    if !meta.file_type().is_dir() {
        return 0;
    }
    let Ok(rd) = fs::read_dir(p) else {
        return 0;
    };
    let mut sum = 0u64;
    for ent in rd.flatten() {
        sum = sum.saturating_add(dir_bytes_approx(&ent.path()));
    }
    sum
}
