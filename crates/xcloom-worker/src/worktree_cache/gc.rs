//! Disk hygiene, activity locks, Direct-CAS LRU garbage collection, and stable CAS socket paths.

use super::policy::{plugin_cas_path, CachePolicy, ENV_CAS_MAX_GB};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Automatic collection runs at most once per this interval (per cache root).
pub const AUTO_GC_INTERVAL: Duration = Duration::from_secs(3600);

const DD_OWNER_MARKER: &str = ".xcloom-worktree";

/// Record which worktree owns a DerivedData folder (used to collect folders of deleted worktrees).
pub fn mark_derived_data_owner(derived_data: &Path, worktree: &Path) {
    let _ = fs::create_dir_all(derived_data);
    let _ = fs::write(
        derived_data.join(DD_OWNER_MARKER),
        worktree.to_string_lossy().as_bytes(),
    );
}

/// Remove `derived-data/*` folders whose owning worktree no longer exists and which have not
/// been touched for `min_idle`. Folders without an owner marker are never touched.
pub fn collect_orphan_derived_data(
    dd_root: &Path,
    min_idle: Duration,
    now: SystemTime,
) -> (u64, u64) {
    let mut removed = 0u64;
    let mut bytes = 0u64;
    let Ok(rd) = fs::read_dir(dd_root) else {
        return (0, 0);
    };
    for e in rd.flatten() {
        let dir = e.path();
        let Ok(owner) = fs::read_to_string(dir.join(DD_OWNER_MARKER)) else {
            continue;
        };
        if owner.trim().is_empty() || Path::new(owner.trim()).exists() {
            continue;
        }
        let idle = fs::metadata(dir.join(DD_OWNER_MARKER))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .unwrap_or_default();
        if idle < min_idle {
            continue;
        }
        let sz = dir_size(&dir);
        if fs::remove_dir_all(&dir).is_ok() {
            removed += 1;
            bytes += sz;
        }
    }
    (removed, bytes)
}

fn dir_size(p: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(p) else { return 0 };
    rd.flatten()
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => dir_size(&e.path()),
            Ok(t) if t.is_file() => e.metadata().map(|m| m.len()).unwrap_or(0),
            _ => 0,
        })
        .sum()
}

/// Advisory `flock(2)` on a lock file. Builds hold it shared while `xcodebuild` runs; automatic
/// CAS collection only proceeds when it can take it exclusively without waiting.
pub struct ActivityLock {
    pub(super) _file: xcloom_core::fs_safe::LockedFile,
}

enum ActivityLockMode {
    Shared,
    ExclusiveBlocking,
    TryExclusive,
}

impl ActivityLock {
    fn lock(path: &Path, mode: ActivityLockMode) -> Option<Self> {
        if let Some(p) = path.parent() {
            let _ = fs::create_dir_all(p);
        }
        let mut opts = fs::OpenOptions::new();
        opts.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_CLOEXEC);
        }
        let file = opts.open(path).ok()?;
        let locked = match mode {
            ActivityLockMode::Shared => xcloom_core::fs_safe::LockedFile::lock_shared(file).ok()?,
            ActivityLockMode::ExclusiveBlocking => {
                xcloom_core::fs_safe::LockedFile::lock_exclusive(file).ok()?
            }
            ActivityLockMode::TryExclusive => {
                xcloom_core::fs_safe::LockedFile::try_lock_exclusive(file).ok()??
            }
        };
        Some(Self { _file: locked })
    }

    /// Shared lock held for the duration of a build (blocks only while a collection runs).
    pub fn shared(path: &Path) -> Option<Self> {
        Self::lock(path, ActivityLockMode::Shared)
    }

    /// Exclusive lock, waiting for other holders (short critical sections only).
    pub fn exclusive_blocking(path: &Path) -> Option<Self> {
        Self::lock(path, ActivityLockMode::ExclusiveBlocking)
    }

    /// Exclusive lock if nobody holds the lock, otherwise `None` immediately.
    pub fn try_exclusive(path: &Path) -> Option<Self> {
        Self::lock(path, ActivityLockMode::TryExclusive)
    }
}

pub fn activity_lock_path(cache_base: &Path) -> PathBuf {
    cache_base.join(".xcloom-build-activity.lock")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectCasGcStats {
    pub roots_scanned: usize,
    /// Roots skipped because a build held their `.gc.lock`.
    pub roots_busy: usize,
    pub total_bytes_before: u64,
    pub total_bytes_after: u64,
    pub removed_entries: usize,
    pub temp_entries_cleaned: usize,
    pub reclaimed_bytes: u64,
}

/// The user's shared global Direct-CAS root for local builds. This crate's unit tests never get
/// it: `xcloom_direct`'s own `cfg!(test)` guard does not cover them, and without this a test
/// build's auto GC walked (and could evict from) the developer's real `~/.cache/xcloom` cache.
pub(crate) fn global_direct_cas_dir() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    xcloom_direct::default_global_direct_cas_dir()
}

/// Collect client Direct-CAS roots (`direct-cas/`, `untrusted/direct-cas/`, and
/// `global-direct-cas/`) under `cache_base` plus an optional explicit global Direct-CAS directory.
pub fn client_direct_cas_roots(cache_base: &Path, global_cas_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = vec![
        cache_base.join("direct-cas"),
        cache_base.join("untrusted").join("direct-cas"),
        cache_base.join("global-direct-cas"),
    ];
    if let Some(gdir) = global_cas_dir
        && !roots.iter().any(|r| r == gdir)
    {
        roots.push(gdir.to_path_buf());
    }
    roots
}

fn direct_cas_entry_size_and_mtime(path: &Path) -> (u64, SystemTime) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, SystemTime::UNIX_EPOCH);
    };
    if meta.file_type().is_symlink() {
        return (0, meta.modified().unwrap_or(SystemTime::UNIX_EPOCH));
    }
    let mut newest = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    if meta.is_file() {
        return (meta.len(), newest);
    }
    if !meta.is_dir() {
        return (0, newest);
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if let Ok(mt) = m.modified()
                && mt > newest
            {
                newest = mt;
            }
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                stack.push(p);
            } else if m.is_file() {
                total = total.saturating_add(m.len());
            }
        }
    }
    (total, newest)
}

/// Move a Direct-CAS entry (and its seal) into `<root>/.trash`. Deleted for real after the
/// root's lock is released.
fn trash_direct_cas_entry(root: &Path, path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    let Ok(trash) = xcloom_core::cas_entry::gate::trash_dir(root) else {
        return remove_direct_cas_entry_safe(path);
    };
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dest = trash.join(format!(
        "{}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        path.file_name().and_then(|n| n.to_str()).unwrap_or("entry")
    ));
    // Entry first, then its seal: an entry left in place without its seal reads as usable.
    let moved = fs::rename(path, &dest).is_ok() || remove_direct_cas_entry_safe(path);
    if moved {
        let _ = fs::remove_file(xcloom_core::cas_entry::seal_path(path));
    }
    moved
}

fn empty_trash(root: &Path) {
    let trash = root.join(xcloom_core::cas_entry::gate::TRASH_DIR_NAME);
    if let Ok(rd) = fs::read_dir(&trash) {
        for ent in rd.flatten() {
            remove_direct_cas_entry_safe(&ent.path());
        }
    }
}

fn remove_direct_cas_entry_safe(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    if meta.is_dir() {
        fs::remove_dir_all(path).is_ok()
    } else if meta.is_file() {
        fs::remove_file(path).is_ok()
    } else {
        false
    }
}

/// `(root, entry, size, mtime)` of one collectable Direct-CAS entry.
type GcCandidate = (PathBuf, PathBuf, u64, SystemTime);

/// Directories under `root` whose children are cache entries: each top-level bucket, except
/// `perfile-*` buckets, whose subdirectories (`objs/`, `iface/`, `manifests/`, ...) hold the
/// entries.
fn direct_cas_buckets(root: &Path, skipped: &[&str]) -> Vec<PathBuf> {
    let subdirs = |dir: &Path| -> Vec<(String, PathBuf)> {
        let Ok(rd) = fs::read_dir(dir) else {
            return Vec::new();
        };
        rd.flatten()
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_string();
                let meta = fs::symlink_metadata(e.path()).ok()?;
                (!name.starts_with('.') && meta.is_dir() && !meta.file_type().is_symlink())
                    .then(|| (name, e.path()))
            })
            .collect()
    };
    let mut out = Vec::new();
    for (name, path) in subdirs(root) {
        if skipped.contains(&name.as_str()) {
            continue;
        }
        if name.starts_with("perfile-") {
            out.extend(subdirs(&path).into_iter().map(|(_, p)| p));
        } else {
            out.push(path);
        }
    }
    out
}

/// Bounded mtime/size-budget LRU garbage collector for client Direct-CAS roots (`direct-cas/`,
/// `untrusted/direct-cas/`, `global-direct-cas/`).
///
/// 1. Cleans stale hidden temp staging files/dirs (`.stage-*`, `.tmp*`, `.work-*`, `.batch-*`,
///    `.remote-tmp-*`, `.iso*`) older than 1 hour.
/// 2. Evicts bucket entries older than `max_age_days` (when `max_age_days > 0`).
/// 3. Evicts oldest-mtime entries (LRU) until total size across all roots is `<= max_bytes`.
pub fn gc_direct_cas_at(
    roots: &[PathBuf],
    max_bytes: u64,
    max_age_days: u64,
    now: SystemTime,
) -> Result<DirectCasGcStats> {
    const STALE_TEMP_AGE: Duration = Duration::from_secs(3600);
    const SKIPPED_TOP_DIRS: &[&str] = &[
        "module-cache",
        "watchos-module-cache",
        "host-module-cache",
        "toolchain-meta",
    ];

    let mut stats = DirectCasGcStats::default();
    let mut entries: Vec<GcCandidate> = Vec::new();
    let mut seen_roots: Vec<PathBuf> = Vec::new();

    // Builds hold each root's `.gc.lock` shared while they read it; a busy root is skipped, not
    // waited for. Locks are held until every victim is in `.trash`.
    let mut gates = Vec::new();
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let canon = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        if seen_roots.contains(&canon) {
            continue;
        }
        seen_roots.push(canon);
        let Some(gate) = xcloom_core::cas_entry::gate::try_exclusive(root) else {
            stats.roots_busy += 1;
            continue;
        };
        gates.push(gate);
        stats.roots_scanned += 1;

        for bpath in direct_cas_buckets(root, SKIPPED_TOP_DIRS) {
            let Ok(items) = fs::read_dir(&bpath) else {
                continue;
            };
            for item_ent in items.flatten() {
                let ipath = item_ent.path();
                let Some(iname) = item_ent.file_name().to_str().map(String::from) else {
                    continue;
                };
                let Ok(imeta) = fs::symlink_metadata(&ipath) else {
                    continue;
                };
                if imeta.file_type().is_symlink() {
                    continue;
                }
                if iname.starts_with('.') {
                    let is_temp = iname.starts_with(".stage-")
                        || iname.starts_with(".tmp")
                        || iname.starts_with(".work-")
                        || iname.starts_with(".batch-")
                        || iname.starts_with(".remote-tmp-")
                        || iname.starts_with(".iso");
                    if is_temp {
                        let (sz, mt) = direct_cas_entry_size_and_mtime(&ipath);
                        let stale = now
                            .duration_since(mt)
                            .map(|age| age >= STALE_TEMP_AGE)
                            .unwrap_or(false);
                        if stale && remove_direct_cas_entry_safe(&ipath) {
                            stats.temp_entries_cleaned += 1;
                            stats.reclaimed_bytes = stats.reclaimed_bytes.saturating_add(sz);
                        }
                    }
                    continue;
                }
                if iname == "_spm-cache" {
                    continue;
                }
                if xcloom_core::cas_entry::is_seal_name(&iname) {
                    // A seal whose entry is gone is dead weight; live seals go with their entry.
                    let entry = ipath.with_file_name(
                        iname.trim_end_matches(xcloom_core::cas_entry::SEAL_SUFFIX),
                    );
                    if fs::symlink_metadata(&entry).is_err() {
                        let _ = fs::remove_file(&ipath);
                    }
                    continue;
                }
                let (sz, mut mt) = direct_cas_entry_size_and_mtime(&ipath);
                // Hits refresh the seal, not the entry (`cas_entry::note_hit`).
                if let Ok(seal_mt) = fs::metadata(xcloom_core::cas_entry::seal_path(&ipath))
                    .and_then(|m| m.modified())
                {
                    mt = mt.max(seal_mt);
                }
                stats.total_bytes_before = stats.total_bytes_before.saturating_add(sz);
                entries.push((root.clone(), ipath, sz, mt));
            }
        }
    }

    let max_age =
        (max_age_days > 0).then(|| Duration::from_secs(max_age_days.saturating_mul(86_400)));
    let mut survivors: Vec<GcCandidate> = Vec::with_capacity(entries.len());
    let mut remaining_bytes = stats.total_bytes_before;

    for (root, path, sz, mt) in entries {
        let expired = max_age.is_some_and(|limit| {
            now.duration_since(mt)
                .map(|age| age >= limit)
                .unwrap_or(false)
        });
        if expired && trash_direct_cas_entry(&root, &path) {
            stats.removed_entries += 1;
            stats.reclaimed_bytes = stats.reclaimed_bytes.saturating_add(sz);
            remaining_bytes = remaining_bytes.saturating_sub(sz);
        } else {
            survivors.push((root, path, sz, mt));
        }
    }

    // Oldest mtime first (LRU), tie-breaking deterministically by path.
    survivors.sort_by(|a, b| a.3.cmp(&b.3).then_with(|| a.1.cmp(&b.1)));

    for (root, path, sz, _mt) in survivors {
        if remaining_bytes <= max_bytes {
            break;
        }
        if trash_direct_cas_entry(&root, &path) {
            stats.removed_entries += 1;
            stats.reclaimed_bytes = stats.reclaimed_bytes.saturating_add(sz);
            remaining_bytes = remaining_bytes.saturating_sub(sz);
        }
    }

    stats.total_bytes_after = remaining_bytes;
    let locked_roots: Vec<PathBuf> = gates.iter().map(|g| g.root().to_path_buf()).collect();
    drop(gates);
    for root in &locked_roots {
        empty_trash(root);
    }
    Ok(stats)
}

/// Automatic disk hygiene after a local build: bounded CAS (`gc_l1` + Direct-CAS LRU budget + age),
/// orphaned DerivedData folders of deleted worktrees. Runs at most once per [`AUTO_GC_INTERVAL`]
/// and only when no other local build is running. Returns a JSON summary, or `Null` when skipped.
/// `global_direct_cas` is the shared global Direct-CAS root, when the build uses one.
pub fn maybe_auto_gc(
    cache_base: &Path,
    l1_dir: &Path,
    global_direct_cas: Option<&Path>,
    policy: &CachePolicy,
    now: SystemTime,
) -> Value {
    if policy.cas_max_bytes == 0 {
        return json!({"skipped": format!("{ENV_CAS_MAX_GB}=0")});
    }
    let stamp = cache_base.join(".xcloom-auto-gc.stamp");
    let due = fs::metadata(&stamp)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| now.duration_since(t).ok())
        .is_none_or(|age| age >= AUTO_GC_INTERVAL);
    if !due {
        return Value::Null;
    }
    let Some(_excl) = ActivityLock::try_exclusive(&activity_lock_path(cache_base)) else {
        return json!({"skipped": "another local build is running"});
    };
    let gc =
        xcloom_cas::store::gc_l1_at(l1_dir, policy.cas_max_bytes, policy.cas_max_age_days, now);
    let direct_roots = client_direct_cas_roots(cache_base, global_direct_cas);
    let direct_gc = gc_direct_cas_at(
        &direct_roots,
        policy.cas_max_bytes,
        policy.cas_max_age_days,
        now,
    );
    // The next build tries again when a root was busy or a collection failed; only a complete
    // pass waits for the next interval.
    let complete = gc.is_ok() && direct_gc.as_ref().is_ok_and(|st| st.roots_busy == 0);
    if complete {
        let _ = fs::write(&stamp, b"");
    }
    let direct_error = direct_gc.as_ref().err().map(|e| e.to_string());
    let direct_gc = direct_gc.unwrap_or_default();
    let (dd_removed, dd_bytes) = collect_orphan_derived_data(
        &cache_base.join("derived-data"),
        Duration::from_secs(24 * 3600),
        now,
    );
    // The CAS plugin's local store duplicates what the embedded CAS serves; Xcode reports when it
    // exceeds COMPILATION_CACHE_LIMIT_SIZE but was not observed to shrink it, so drop it whole
    // when it exceeds the budget (no local build is running: we hold the exclusive lock).
    let stored_builds_removed =
        crate::product_reuse::collect_old_stored_builds(cache_base, policy.cas_max_age_days, now);
    let plugin = plugin_cas_path(cache_base);
    let plugin_bytes = dir_size(&plugin);
    let plugin_dropped = plugin_bytes > policy.cas_max_bytes && fs::remove_dir_all(&plugin).is_ok();
    match gc {
        Ok(st) => json!({
            "cas_bytes_before": st.total_bytes_before,
            "cas_bytes_after": st.total_bytes_after,
            "cas_removed_files": st.removed_files,
            "cas_budget_bytes": policy.cas_max_bytes,
            "cas_max_age_days": policy.cas_max_age_days,
            "direct_cas_bytes_before": direct_gc.total_bytes_before,
            "direct_cas_bytes_after": direct_gc.total_bytes_after,
            "direct_cas_removed_entries": direct_gc.removed_entries,
            "direct_cas_reclaimed_bytes": direct_gc.reclaimed_bytes,
            "direct_cas_roots_busy": direct_gc.roots_busy,
            "direct_cas_error": direct_error,
            "plugin_store_bytes": plugin_bytes,
            "plugin_store_dropped": plugin_dropped,
            "orphan_derived_data_removed": dd_removed,
            "orphan_derived_data_bytes": dd_bytes,
            "stored_builds_removed": stored_builds_removed,
        }),
        Err(e) => json!({"error": e.to_string()}),
    }
}

/// Socket path for the embedded CAS server of one worktree, stable across its builds.
///
/// `COMPILATION_CACHE_REMOTE_SERVICE_PATH` is a build setting: a fresh random socket directory
/// per build makes every `ProcessInfoPlistFile` re-run on an unchanged rebuild and makes
/// swift-driver see changed arguments, which turns a one-line edit into a whole-module
/// recompilation. The path is derived from the DerivedData folder (one per worktree) under a
/// per-user `0700` directory in `/tmp` (short enough for `SUN_LEN`), and guarded by a lock so a
/// second concurrent build of the same worktree falls back to `fallback_dir`.
pub fn stable_cas_socket(
    derived_data: &Path,
    fallback_dir: &Path,
) -> (PathBuf, Option<ActivityLock>) {
    let fallback = (fallback_dir.join("c.sock"), None);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = unsafe { libc::getuid() };
        let base = PathBuf::from(format!("/tmp/xcloom-{uid}"));
        let _ = fs::create_dir(&base);
        let _ = fs::set_permissions(&base, fs::Permissions::from_mode(0o700));
        let Ok(meta) = fs::symlink_metadata(&base) else {
            return fallback;
        };
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return fallback;
        }
        let id = hex::encode(&Sha256::digest(derived_data.to_string_lossy().as_bytes())[..6]);
        let dir = base.join(id);
        let _ = fs::create_dir(&dir);
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() && m.uid() == uid => {}
            _ => return fallback,
        }
        let sock = dir.join("c.sock");
        if sock.as_os_str().len() >= 100 {
            return fallback;
        }
        match ActivityLock::try_exclusive(&dir.join("lock")) {
            Some(lock) => (sock, Some(lock)),
            None => fallback,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = derived_data;
        fallback
    }
}
