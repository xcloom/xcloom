//! Full transitive SwiftPM package graph loader, disk-cached `swift package dump-package`
//! evaluator, condition/setting resolver, and generic `BuildToolPlugin` runner for the native
//! macOS direct build engine.

mod declarative;
mod dump_package;
mod graph;
mod plugins;
mod resolve;
pub(crate) mod sources;
#[cfg(test)]
mod tests;

pub(crate) use declarative::prescan_package_swift_dep_refs;
pub use declarative::try_parse_declarative_package_swift;
pub use dump_package::{
    compute_package_dump_cache_key, manifest_reads_host_env_or_fs, run_swift_dump_package_cached,
    try_dump_package_authoritative_cached,
};
pub(crate) use dump_package::{
    resolve_effective_developer_dir_fast, select_active_package_swift_file_for_version,
};
pub use graph::{
    discover_preseeded_source_packages, dump_package_cached, load_full_spm_graph,
    load_full_spm_graph_with_root_tests, normalize_spm_identity,
};
pub use plugins::run_spm_build_tool_plugins_cached;
pub use resolve::{
    collect_and_reconcile_pbx_spm_seeds, collect_pbx_spm_seeds,
    detect_same_process_duplicate_static_spm_product, pbx_spm_dep_pkg_hint,
    reconcile_stale_pbx_spm_seeds, verify_pbx_spm_products_for_platform,
    verify_standalone_spm_package_with_options, PbxSpmVerifyOptions, SpmProductCheckOutcome,
    SpmProductSeeds, SpmProductStaticImageMap, StandaloneSpmVerifyOutcome,
    StandaloneSpmVerifyRequest,
};

use crate::pbxproj_build::{display_rel, unique_cache_tmp_path, PbxResourceItem, PbxSourceFile};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;

const STAT_HASH_MAGIC_V1: &[u8; 8] = b"XLSH0001";
const STAT_HASH_MAGIC_V2: &[u8; 8] = b"XLSH0002";
const STAT_HASH_MAGIC_V3: &[u8; 8] = b"XLSH0003";
/// Bump whenever the `file_uses_appintents` heuristic changes so stale cached booleans are
/// automatically ignored without discarding SHA-256 file hashes.
const APPINTENTS_DETECTOR_VERSION: u8 = 1;

const STAT_CACHE_SHARDS: usize = 64;

#[inline]
fn shard_index_for_path(path: &Path) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in path.as_os_str().as_encoded_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    ((h ^ (h >> 32)) as usize) & (STAT_CACHE_SHARDS - 1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StatHashEntry {
    len: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    ino: u64,
    dev: u64,
    sha256: [u8; 32],
    /// 0 = unknown, 1 = false (no AppIntents import/conformance), 2 = true.
    appintents: u8,
    /// Ephemeral in-session testing-framework import bit (`0 = unknown, 1 = false, 2 = true`).
    testing_imports: u8,
    /// True when computed by reading the file during the current immutable build pass;
    /// false when loaded from `stat-hash-v1.bin` (which keeps the 2-second mtime guard).
    in_session: bool,
    /// True once `touched` in this shard already records the file's first-observed stamp,
    /// letting repeat in-session hits complete under a single shared read lock.
    touched_in_session: bool,
}

#[derive(Default)]
struct StatShard {
    entries: HashMap<PathBuf, StatHashEntry>,
    touched: HashMap<PathBuf, TouchedFileRecord>,
}

/// First observed `(len, mtime_sec, mtime_nsec, ino, sha256)` for a file hashed during a build.
/// Used by build-receipt persistence to abort saving a receipt if an input changed mid-build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TouchedFileRecord {
    pub(crate) len: u64,
    pub(crate) mtime_sec: i64,
    pub(crate) mtime_nsec: u32,
    pub(crate) ino: u64,
    pub(crate) sha256: [u8; 32],
}

/// Per-build memoized git worktree status `(branch, head_sha, sorted_dirty_paths)`.
pub(crate) type GitWorktreeStatusMemo = Option<(String, String, Vec<(String, String)>)>;

/// Per-build memoized directory listing: `(watched_dir_stamps, sorted_rel_files)`.
type DirFilesMemoEntry = (Vec<(PathBuf, i64, u32, u64)>, Vec<(String, PathBuf)>);

/// Per-build stat-validated memoized `hash_dir_headers` entry.
struct DirHeadersMemoEntry {
    watched_dirs: Vec<(PathBuf, i64, u32, u64)>,
    watched_files: Vec<(PathBuf, u64, i64, u32, u64, u64)>,
    digest: [u8; 32],
}

/// Persistent `(len, mtime_sec, mtime_nsec, ino) -> sha256` stat-hash cache stored in compact
/// binary form under `<cache_dir>/stat-hash-v1.bin`. Eliminates redundant disk reads & SHA-256
/// hashing of thousands of unchanged Swift/C/header/resource files across warm builds while
/// remaining 100% sound on any content, size, timestamp, or inode mutation.
pub struct StatHashCache {
    path: PathBuf,
    shards: [RwLock<StatShard>; STAT_CACHE_SHARDS],
    dirty: AtomicBool,
    /// Ephemeral per-build stat-validated cache of sorted recursive `(rel_under_dir, abs_path)`
    /// file listings for resource directories (e.g. `.xcassets` shared across host app +
    /// extensions). Cleared whenever a build script runs and validated against directory mtimes
    /// with the same 2-second age guard as `hash_file`.
    dir_files_memo: RwLock<HashMap<PathBuf, DirFilesMemoEntry>>,
    /// Per-build stat-validated memoized `hash_dir_headers` digests keyed by canonical directory
    /// path. Validated against watched directory & header file stat stamps on hit, and cleared on
    /// `clear_build_memos` and path invalidation.
    dir_headers_memo: RwLock<HashMap<PathBuf, DirHeadersMemoEntry>>,
    /// Ephemeral per-build cache of git worktree `(branch, head_sha, dirty_paths)` keyed by
    /// `repo_dir`. Cleared whenever a build script runs.
    git_status_memo: RwLock<HashMap<PathBuf, GitWorktreeStatusMemo>>,
    /// Set to `true` if `hash_file` ever observed a file changing size between `stat` and `read`.
    toctou_detected: AtomicBool,
}

impl StatHashCache {
    fn empty_shards() -> [RwLock<StatShard>; STAT_CACHE_SHARDS] {
        std::array::from_fn(|_| RwLock::new(StatShard::default()))
    }

    /// Ephemeral in-memory stat-hash cache (never written to disk), used by background CAS
    /// recording threads to avoid lock contention with the main build thread's cache.
    pub fn in_memory() -> Self {
        Self {
            path: PathBuf::new(),
            shards: Self::empty_shards(),
            dirty: AtomicBool::new(false),
            dir_files_memo: RwLock::new(HashMap::new()),
            dir_headers_memo: RwLock::new(HashMap::new()),
            git_status_memo: RwLock::new(HashMap::new()),
            toctou_detected: AtomicBool::new(false),
        }
    }

    /// Snapshot all currently cached file hashes into an owned in-memory `StatHashCache` so
    /// background CAS threads start warm (zero redundant disk reads / SHA-256 re-hashing of SDK
    /// headers or `.swiftmodule`s) without contending on the main build thread's lock.
    pub fn snapshot_in_memory(&self) -> Self {
        let shards = std::array::from_fn(|idx| {
            let guard = self.shards[idx].read().unwrap();
            let mut entries = HashMap::with_capacity(guard.entries.len());
            for (k, v) in &guard.entries {
                let mut cloned = *v;
                cloned.touched_in_session = false;
                entries.insert(k.clone(), cloned);
            }
            RwLock::new(StatShard {
                entries,
                touched: HashMap::new(),
            })
        });
        Self {
            path: PathBuf::new(),
            shards,
            dirty: AtomicBool::new(false),
            dir_files_memo: RwLock::new(HashMap::new()),
            dir_headers_memo: RwLock::new(HashMap::new()),
            git_status_memo: RwLock::new(HashMap::new()),
            toctou_detected: AtomicBool::new(false),
        }
    }

    /// True if any `hash_file` call during this build observed a file changing between stat & read.
    pub(crate) fn saw_mid_build_toctou(&self) -> bool {
        self.toctou_detected.load(Ordering::Relaxed)
    }

    /// Snapshot every file path and its first-observed `(stamp, sha256)` hashed during this build.
    pub(crate) fn snapshot_touched_entries(&self) -> Vec<(PathBuf, TouchedFileRecord)> {
        let mut out = Vec::new();
        for shard in &self.shards {
            if let Ok(g) = shard.read() {
                out.extend(g.touched.iter().map(|(k, v)| (k.clone(), *v)));
            }
        }
        out
    }

    /// Snapshot every file path hashed via `hash_file` during this build invocation.
    #[cfg(test)]
    pub(crate) fn snapshot_touched_paths(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for shard in &self.shards {
            if let Ok(g) = shard.read() {
                out.extend(g.touched.keys().cloned());
            }
        }
        out
    }

    /// Explicitly invalidate cached file and header-dir entries for `paths` (for example,
    /// outputs produced or mutated by a custom Run Script phase).
    pub fn invalidate_paths<I, P>(&self, paths: I)
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let mut exact_paths: Vec<PathBuf> = Vec::new();
        let mut dir_prefixes: Vec<PathBuf> = Vec::new();
        for p in paths {
            let pb = p.as_ref().to_path_buf();
            let canon = fs::canonicalize(&pb).ok();
            let is_dir = pb.is_dir() || canon.as_ref().is_some_and(|c| c.is_dir());
            if is_dir {
                dir_prefixes.push(pb.clone());
                if let Some(ref c) = canon
                    && c != &pb
                {
                    dir_prefixes.push(c.clone());
                }
            }
            exact_paths.push(pb);
            if let Some(c) = canon {
                exact_paths.push(c);
            }
        }
        if exact_paths.is_empty() {
            return;
        }
        for p in &exact_paths {
            let shard = &self.shards[shard_index_for_path(p)];
            if let Ok(mut wg) = shard.write()
                && wg.entries.remove(p).is_some()
            {
                self.dirty.store(true, Ordering::Relaxed);
            }
        }
        if !dir_prefixes.is_empty() {
            for shard in &self.shards {
                if let Ok(mut wg) = shard.write() {
                    let before = wg.entries.len();
                    wg.entries
                        .retain(|k, _| !dir_prefixes.iter().any(|pref| k.starts_with(pref)));
                    if wg.entries.len() != before {
                        self.dirty.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
        if let Ok(mut g) = self.dir_headers_memo.write() {
            g.clear();
        }
        if let Ok(mut g) = self.dir_files_memo.write() {
            g.clear();
        }
    }

    /// Invalidate a single cached file or directory path.
    pub fn invalidate_path(&self, path: &Path) {
        self.invalidate_paths(std::iter::once(path));
    }

    /// Clear ephemeral per-build directory and git-status memos (must be called whenever a build
    /// script executes or mutates the workspace). Also demotes `in_session` entries back to the
    /// 2-second mtime safety guard so undeclared same-second mutations are re-hashed.
    pub(crate) fn clear_build_memos(&self) {
        if let Ok(mut g) = self.dir_files_memo.write() {
            g.clear();
        }
        if let Ok(mut g) = self.dir_headers_memo.write() {
            g.clear();
        }
        if let Ok(mut g) = self.git_status_memo.write() {
            g.clear();
        }
        for shard in &self.shards {
            if let Ok(mut wg) = shard.write() {
                for e in wg.entries.values_mut() {
                    e.in_session = false;
                }
            }
        }
    }

    pub(crate) fn get_git_status_memo(&self, repo_dir: &Path) -> Option<GitWorktreeStatusMemo> {
        self.git_status_memo
            .read()
            .ok()
            .and_then(|g| g.get(repo_dir).cloned())
    }

    pub(crate) fn set_git_status_memo(&self, repo_dir: &Path, val: GitWorktreeStatusMemo) {
        if let Ok(mut g) = self.git_status_memo.write() {
            g.insert(repo_dir.to_path_buf(), val);
        }
    }

    /// Walk `dir` once per build (in parallel across top-level subdirectories such as `.imageset`s
    /// inside `.xcassets`), returning sorted `(rel_under_dir, abs_path)` file pairs with symlink
    /// cycle protection matching `collect_dir_files_sorted`. Memoized hits validate every watched
    /// directory's `(mtime_sec, mtime_nsec, ino)` with a 2-second age guard so same-second
    /// directory mutations are always observed immediately.
    pub(crate) fn get_or_collect_dir_files(&self, dir: &Path) -> Result<Vec<(String, PathBuf)>> {
        use rayon::prelude::*;
        use std::collections::BTreeSet;
        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let cutoff = now_sec.saturating_sub(2);
        let stat_dir = |d: &Path| -> Option<(i64, u32, u64)> {
            let meta = fs::metadata(d).ok()?;
            if !meta.is_dir() {
                return None;
            }
            let (_, ms, mns, ino, _) = extract_stat_stamp(&meta);
            Some((ms, mns, ino))
        };
        if let Ok(g) = self.dir_files_memo.read()
            && let Some((watched, files)) = g.get(dir)
        {
            let fresh = !watched.is_empty()
                && watched.par_iter().all(|(wd, ms, mns, ino)| {
                    stat_dir(wd).is_some_and(|(cms, cmns, cino)| {
                        cms < cutoff && cms == *ms && cmns == *mns && cino == *ino
                    })
                });
            if fresh {
                return Ok(files.clone());
            }
        }
        const MAX_DEPTH: usize = 64;
        fn walk_sub(
            d: &Path,
            rel_prefix: &str,
            depth: usize,
            ancestors: &mut BTreeSet<PathBuf>,
            out: &mut Vec<(String, PathBuf)>,
            watched: &mut Vec<(PathBuf, i64, u32, u64)>,
        ) {
            if depth >= MAX_DEPTH || !d.is_dir() {
                return;
            }
            if let Ok(meta) = fs::metadata(d) {
                let (_, ms, mns, ino, _) = extract_stat_stamp(&meta);
                watched.push((d.to_path_buf(), ms, mns, ino));
            }
            let Ok(rd) = fs::read_dir(d) else {
                return;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if name == ".DS_Store"
                    || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(name)
                {
                    continue;
                }
                let rel = if rel_prefix.is_empty() {
                    name.to_string()
                } else {
                    format!("{rel_prefix}/{name}")
                };
                let Ok(sym_meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                let ft = sym_meta.file_type();
                if ft.is_symlink() {
                    let Ok(tmeta) = fs::metadata(&p) else {
                        continue;
                    };
                    if tmeta.is_dir() {
                        if let Ok(canon) = fs::canonicalize(&p)
                            && ancestors.insert(canon.clone())
                        {
                            walk_sub(&p, &rel, depth + 1, ancestors, out, watched);
                            ancestors.remove(&canon);
                        }
                    } else if tmeta.is_file() {
                        out.push((rel, p));
                    }
                } else if ft.is_dir() {
                    let inserted = fs::canonicalize(&p)
                        .ok()
                        .filter(|c| ancestors.insert(c.clone()));
                    walk_sub(&p, &rel, depth + 1, ancestors, out, watched);
                    if let Some(c) = inserted {
                        ancestors.remove(&c);
                    }
                } else if ft.is_file() {
                    out.push((rel, p));
                }
            }
        }
        let mut files: Vec<(String, PathBuf)> = Vec::new();
        let mut watched_dirs: Vec<(PathBuf, i64, u32, u64)> = Vec::new();
        if dir.is_dir() {
            if let Some((ms, mns, ino)) = stat_dir(dir) {
                watched_dirs.push((dir.to_path_buf(), ms, mns, ino));
            }
            let root_canon = fs::canonicalize(dir).ok();
            let mut top_entries: Vec<(String, PathBuf)> = Vec::new();
            for ent in fs::read_dir(dir)
                .with_context(|| format!("reading dir {}", dir.display()))?
                .flatten()
            {
                let p = ent.path();
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if name == ".DS_Store"
                    || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(name)
                {
                    continue;
                }
                top_entries.push((name.to_string(), p));
            }
            let chunks: Vec<_> = top_entries
                .par_iter()
                .map(|(name, p)| {
                    let mut local = Vec::new();
                    let mut local_w = Vec::new();
                    let mut ancestors = BTreeSet::new();
                    if let Some(ref rc) = root_canon {
                        ancestors.insert(rc.clone());
                    }
                    let Ok(sym_meta) = fs::symlink_metadata(p) else {
                        return (local, local_w);
                    };
                    let ft = sym_meta.file_type();
                    if ft.is_symlink() {
                        let Ok(tmeta) = fs::metadata(p) else {
                            return (local, local_w);
                        };
                        if tmeta.is_dir() {
                            if let Ok(canon) = fs::canonicalize(p)
                                && ancestors.insert(canon)
                            {
                                walk_sub(p, name, 1, &mut ancestors, &mut local, &mut local_w);
                            }
                        } else if tmeta.is_file() {
                            local.push((name.clone(), p.clone()));
                        }
                    } else if ft.is_dir() {
                        if let Ok(canon) = fs::canonicalize(p) {
                            ancestors.insert(canon);
                        }
                        walk_sub(p, name, 1, &mut ancestors, &mut local, &mut local_w);
                    } else if ft.is_file() {
                        local.push((name.clone(), p.clone()));
                    }
                    (local, local_w)
                })
                .collect();
            for (c, w) in chunks {
                files.extend(c);
                watched_dirs.extend(w);
            }
            files.sort_by(|a, b| a.0.cmp(&b.0));
        }
        if !watched_dirs.is_empty()
            && let Ok(mut g) = self.dir_files_memo.write()
        {
            g.insert(dir.to_path_buf(), (watched_dirs, files.clone()));
        }
        Ok(files)
    }

    pub fn load(cache_dir: &Path) -> Self {
        let path = cache_dir.join("stat-hash-v1.bin");
        let mut shard_maps: [StatShard; STAT_CACHE_SHARDS] =
            std::array::from_fn(|_| StatShard::default());
        if let Ok(bytes) = fs::read(&path) {
            let (version, keep_appintents, header_len) =
                if bytes.len() >= 13 && &bytes[0..8] == STAT_HASH_MAGIC_V3 {
                    let det_ver = bytes[8];
                    (3u8, det_ver == APPINTENTS_DETECTOR_VERSION, 13usize)
                } else if bytes.len() >= 12 && &bytes[0..8] == STAT_HASH_MAGIC_V2 {
                    (2u8, false, 12usize)
                } else if bytes.len() >= 12 && &bytes[0..8] == STAT_HASH_MAGIC_V1 {
                    (1u8, false, 12usize)
                } else {
                    (0u8, false, 0usize)
                };
            if version != 0 {
                let count_off = header_len - 4;
                let count =
                    u32::from_le_bytes(bytes[count_off..header_len].try_into().unwrap()) as usize;
                let per_shard_hint = (count.min(200_000) / STAT_CACHE_SHARDS).max(16);
                for s in &mut shard_maps {
                    s.entries.reserve(per_shard_hint);
                }
                let rec_tail = if version >= 2 { 61usize } else { 60usize };
                let mut pos = header_len;
                for _ in 0..count {
                    let Some(len_end) = pos.checked_add(4) else {
                        break;
                    };
                    if len_end > bytes.len() {
                        break;
                    }
                    let plen = u32::from_le_bytes(bytes[pos..len_end].try_into().unwrap()) as usize;
                    pos = len_end;
                    let Some(path_end) = pos.checked_add(plen) else {
                        break;
                    };
                    let Some(rec_end) = path_end.checked_add(rec_tail) else {
                        break;
                    };
                    if rec_end > bytes.len() {
                        break;
                    }
                    let pbytes = &bytes[pos..path_end];
                    pos = path_end;
                    let len = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                    let mtime_sec =
                        i64::from_le_bytes(bytes[pos + 8..pos + 16].try_into().unwrap());
                    let mtime_nsec =
                        u32::from_le_bytes(bytes[pos + 16..pos + 20].try_into().unwrap());
                    let ino = u64::from_le_bytes(bytes[pos + 20..pos + 28].try_into().unwrap());
                    let mut sha256 = [0u8; 32];
                    sha256.copy_from_slice(&bytes[pos + 28..pos + 60]);
                    let appintents = if keep_appintents { bytes[pos + 60] } else { 0 };
                    pos = rec_end;
                    if let Ok(pstr) = std::str::from_utf8(pbytes) {
                        let pb = PathBuf::from(pstr);
                        let sidx = shard_index_for_path(&pb);
                        shard_maps[sidx].entries.insert(
                            pb,
                            StatHashEntry {
                                len,
                                mtime_sec,
                                mtime_nsec,
                                ino,
                                dev: 0,
                                sha256,
                                appintents,
                                testing_imports: 0,
                                in_session: false,
                                touched_in_session: false,
                            },
                        );
                    }
                }
            }
        }
        let shards = shard_maps.map(RwLock::new);
        Self {
            path,
            shards,
            dirty: AtomicBool::new(false),
            dir_files_memo: RwLock::new(HashMap::new()),
            dir_headers_memo: RwLock::new(HashMap::new()),
            git_status_memo: RwLock::new(HashMap::new()),
            toctou_detected: AtomicBool::new(false),
        }
    }

    pub fn hash_file(&self, path: &Path) -> Result<(u64, [u8; 32])> {
        let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
        let (len, mtime_sec, mtime_nsec, ino, dev) = extract_stat_stamp(&meta);
        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        // Disk-loaded entries keep the 2-second mtime guard against external same-second edits
        // between builds; entries computed during the current immutable build pass (`in_session`)
        // match unconditionally on `(len, mtime_sec, mtime_nsec, ino, dev)`.
        let mtime_aged = mtime_sec < now_sec.saturating_sub(2);
        let shard = &self.shards[shard_index_for_path(path)];
        {
            let guard = shard.read().unwrap();
            if let Some(e) = guard.entries.get(path) {
                let matched = if e.in_session {
                    e.len == len
                        && e.mtime_sec == mtime_sec
                        && e.mtime_nsec == mtime_nsec
                        && e.ino == ino
                        && e.dev == dev
                } else {
                    mtime_aged
                        && e.len == len
                        && e.mtime_sec == mtime_sec
                        && e.mtime_nsec == mtime_nsec
                        && e.ino == ino
                };
                if matched {
                    let sha256 = e.sha256;
                    if e.touched_in_session {
                        return Ok((len, sha256));
                    }
                    drop(guard);
                    let mut wg = shard.write().unwrap();
                    wg.touched
                        .entry(path.to_path_buf())
                        .or_insert(TouchedFileRecord {
                            len,
                            mtime_sec,
                            mtime_nsec,
                            ino,
                            sha256,
                        });
                    if let Some(entry) = wg.entries.get_mut(path) {
                        entry.touched_in_session = true;
                        if !entry.in_session {
                            entry.dev = dev;
                        }
                    }
                    return Ok((len, sha256));
                }
            }
        }
        let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Ok(self.record_hashed_bytes(path, (len, mtime_sec, mtime_nsec, ino, dev), &bytes))
    }

    /// Record a file already read from `meta`'s open descriptor into both `entries` and `touched`
    /// without re-reading disk. Marks `toctou_detected` if `bytes.len() as u64 != meta.len()`.
    pub(crate) fn record_verified_file(
        &self,
        path: &Path,
        meta: &fs::Metadata,
        bytes: &[u8],
    ) -> [u8; 32] {
        let stamp = extract_stat_stamp(meta);
        self.record_hashed_bytes(path, stamp, bytes).1
    }

    fn record_hashed_bytes(
        &self,
        path: &Path,
        (len, mtime_sec, mtime_nsec, ino, dev): (u64, i64, u32, u64, u64),
        bytes: &[u8],
    ) -> (u64, [u8; 32]) {
        let sha256: [u8; 32] = Sha256::digest(bytes).into();
        let actual_len = bytes.len() as u64;
        if actual_len == len {
            let rec = TouchedFileRecord {
                len,
                mtime_sec,
                mtime_nsec,
                ino,
                sha256,
            };
            let shard = &self.shards[shard_index_for_path(path)];
            let mut wg = shard.write().unwrap();
            wg.touched.entry(path.to_path_buf()).or_insert(rec);
            let (prev_ai, prev_ti) = wg
                .entries
                .get(path)
                .filter(|e| e.sha256 == sha256)
                .map(|e| (e.appintents, e.testing_imports))
                .unwrap_or((0, 0));
            wg.entries.insert(
                path.to_path_buf(),
                StatHashEntry {
                    len,
                    mtime_sec,
                    mtime_nsec,
                    ino,
                    dev,
                    sha256,
                    appintents: prev_ai,
                    testing_imports: prev_ti,
                    in_session: true,
                    touched_in_session: true,
                },
            );
            self.dirty.store(true, Ordering::Relaxed);
        } else {
            self.toctou_detected.store(true, Ordering::Relaxed);
        }
        (actual_len, sha256)
    }

    /// Stat-validated AppIntents import/conformance check backed by `StatHashCache`.
    /// Eliminates redundant disk reads of thousands of unchanged `.swift` files on warm/incremental
    /// builds while honoring the same 2-second mtime guard for disk entries and in-session caching.
    pub fn file_uses_appintents<F: FnOnce(&[u8]) -> bool>(&self, path: &Path, detector: F) -> bool {
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        let (len, mtime_sec, mtime_nsec, ino, dev) = extract_stat_stamp(&meta);
        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let mtime_aged = mtime_sec < now_sec.saturating_sub(2);
        let shard = &self.shards[shard_index_for_path(path)];
        {
            let guard = shard.read().unwrap();
            if let Some(e) = guard.entries.get(path) {
                let matched = e.appintents != 0
                    && if e.in_session {
                        e.len == len
                            && e.mtime_sec == mtime_sec
                            && e.mtime_nsec == mtime_nsec
                            && e.ino == ino
                            && e.dev == dev
                    } else {
                        mtime_aged
                            && e.len == len
                            && e.mtime_sec == mtime_sec
                            && e.mtime_nsec == mtime_nsec
                            && e.ino == ino
                    };
                if matched {
                    let uses = e.appintents == 2;
                    let sha256 = e.sha256;
                    if e.touched_in_session {
                        return uses;
                    }
                    drop(guard);
                    let mut wg = shard.write().unwrap();
                    wg.touched
                        .entry(path.to_path_buf())
                        .or_insert(TouchedFileRecord {
                            len,
                            mtime_sec,
                            mtime_nsec,
                            ino,
                            sha256,
                        });
                    if let Some(entry) = wg.entries.get_mut(path) {
                        entry.touched_in_session = true;
                        if !entry.in_session {
                            entry.dev = dev;
                        }
                    }
                    return uses;
                }
            }
        }
        let Ok(bytes) = fs::read(path) else {
            return false;
        };
        let uses = detector(&bytes);
        let actual_len = bytes.len() as u64;
        if actual_len == len {
            let sha256: [u8; 32] = Sha256::digest(&bytes).into();
            let rec = TouchedFileRecord {
                len,
                mtime_sec,
                mtime_nsec,
                ino,
                sha256,
            };
            let mut wg = shard.write().unwrap();
            wg.touched.entry(path.to_path_buf()).or_insert(rec);
            let prev_ti = wg
                .entries
                .get(path)
                .filter(|e| e.sha256 == sha256)
                .map(|e| e.testing_imports)
                .unwrap_or(0);
            wg.entries.insert(
                path.to_path_buf(),
                StatHashEntry {
                    len,
                    mtime_sec,
                    mtime_nsec,
                    ino,
                    dev,
                    sha256,
                    appintents: if uses { 2 } else { 1 },
                    testing_imports: prev_ti,
                    in_session: true,
                    touched_in_session: true,
                },
            );
            self.dirty.store(true, Ordering::Relaxed);
        } else {
            self.toctou_detected.store(true, Ordering::Relaxed);
        }
        uses
    }

    /// Sharded stat-validated check for whether a source file imports `Testing` / `XCTest`.
    /// On miss, hashes the file in the same single `fs::read` so subsequent `hash_file` calls
    /// hit the in-session cache with zero redundant disk reads.
    pub fn file_imports_testing<F: FnOnce(&[u8]) -> bool>(&self, path: &Path, detector: F) -> bool {
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        let (len, mtime_sec, mtime_nsec, ino, dev) = extract_stat_stamp(&meta);
        let shard = &self.shards[shard_index_for_path(path)];
        {
            let guard = shard.read().unwrap();
            if let Some(e) = guard.entries.get(path)
                && e.in_session
                && e.testing_imports != 0
                && e.len == len
                && e.mtime_sec == mtime_sec
                && e.mtime_nsec == mtime_nsec
                && e.ino == ino
                && e.dev == dev
            {
                let uses = e.testing_imports == 2;
                let sha256 = e.sha256;
                if e.touched_in_session {
                    return uses;
                }
                drop(guard);
                let mut wg = shard.write().unwrap();
                wg.touched
                    .entry(path.to_path_buf())
                    .or_insert(TouchedFileRecord {
                        len,
                        mtime_sec,
                        mtime_nsec,
                        ino,
                        sha256,
                    });
                if let Some(entry) = wg.entries.get_mut(path) {
                    entry.touched_in_session = true;
                }
                return uses;
            }
        }
        let Ok(bytes) = fs::read(path) else {
            return false;
        };
        let uses = detector(&bytes);
        let actual_len = bytes.len() as u64;
        if actual_len == len {
            let sha256: [u8; 32] = Sha256::digest(&bytes).into();
            let rec = TouchedFileRecord {
                len,
                mtime_sec,
                mtime_nsec,
                ino,
                sha256,
            };
            let mut wg = shard.write().unwrap();
            wg.touched.entry(path.to_path_buf()).or_insert(rec);
            let prev_ai = wg
                .entries
                .get(path)
                .filter(|e| e.sha256 == sha256)
                .map(|e| e.appintents)
                .unwrap_or(0);
            wg.entries.insert(
                path.to_path_buf(),
                StatHashEntry {
                    len,
                    mtime_sec,
                    mtime_nsec,
                    ino,
                    dev,
                    sha256,
                    appintents: prev_ai,
                    testing_imports: if uses { 2 } else { 1 },
                    in_session: true,
                    touched_in_session: true,
                },
            );
            self.dirty.store(true, Ordering::Relaxed);
        } else {
            self.toctou_detected.store(true, Ordering::Relaxed);
        }
        uses
    }

    /// Return all cached file paths that sit beneath any of `roots` (used to include transitive
    /// `.d` headers and all build-touched inputs in top-level build receipts).
    pub fn snapshot_paths_under(&self, roots: &[PathBuf]) -> Vec<PathBuf> {
        if roots.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for shard in &self.shards {
            let guard = shard.read().unwrap();
            out.extend(
                guard
                    .entries
                    .keys()
                    .filter(|p| roots.iter().any(|r| p.starts_with(r)))
                    .cloned(),
            );
        }
        out
    }

    /// Hash `len_le || sha256(bytes)` matching `compute_link_cache_key`'s exact file digest!
    /// Memoized per build keyed by canonical directory path, validated against watched directory
    /// and header file stat stamps on hit (eliminating `read_dir`, sorting, file reads, and
    /// SHA-256 on repeat calls while remaining sound on unannounced edits), and cleared on
    /// `clear_build_memos` and `invalidate_paths`.
    pub fn hash_dir_headers(&self, dir: &Path) -> [u8; 32] {
        use rayon::prelude::*;
        let canon_key = fs::canonicalize(dir).ok().filter(|p| p.is_dir());
        if let Some(ref key) = canon_key
            && let Ok(g) = self.dir_headers_memo.read()
            && let Some(entry) = g.get(key)
        {
            let dirs_ok = !entry.watched_dirs.is_empty()
                && entry.watched_dirs.iter().all(|(d, ms, mns, ino)| {
                    fs::metadata(d).ok().is_some_and(|m| {
                        if !m.is_dir() {
                            return false;
                        }
                        let (_, cms, cmns, cino, _) = extract_stat_stamp(&m);
                        cms == *ms && cmns == *mns && cino == *ino
                    })
                });
            if dirs_ok {
                let files_ok = if entry.watched_files.len() >= 64 {
                    entry
                        .watched_files
                        .par_iter()
                        .all(|(p, len, ms, mns, ino, dev)| {
                            fs::metadata(p).ok().is_some_and(|m| {
                                extract_stat_stamp(&m) == (*len, *ms, *mns, *ino, *dev)
                            })
                        })
                } else {
                    entry
                        .watched_files
                        .iter()
                        .all(|(p, len, ms, mns, ino, dev)| {
                            fs::metadata(p).ok().is_some_and(|m| {
                                extract_stat_stamp(&m) == (*len, *ms, *mns, *ino, *dev)
                            })
                        })
                };
                if files_ok {
                    return entry.digest;
                }
            }
        }
        let mut entries: Vec<(String, PathBuf)> = Vec::new();
        let mut watched_dirs: Vec<(PathBuf, i64, u32, u64)> = Vec::new();
        collect_header_files_for_hash(dir, dir, &mut entries, &mut watched_dirs);
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut watched_files: Vec<(PathBuf, u64, i64, u32, u64, u64)> =
            Vec::with_capacity(entries.len());
        let mut all_tracked = true;
        let mut h = Sha256::new();
        for (rel, p) in entries {
            h.update(rel.as_bytes());
            h.update(b"\0");
            if let Ok(meta) = fs::metadata(&p) {
                let (slen, ms, mns, ino, dev) = extract_stat_stamp(&meta);
                if let Ok((len, d)) = self.hash_file(&p) {
                    h.update(len.to_le_bytes());
                    h.update(d);
                    if len == slen {
                        watched_files.push((p, len, ms, mns, ino, dev));
                    } else {
                        all_tracked = false;
                    }
                } else {
                    all_tracked = false;
                }
            } else {
                all_tracked = false;
                if let Ok((len, d)) = self.hash_file(&p) {
                    h.update(len.to_le_bytes());
                    h.update(d);
                }
            }
        }
        let digest: [u8; 32] = h.finalize().into();
        if all_tracked
            && let Some(key) = canon_key
            && !watched_dirs.is_empty()
            && let Ok(mut g) = self.dir_headers_memo.write()
        {
            g.insert(
                key,
                DirHeadersMemoEntry {
                    watched_dirs,
                    watched_files,
                    digest,
                },
            );
        }
        digest
    }

    pub fn save_if_dirty(&self) {
        if self.path.as_os_str().is_empty() || !self.dirty.swap(false, Ordering::AcqRel) {
            return;
        }
        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let age_cutoff = now_sec.saturating_sub(2);
        let mut valid_entries: Vec<(String, StatHashEntry)> = Vec::new();
        for shard in &self.shards {
            let guard = shard.read().unwrap();
            for (p, e) in &guard.entries {
                // Only persist entries whose mtime is aged past the 2-second safety window.
                if e.mtime_sec < age_cutoff
                    && let Some(s) = p.to_str()
                {
                    valid_entries.push((s.to_string(), *e));
                }
            }
        }
        let mut buf = Vec::with_capacity(13 + valid_entries.len() * 141);
        buf.extend_from_slice(STAT_HASH_MAGIC_V3);
        buf.push(APPINTENTS_DETECTOR_VERSION);
        buf.extend_from_slice(&(valid_entries.len() as u32).to_le_bytes());
        for (pstr, e) in &valid_entries {
            let pb = pstr.as_bytes();
            buf.extend_from_slice(&(pb.len() as u32).to_le_bytes());
            buf.extend_from_slice(pb);
            buf.extend_from_slice(&e.len.to_le_bytes());
            buf.extend_from_slice(&e.mtime_sec.to_le_bytes());
            buf.extend_from_slice(&e.mtime_nsec.to_le_bytes());
            buf.extend_from_slice(&e.ino.to_le_bytes());
            buf.extend_from_slice(&e.sha256);
            buf.push(e.appintents);
        }
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = unique_cache_tmp_path(
            self.path.parent().unwrap_or_else(|| Path::new(".")),
            "stat-hash",
            "bin",
        );
        if fs::write(&tmp, &buf).is_ok() && fs::rename(&tmp, &self.path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }

    #[cfg(test)]
    fn entry_count(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.read().unwrap().entries.len())
            .sum()
    }

    #[cfg(test)]
    fn all_entries_appintents_zero(&self) -> bool {
        self.shards.iter().all(|s| {
            s.read()
                .unwrap()
                .entries
                .values()
                .all(|e| e.appintents == 0)
        })
    }
}

#[cfg(test)]
mod stat_hash_v2_tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn backdate_mtime(p: &Path, secs_ago: u64) {
        let ts = SystemTime::now()
            .checked_sub(Duration::from_secs(secs_ago))
            .unwrap();
        let f = fs::OpenOptions::new().write(true).open(p).unwrap();
        f.set_modified(ts).unwrap();
    }

    #[test]
    fn stat_hash_cache_v2_persists_appintents_and_invalidates_on_edit() {
        let td = tempfile::tempdir().unwrap();
        let cache_dir = td.path().join("cache");
        fs::create_dir_all(&cache_dir).unwrap();
        let a = td.path().join("A.swift");
        let b = td.path().join("B.swift");
        fs::write(&a, "import Foundation\nstruct Plain {}\n").unwrap();
        fs::write(&b, "import AppIntents\nstruct MyIntent: AppIntent {}\n").unwrap();
        backdate_mtime(&a, 10);
        backdate_mtime(&b, 10);

        let detector = |bytes: &[u8]| {
            std::str::from_utf8(bytes)
                .map(|s| s.contains("AppIntents"))
                .unwrap_or(false)
        };

        let sc1 = StatHashCache::load(&cache_dir);
        assert!(!sc1.file_uses_appintents(&a, detector));
        assert!(sc1.file_uses_appintents(&b, detector));
        sc1.hash_file(&a).unwrap();
        assert!(sc1.snapshot_touched_paths().contains(&a));
        sc1.save_if_dirty();

        let raw = fs::read(cache_dir.join("stat-hash-v1.bin")).unwrap();
        assert!(raw.starts_with(STAT_HASH_MAGIC_V3));
        assert_eq!(raw[8], APPINTENTS_DETECTOR_VERSION);

        let sc2 = StatHashCache::load(&cache_dir);
        assert_eq!(sc2.entry_count(), 2);
        assert!(sc2.file_uses_appintents(&b, detector));
        // Overwrite A.swift in the same second with AppIntents -> must invalidate immediately!
        fs::write(&a, "import AppIntents\nstruct NowIntent {}\n").unwrap();
        assert!(sc2.file_uses_appintents(&a, detector));

        // Mismatched detector version must reset appintents flags to 0 while keeping SHA-256.
        let mut stale_det = raw.clone();
        stale_det[8] = APPINTENTS_DETECTOR_VERSION.wrapping_add(1);
        fs::write(cache_dir.join("stat-hash-v1.bin"), &stale_det).unwrap();
        let sc3 = StatHashCache::load(&cache_dir);
        assert_eq!(sc3.entry_count(), 2);
        assert!(sc3.all_entries_appintents_zero());

        // Corrupt entry with `plen = u32::MAX` must bail safely without integer overflow.
        let mut corrupt = Vec::new();
        corrupt.extend_from_slice(STAT_HASH_MAGIC_V3);
        corrupt.push(APPINTENTS_DETECTOR_VERSION);
        corrupt.extend_from_slice(&1u32.to_le_bytes());
        corrupt.extend_from_slice(&u32::MAX.to_le_bytes());
        fs::write(cache_dir.join("stat-hash-v1.bin"), &corrupt).unwrap();
        let sc4 = StatHashCache::load(&cache_dir);
        assert_eq!(sc4.entry_count(), 0);
    }
}

fn extract_stat_stamp(meta: &fs::Metadata) -> (u64, i64, u32, u64, u64) {
    let len = meta.len();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (
            len,
            meta.mtime(),
            meta.mtime_nsec() as u32,
            meta.ino(),
            meta.dev(),
        )
    }
    #[cfg(not(unix))]
    {
        let (sec, nsec) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
            .unwrap_or((0, 0));
        (len, sec, nsec, 0, 0)
    }
}

fn collect_header_files_for_hash(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, PathBuf)>,
    watched_dirs: &mut Vec<(PathBuf, i64, u32, u64)>,
) {
    if let Ok(meta) = fs::metadata(cur) {
        let (_, ms, mns, ino, _) = extract_stat_stamp(&meta);
        watched_dirs.push((cur.to_path_buf(), ms, mns, ino));
    }
    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(fname) {
            continue;
        }
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_dir() {
            collect_header_files_for_hash(root, &p, out, watched_dirs);
        } else if sm.file_type().is_file()
            || (sm.file_type().is_symlink() && fs::metadata(&p).is_ok_and(|m| m.is_file()))
        {
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(
                ext.as_str(),
                "h" | "hh" | "hpp" | "hxx" | "inc" | "def" | "modulemap"
            ) || fname == "module.modulemap"
            {
                let rel = display_rel(&p, root);
                out.push((rel, p));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpmTargetType {
    Regular,
    Executable,
    System,
    Binary,
    Macro,
    Plugin,
    Test,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpmResourceRule {
    Process(PathBuf),
    Copy(PathBuf),
}

#[derive(Debug, Clone)]
pub struct ResolvedSpmTarget {
    pub key: String,
    pub package_identity: String,
    pub package_name: String,
    pub package_root: PathBuf,
    pub name: String,
    pub module_name: String,
    pub target_type: SpmTargetType,
    pub target_dir: PathBuf,
    pub public_headers_dir: Option<PathBuf>,
    pub sources: Vec<PbxSourceFile>,
    pub resources: Vec<PbxResourceItem>,
    pub copy_resources: Vec<PathBuf>,
    pub core_data_models: Vec<PathBuf>,
    pub core_data_mapping_models: Vec<PathBuf>,
    pub dependency_keys: Vec<String>,
    /// `dependency_keys` differs from what a host macOS debug build of this target depends on: a
    /// dependency's condition holds on macOS debug but not for this graph's platform and
    /// configuration (missing here), or the other way round (here but not on the host), or the
    /// graph could not resolve it (unknown product or target name). Host macro builds read this,
    /// since their dependency closure is not this graph's.
    pub has_unrepresented_host_deps: bool,
    pub plugin_usages: Vec<(String, Option<String>)>,
    pub swift_language_mode: String,
    pub deployment_target: Option<String>,
    pub package_access: bool,
    pub swift_flags: Vec<String>,
    pub c_flags: Vec<String>,
    pub cxx_flags: Vec<String>,
    pub c_language_standard: Option<String>,
    pub cxx_language_standard: Option<String>,
    pub linker_frameworks: Vec<String>,
    pub linker_libraries: Vec<String>,
    pub binary_xcframework_path: Option<PathBuf>,
    pub system_modulemap_path: Option<PathBuf>,
    pub header_search_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct SpmPackageEntry {
    pub identity: String,
    pub name: String,
    pub root_dir: PathBuf,
    pub default_localization: String,
    pub products: BTreeMap<String, Vec<String>>,
    pub targets: Vec<String>,
}

/// Validate that a SwiftPM product or framework identifier is a strict single normal path
/// component (non-empty, not `.`/`..`, and free of path separators or NUL bytes).
pub(crate) fn validate_single_path_component(name: &str, label: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        anyhow::bail!("invalid {label} '{name}': must be a single normal path component");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpmProductKind {
    Automatic,
    Static,
    Dynamic,
}

#[derive(Debug, Clone)]
pub struct SpmScopedProduct {
    pub package_identity: String,
    pub name: String,
    pub kind: SpmProductKind,
    pub target_keys: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct FullSpmGraph {
    pub packages: BTreeMap<String, SpmPackageEntry>,
    /// `(pkg_identity_or_name_lower, product_name)` -> resolved product (kind + member target keys)
    pub scoped_products: BTreeMap<(String, String), SpmScopedProduct>,
    /// `product_name` -> target keys (fallback when package identity isn't specified, including
    /// direct target-name lookups)
    pub products_by_name: BTreeMap<String, Vec<String>>,
    /// `pkg_identity::target_name` -> resolved target
    pub targets: BTreeMap<String, ResolvedSpmTarget>,
    /// `pkg_identity` -> checkout root dir
    pub checkouts_by_identity: BTreeMap<String, PathBuf>,
    /// `(pkg_identity_lower, target_name_lower)` -> `.xcframework` path in `artifacts/`
    pub artifacts_by_key: BTreeMap<(String, String), PathBuf>,
    /// `(pkg_identity_lower, target_name_lower)` -> `.artifactbundle` path in `artifacts/`
    /// (SE-0305 host CLI tools consumed by SwiftPM plugins).
    pub artifact_bundles_by_key: BTreeMap<(String, String), PathBuf>,
    /// Compile-only implicit sibling edges inferred in Xcode project builds
    /// (`target_key -> [sibling_target_key]`). Never merged into `ResolvedSpmTarget.dependency_keys`,
    /// keeping linking (`resolve_direct_spm_artifacts`, `-force_load`), `BuiltDirectSpmTarget`
    /// link-flag/XCFramework propagation, and resource-bundle embedding strictly on declared
    /// `Package.swift` dependencies.
    pub implicit_compile_deps: BTreeMap<String, Vec<String>>,
    /// Per-target product dependencies that resolve to explicit `type: .dynamic` library products:
    /// `target_key -> [(pkg_identity_lower, product_name)]`.
    pub target_dynamic_product_deps: BTreeMap<String, Vec<(String, String)>>,
    /// Target keys whose manifest declared a non-empty `resources: [...]` array (even when every
    /// declared entry is a `.docc` catalog skipped at runtime), matching SwiftPM/Xcode emitting an
    /// empty `<Package>_<Target>.bundle`.
    pub targets_with_declared_resources: std::collections::BTreeSet<String>,
}

impl FullSpmGraph {
    /// Resolve a SwiftPM product (including its `SpmProductKind` and canonical package identity).
    pub fn resolve_product(
        &self,
        product_name: &str,
        package_identity: Option<&str>,
    ) -> Option<&SpmScopedProduct> {
        if let Some(id) = package_identity.filter(|s| !s.is_empty()) {
            let low = id.to_ascii_lowercase();
            if let Some(p) = self.scoped_products.get(&(low, product_name.to_string())) {
                return Some(p);
            }
        }
        self.scoped_products
            .iter()
            .find(|((pk, pn), p)| pn == product_name && pk == &p.package_identity)
            .or_else(|| {
                self.scoped_products
                    .iter()
                    .find(|((_, pn), _)| pn == product_name)
            })
            .map(|(_, p)| p)
    }

    pub fn resolve_product_targets(
        &self,
        product_name: &str,
        package_identity: Option<&str>,
    ) -> Option<&[String]> {
        if let Some(id) = package_identity.filter(|s| !s.is_empty()) {
            let low = id.to_ascii_lowercase();
            if let Some(p) = self.scoped_products.get(&(low, product_name.to_string())) {
                return Some(p.target_keys.as_slice());
            }
        }
        self.products_by_name.get(product_name).map(Vec::as_slice)
    }

    pub fn artifact_bundle_path(
        &self,
        pkg_ident: &str,
        pkg_name_ident: Option<&str>,
        target_name: &str,
    ) -> Option<&Path> {
        let low = target_name.to_ascii_lowercase();
        if let Some(p) = self
            .artifact_bundles_by_key
            .get(&(pkg_ident.to_ascii_lowercase(), low.clone()))
        {
            return Some(p.as_path());
        }
        if let Some(pni) = pkg_name_ident
            && let Some(p) = self
                .artifact_bundles_by_key
                .get(&(pni.to_ascii_lowercase(), low.clone()))
        {
            return Some(p.as_path());
        }
        self.artifact_bundles_by_key
            .get(&(String::new(), low))
            .map(PathBuf::as_path)
    }

    pub fn implicit_compile_dep_keys(&self, target_key: &str) -> &[String] {
        self.implicit_compile_deps
            .get(target_key)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn compile_dep_keys<'a>(&'a self, target_key: &str) -> impl Iterator<Item = &'a str> {
        let declared = self
            .targets
            .get(target_key)
            .map(|t| t.dependency_keys.as_slice())
            .unwrap_or(&[]);
        let implicit = self.implicit_compile_dep_keys(target_key);
        declared.iter().chain(implicit.iter()).map(String::as_str)
    }

    pub fn has_compile_deps(&self, target_key: &str) -> bool {
        self.compile_dep_keys(target_key).next().is_some()
    }
}
