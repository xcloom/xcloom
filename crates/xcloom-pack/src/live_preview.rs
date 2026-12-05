//! Live device preview and hot-reload session orchestrator for `xcloom preview --live`.
//!
//! Combines deterministic symlink-safe source tree watching (debounced via an injected monotonic
//! clock), backend compile/sign/push orchestration with last-known-good preservation, and concise
//! terminal banner, sticky status line, and NDJSON receipt formatters.

use anyhow::{bail, Context, Result};
use notify::{Event, EventKind, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default Apple source extensions watched by [`SourceTreeWatcher`].
pub const DEFAULT_LIVE_WATCH_EXTENSIONS: &[&str] = &[
    ".swift",
    ".m",
    ".mm",
    ".h",
    ".c",
    ".metal",
    ".xcstrings",
    ".storyboard",
    ".xib",
];

/// Directory names skipped during recursive source watching.
pub const DEFAULT_LIVE_IGNORED_DIRS: &[&str] = &[
    ".git",
    "DerivedData",
    ".build",
    "Pods",
    "Carthage",
    "node_modules",
    "target",
    ".xcloom",
];

/// Default quiet debounce window before dispatching a hot-reload batch.
pub const DEFAULT_LIVE_DEBOUNCE_MS: u64 = 120;
/// Default consecutive failure threshold before marking the live preview session degraded.
pub const DEFAULT_MAX_CONSECUTIVE_FAILURES: usize = 5;

const MAX_WATCH_DEPTH: usize = 64;
const HASH_READ_CHUNK_BYTES: usize = 32 * 1024;
/// Watched source files up to 2 MiB are always content-hashed on each poll so same-length edits
/// within a coarse Linux/ext4/overlayfs filesystem mtime tick are never missed.
const MAX_ALWAYS_HASH_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// For files larger than [`MAX_ALWAYS_HASH_FILE_BYTES`], still rehash when `mtime` is within this
/// racy-timestamp window of wall-clock `now`.
const RACY_MTIME_WINDOW_NANOS: u128 = 2_000_000_000;

// ---------------------------------------------------------------------------
// 1. Deterministic Recursive Source Tree Watcher
// ---------------------------------------------------------------------------

/// Kind of file change observed by [`SourceTreeWatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChangeKind {
    Created,
    Modified,
    Deleted,
}

/// Single changed source file included in a debounced [`ChangedFilesBatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedFileEntry {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub kind: FileChangeKind,
}

impl ChangedFileEntry {
    /// Returns `true` when this entry is a `.swift` source file (case-insensitive).
    pub fn is_swift(&self) -> bool {
        self.abs_path
            .extension()
            .or_else(|| Path::new(&self.rel_path).extension())
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
    }
}

/// Debounced batch of source file changes ready to trigger one hot-reload pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedFilesBatch {
    pub flushed_at_ms: u64,
    pub files: Vec<ChangedFileEntry>,
}

impl ChangedFilesBatch {
    /// Repository-relative POSIX paths of all changed files in sorted order.
    pub fn rel_paths(&self) -> Vec<String> {
        self.files.iter().map(|f| f.rel_path.clone()).collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    mtime_nanos: i128,
    ctime_nanos: i128,
    ino: u64,
    sha256_prefix: [u8; 16],
}

fn normalize_extension(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn default_watch_extensions_vec() -> Vec<String> {
    DEFAULT_LIVE_WATCH_EXTENSIONS
        .iter()
        .map(|ext| (*ext).to_string())
        .collect()
}

fn default_debounce_ms() -> u64 {
    DEFAULT_LIVE_DEBOUNCE_MS
}

fn default_max_consecutive_failures() -> usize {
    DEFAULT_MAX_CONSECUTIVE_FAILURES
}

fn metadata_mtime_nanos(meta: &fs::Metadata) -> i128 {
    match meta.modified() {
        Ok(st) => match st.duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_nanos() as i128,
            Err(e) => -(e.duration().as_nanos() as i128),
        },
        Err(_) => 0,
    }
}

#[cfg(unix)]
fn metadata_ctime_and_ino(meta: &fs::Metadata) -> (i128, u64) {
    use std::os::unix::fs::MetadataExt;
    let ctime_nanos = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
    (ctime_nanos, meta.ino())
}

#[cfg(not(unix))]
fn metadata_ctime_and_ino(_meta: &fs::Metadata) -> (i128, u64) {
    (0, 0)
}

fn hash_file_sha256_prefix(path: &Path) -> Result<[u8; 16]> {
    let mut f =
        fs::File::open(path).with_context(|| format!("opening source file {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_READ_CHUNK_BYTES];
    loop {
        let n = f
            .read(&mut buf)
            .with_context(|| format!("reading source file {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&digest[..16]);
    Ok(prefix)
}

fn is_ignored_dir_name(name: &str) -> bool {
    DEFAULT_LIVE_IGNORED_DIRS.contains(&name)
}

fn matches_watch_extension(path: &Path, normalized_exts: &BTreeSet<String>) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    normalized_exts.contains(&ext.to_ascii_lowercase())
}

fn rel_posix_path(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(parts.join("/"))
}

fn current_unix_nanos() -> i128 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

fn scan_watchable_files(
    repo_root: &Path,
    normalized_exts: &BTreeSet<String>,
    prev: &BTreeMap<PathBuf, FileFingerprint>,
    warned_unreadable_dirs: &mut BTreeSet<PathBuf>,
) -> Result<BTreeMap<PathBuf, FileFingerprint>> {
    let mut out = BTreeMap::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(repo_root.to_path_buf(), 0)];
    let now_nanos = current_unix_nanos();

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_WATCH_DEPTH {
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) if depth > 0 && e.kind() == std::io::ErrorKind::PermissionDenied => {
                if warned_unreadable_dirs.insert(dir.clone()) {
                    eprintln!(
                        "xcloom: warning: skipping unreadable watched directory '{}': {e}",
                        dir.display()
                    );
                }
                continue;
            }
            Err(e) if depth > 0 && e.kind() == std::io::ErrorKind::NotADirectory => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("reading directory {}", dir.display()))
            }
        };

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            // Never follow symlinks out of (or inside) the repository tree.
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                let name = entry.file_name();
                if let Some(name_str) = name.to_str()
                    && is_ignored_dir_name(name_str)
                {
                    continue;
                }
                stack.push((path, depth + 1));
                continue;
            }
            if !ft.is_file() || !matches_watch_extension(&path, normalized_exts) {
                continue;
            }

            let len = meta.len();
            let mtime_nanos = metadata_mtime_nanos(&meta);
            let (ctime_nanos, ino) = metadata_ctime_and_ino(&meta);

            let can_reuse_cached_hash = len > MAX_ALWAYS_HASH_FILE_BYTES
                && now_nanos.abs_diff(mtime_nanos) > RACY_MTIME_WINDOW_NANOS;
            let sha256_prefix = match prev.get(&path) {
                Some(old)
                    if can_reuse_cached_hash
                        && old.len == len
                        && old.mtime_nanos == mtime_nanos
                        && old.ctime_nanos == ctime_nanos
                        && old.ino == ino =>
                {
                    old.sha256_prefix
                }
                _ => match hash_file_sha256_prefix(&path) {
                    Ok(h) => h,
                    // File vanished mid-scan (e.g. atomic editor replace); next poll sees it cleanly.
                    Err(_) => continue,
                },
            };

            out.insert(
                path,
                FileFingerprint {
                    len,
                    mtime_nanos,
                    ctime_nanos,
                    ino,
                    sha256_prefix,
                },
            );
        }
    }

    Ok(out)
}

fn count_watchable_files(repo_root: &Path, watch_extensions: &[String]) -> usize {
    if !repo_root.is_dir() {
        return 0;
    }
    let normalized_exts: BTreeSet<String> = watch_extensions
        .iter()
        .filter_map(|e| normalize_extension(e))
        .collect();
    if normalized_exts.is_empty() {
        return 0;
    }
    let empty = BTreeMap::new();
    let mut warned = BTreeSet::new();
    scan_watchable_files(repo_root, &normalized_exts, &empty, &mut warned)
        .map(|m| m.len())
        .unwrap_or(0)
}

/// Deterministic symlink-safe recursive Apple source watcher with injected-clock debouncing.
#[derive(Debug)]
pub struct SourceTreeWatcher {
    repo_root: PathBuf,
    extensions: BTreeSet<String>,
    known_files: BTreeMap<PathBuf, FileFingerprint>,
    pending_changes: BTreeMap<PathBuf, FileChangeKind>,
    last_change_ms: Option<u64>,
    warned_unreadable_dirs: BTreeSet<PathBuf>,
}

impl SourceTreeWatcher {
    /// Construct a watcher over `repo_root` using [`DEFAULT_LIVE_WATCH_EXTENSIONS`].
    pub fn new(repo_root: impl AsRef<Path>) -> Result<Self> {
        let exts = default_watch_extensions_vec();
        Self::with_extensions(repo_root, &exts)
    }

    /// Construct a watcher over `repo_root` with custom file extensions (with or without leading
    /// `.`).
    pub fn with_extensions(repo_root: impl AsRef<Path>, extensions: &[String]) -> Result<Self> {
        let raw_root = repo_root.as_ref();
        if !raw_root.is_dir() {
            bail!(
                "watch repository root is not a directory: {}",
                raw_root.display()
            );
        }
        let canon_root = fs::canonicalize(raw_root)
            .with_context(|| format!("canonicalizing watch root {}", raw_root.display()))?;
        let normalized_exts: BTreeSet<String> = extensions
            .iter()
            .filter_map(|e| normalize_extension(e))
            .collect();
        if normalized_exts.is_empty() {
            bail!("source watcher requires at least one non-empty file extension");
        }

        let empty = BTreeMap::new();
        let mut warned_unreadable_dirs = BTreeSet::new();
        let known_files = scan_watchable_files(
            &canon_root,
            &normalized_exts,
            &empty,
            &mut warned_unreadable_dirs,
        )?;
        Ok(Self {
            repo_root: canon_root,
            extensions: normalized_exts,
            known_files,
            pending_changes: BTreeMap::new(),
            last_change_ms: None,
            warned_unreadable_dirs,
        })
    }

    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    pub fn watched_file_count(&self) -> usize {
        self.known_files.len()
    }

    pub fn pending_count(&self) -> usize {
        self.pending_changes.len()
    }

    /// Scan the source tree and return a debounced [`ChangedFilesBatch`] once `debounce_ms` has
    /// elapsed on the injected monotonic clock (`now_ms`) since the last observed file change.
    pub fn poll_changes(
        &mut self,
        now_ms: u64,
        debounce_ms: u64,
    ) -> Result<Option<ChangedFilesBatch>> {
        let current = scan_watchable_files(
            &self.repo_root,
            &self.extensions,
            &self.known_files,
            &mut self.warned_unreadable_dirs,
        )?;
        let mut observed_any = false;

        // Detect created and modified files (content-hash verified so re-touch is ignored).
        for (path, fp) in &current {
            match self.known_files.get(path) {
                None => {
                    observed_any = true;
                    merge_pending_change(
                        &mut self.pending_changes,
                        path.clone(),
                        FileChangeKind::Created,
                    );
                }
                Some(old) if old.sha256_prefix != fp.sha256_prefix || old.len != fp.len => {
                    observed_any = true;
                    merge_pending_change(
                        &mut self.pending_changes,
                        path.clone(),
                        FileChangeKind::Modified,
                    );
                }
                Some(_) => {}
            }
        }

        // Detect deleted files.
        for old_path in self.known_files.keys() {
            if !current.contains_key(old_path) {
                observed_any = true;
                merge_pending_change(
                    &mut self.pending_changes,
                    old_path.clone(),
                    FileChangeKind::Deleted,
                );
            }
        }

        self.known_files = current;
        Ok(self.finalize_pending_batch(observed_any, now_ms, debounce_ms))
    }

    /// Incrementally verify and record changes for a set of dirty paths reported by an OS
    /// filesystem event backend (macOS FSEvents / Linux inotify), avoiding full repository walks.
    pub fn process_dirty_paths(
        &mut self,
        dirty_paths: &[PathBuf],
        now_ms: u64,
        debounce_ms: u64,
    ) -> Result<Option<ChangedFilesBatch>> {
        let mut observed_any = false;
        let now_nanos = current_unix_nanos();
        let mut unique_paths = BTreeSet::new();
        for raw_path in dirty_paths {
            if let Some(norm) = normalize_path_under_root(&self.repo_root, raw_path) {
                unique_paths.insert(norm);
            }
        }

        for path in unique_paths {
            if path_has_ignored_dir(&self.repo_root, &path) {
                continue;
            }
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    let ft = meta.file_type();
                    if ft.is_symlink() {
                        continue;
                    }
                    if ft.is_dir() {
                        let sub_current = scan_watchable_files(
                            &path,
                            &self.extensions,
                            &self.known_files,
                            &mut self.warned_unreadable_dirs,
                        )?;
                        let stale_under_dir: Vec<PathBuf> = self
                            .known_files
                            .keys()
                            .filter(|k| k.starts_with(&path) && !sub_current.contains_key(*k))
                            .cloned()
                            .collect();
                        for removed in stale_under_dir {
                            self.known_files.remove(&removed);
                            observed_any = true;
                            merge_pending_change(
                                &mut self.pending_changes,
                                removed,
                                FileChangeKind::Deleted,
                            );
                        }
                        for (sub_path, fp) in sub_current {
                            match self.known_files.get(&sub_path) {
                                None => {
                                    observed_any = true;
                                    merge_pending_change(
                                        &mut self.pending_changes,
                                        sub_path.clone(),
                                        FileChangeKind::Created,
                                    );
                                }
                                Some(old)
                                    if old.sha256_prefix != fp.sha256_prefix
                                        || old.len != fp.len =>
                                {
                                    observed_any = true;
                                    merge_pending_change(
                                        &mut self.pending_changes,
                                        sub_path.clone(),
                                        FileChangeKind::Modified,
                                    );
                                }
                                Some(_) => {}
                            }
                            self.known_files.insert(sub_path, fp);
                        }
                        continue;
                    }
                    if !ft.is_file() || !matches_watch_extension(&path, &self.extensions) {
                        continue;
                    }
                    let len = meta.len();
                    let mtime_nanos = metadata_mtime_nanos(&meta);
                    let (ctime_nanos, ino) = metadata_ctime_and_ino(&meta);
                    let can_reuse_cached_hash = len > MAX_ALWAYS_HASH_FILE_BYTES
                        && now_nanos.abs_diff(mtime_nanos) > RACY_MTIME_WINDOW_NANOS;
                    let sha256_prefix = match self.known_files.get(&path) {
                        Some(old)
                            if can_reuse_cached_hash
                                && old.len == len
                                && old.mtime_nanos == mtime_nanos
                                && old.ctime_nanos == ctime_nanos
                                && old.ino == ino =>
                        {
                            old.sha256_prefix
                        }
                        _ => match hash_file_sha256_prefix(&path) {
                            Ok(h) => h,
                            Err(_) => continue,
                        },
                    };
                    let fp = FileFingerprint {
                        len,
                        mtime_nanos,
                        ctime_nanos,
                        ino,
                        sha256_prefix,
                    };
                    match self.known_files.get(&path) {
                        None => {
                            observed_any = true;
                            merge_pending_change(
                                &mut self.pending_changes,
                                path.clone(),
                                FileChangeKind::Created,
                            );
                        }
                        Some(old) if old.sha256_prefix != fp.sha256_prefix || old.len != fp.len => {
                            observed_any = true;
                            merge_pending_change(
                                &mut self.pending_changes,
                                path.clone(),
                                FileChangeKind::Modified,
                            );
                        }
                        Some(_) => {}
                    }
                    self.known_files.insert(path, fp);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if self.known_files.remove(&path).is_some() {
                        observed_any = true;
                        merge_pending_change(
                            &mut self.pending_changes,
                            path.clone(),
                            FileChangeKind::Deleted,
                        );
                    }
                    let vanished_children: Vec<PathBuf> = self
                        .known_files
                        .keys()
                        .filter(|k| k.starts_with(&path) && fs::symlink_metadata(k).is_err())
                        .cloned()
                        .collect();
                    for child in vanished_children {
                        self.known_files.remove(&child);
                        observed_any = true;
                        merge_pending_change(
                            &mut self.pending_changes,
                            child,
                            FileChangeKind::Deleted,
                        );
                    }
                }
                Err(_) => {}
            }
        }

        Ok(self.finalize_pending_batch(observed_any, now_ms, debounce_ms))
    }

    /// Flush any pending debounced changes if `debounce_ms` has elapsed since `last_change_ms`,
    /// without touching the filesystem.
    pub fn flush_if_ready(&mut self, now_ms: u64, debounce_ms: u64) -> Option<ChangedFilesBatch> {
        self.finalize_pending_batch(false, now_ms, debounce_ms)
    }

    fn remaining_debounce_ms(&self, now_ms: u64, debounce_ms: u64) -> Option<u64> {
        if self.pending_changes.is_empty() {
            return None;
        }
        if debounce_ms == 0 {
            return Some(0);
        }
        let last_ms = self.last_change_ms?;
        Some(debounce_ms.saturating_sub(now_ms.saturating_sub(last_ms)))
    }

    fn finalize_pending_batch(
        &mut self,
        observed_any: bool,
        now_ms: u64,
        debounce_ms: u64,
    ) -> Option<ChangedFilesBatch> {
        if observed_any {
            if self.pending_changes.is_empty() {
                self.last_change_ms = None;
            } else {
                self.last_change_ms = Some(now_ms);
            }
        }

        if self.pending_changes.is_empty() {
            self.last_change_ms = None;
            return None;
        }

        let ready = if debounce_ms == 0 {
            true
        } else if let Some(last_ms) = self.last_change_ms {
            now_ms.saturating_sub(last_ms) >= debounce_ms
        } else {
            false
        };

        if !ready {
            return None;
        }

        let pending = std::mem::take(&mut self.pending_changes);
        self.last_change_ms = None;

        let mut files: Vec<ChangedFileEntry> = pending
            .into_iter()
            .filter_map(|(abs_path, kind)| {
                let rel_path = rel_posix_path(&self.repo_root, &abs_path)?;
                Some(ChangedFileEntry {
                    rel_path,
                    abs_path,
                    kind,
                })
            })
            .collect();
        files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        if files.is_empty() {
            return None;
        }

        Some(ChangedFilesBatch {
            flushed_at_ms: now_ms,
            files,
        })
    }
}

fn normalize_path_under_root(repo_root: &Path, raw: &Path) -> Option<PathBuf> {
    if raw.strip_prefix(repo_root).is_ok() {
        return Some(raw.to_path_buf());
    }
    if let Ok(canon) = fs::canonicalize(raw)
        && canon.strip_prefix(repo_root).is_ok()
    {
        return Some(canon);
    }
    if let (Some(parent), Some(fname)) = (raw.parent(), raw.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        let joined = canon_parent.join(fname);
        if joined.strip_prefix(repo_root).is_ok() {
            return Some(joined);
        }
    }
    None
}

fn path_has_ignored_dir(repo_root: &Path, path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(repo_root) else {
        return true;
    };
    for comp in rel.components() {
        if let Component::Normal(name) = comp
            && name.to_str().is_some_and(is_ignored_dir_name)
        {
            return true;
        }
    }
    false
}

fn should_forward_notify_path(
    repo_root: &Path,
    raw: &Path,
    normalized_exts: &BTreeSet<String>,
) -> bool {
    let Some(norm) = normalize_path_under_root(repo_root, raw) else {
        return false;
    };
    if path_has_ignored_dir(repo_root, &norm) {
        return false;
    }
    if matches_watch_extension(&norm, normalized_exts) {
        return true;
    }
    // Forward directories (or removed paths with no extension, which may be deleted directories)
    // so directory creation/renames and macOS FSEvents directory-coalesced notifications are never missed.
    match fs::symlink_metadata(&norm) {
        Ok(meta) => meta.file_type().is_dir(),
        Err(_) => norm.extension().is_none(),
    }
}

#[derive(Debug)]
enum FsNotifySignal {
    Paths(Vec<PathBuf>),
    Rescan,
    /// Not a file event: someone wants [`FsNotifyLiveWatcher::wait_for_batch`] to return early.
    Wake,
}

/// Ends a blocked [`FsNotifyLiveWatcher::wait_for_batch`] from another thread (a finished compile,
/// for example). A waker made without a watcher does nothing.
#[derive(Debug, Clone, Default)]
pub struct LiveWaker(Option<mpsc::Sender<FsNotifySignal>>);

impl LiveWaker {
    pub fn wake(&self) {
        if let Some(tx) = &self.0 {
            let _ = tx.send(FsNotifySignal::Wake);
        }
    }
}

/// Native OS filesystem event watcher (`notify::RecommendedWatcher`: macOS FSEvents / Linux inotify)
/// backed by a non-blocking `mpsc` channel feeding [`SourceTreeWatcher`].
///
/// Filters ignored build directories (`.git`, `DerivedData`, `target`, `Pods`, etc.) and
/// non-watched extensions inside the OS callback, coalesces bursts across `debounce_ms`, and
/// avoids hot-looping full directory scans during `xcloom preview --live`.
pub struct FsNotifyLiveWatcher {
    _watcher: Box<dyn Watcher + Send>,
    rx: Receiver<FsNotifySignal>,
    wake_tx: mpsc::Sender<FsNotifySignal>,
    tree: SourceTreeWatcher,
    started: Instant,
}

impl std::fmt::Debug for FsNotifyLiveWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsNotifyLiveWatcher")
            .field("backend", &self.backend_name())
            .field("repo_root", &self.tree.repo_root())
            .field("watched_file_count", &self.tree.watched_file_count())
            .finish()
    }
}

fn make_notify_event_handler(
    root_for_cb: PathBuf,
    exts_for_cb: BTreeSet<String>,
    tx: mpsc::Sender<FsNotifySignal>,
) -> impl FnMut(notify::Result<Event>) + Send + 'static {
    move |event_res: notify::Result<Event>| match event_res {
        Ok(event) => {
            if event.need_rescan() {
                let _ = tx.send(FsNotifySignal::Rescan);
                return;
            }
            if matches!(event.kind, EventKind::Access(_)) {
                return;
            }
            let kept: Vec<PathBuf> = event
                .paths
                .into_iter()
                .filter(|p| should_forward_notify_path(&root_for_cb, p, &exts_for_cb))
                .collect();
            if !kept.is_empty() {
                let _ = tx.send(FsNotifySignal::Paths(kept));
            }
        }
        Err(_) => {
            let _ = tx.send(FsNotifySignal::Rescan);
        }
    }
}

impl FsNotifyLiveWatcher {
    /// Start a native FSEvents/inotify watcher on `repo_root` with [`DEFAULT_LIVE_WATCH_EXTENSIONS`].
    pub fn new(repo_root: impl AsRef<Path>) -> Result<Self> {
        let exts = default_watch_extensions_vec();
        Self::with_extensions(repo_root, &exts)
    }

    /// Start a native FSEvents/inotify watcher on `repo_root` with custom watched extensions.
    pub fn with_extensions(repo_root: impl AsRef<Path>, extensions: &[String]) -> Result<Self> {
        let tree = SourceTreeWatcher::with_extensions(repo_root, extensions)?;
        let (tx, rx) = mpsc::channel::<FsNotifySignal>();
        let wake_tx = tx.clone();
        let handler =
            make_notify_event_handler(tree.repo_root.clone(), tree.extensions.clone(), tx);

        let mut watcher = notify::recommended_watcher(handler)
            .context("initializing native filesystem watcher (FSEvents/inotify)")?;

        watcher
            .watch(tree.repo_root(), RecursiveMode::Recursive)
            .with_context(|| {
                format!(
                    "watching source tree with native OS events: {}",
                    tree.repo_root().display()
                )
            })?;

        Ok(Self {
            _watcher: Box::new(watcher),
            rx,
            wake_tx,
            tree,
            started: Instant::now(),
        })
    }

    #[cfg(test)]
    fn with_poll_watcher_for_test(repo_root: impl AsRef<Path>, interval_ms: u64) -> Result<Self> {
        let exts = default_watch_extensions_vec();
        let tree = SourceTreeWatcher::with_extensions(repo_root, &exts)?;
        let (tx, rx) = mpsc::channel::<FsNotifySignal>();
        let wake_tx = tx.clone();
        let handler =
            make_notify_event_handler(tree.repo_root.clone(), tree.extensions.clone(), tx);
        let cfg = notify::Config::default()
            .with_poll_interval(Duration::from_millis(interval_ms))
            .with_compare_contents(true);
        let mut watcher =
            notify::PollWatcher::new(handler, cfg).context("initializing PollWatcher for test")?;
        watcher.watch(tree.repo_root(), RecursiveMode::Recursive)?;
        Ok(Self {
            _watcher: Box::new(watcher),
            rx,
            wake_tx,
            tree,
            started: Instant::now(),
        })
    }

    pub fn backend_name(&self) -> &'static str {
        if cfg!(target_os = "macos") {
            "fsevents"
        } else if cfg!(target_os = "linux") {
            "inotify"
        } else {
            "notify"
        }
    }

    pub fn repo_root(&self) -> &Path {
        self.tree.repo_root()
    }

    pub fn watched_file_count(&self) -> usize {
        self.tree.watched_file_count()
    }

    pub fn pending_count(&self) -> usize {
        self.tree.pending_count()
    }

    pub fn watcher(&self) -> &SourceTreeWatcher {
        &self.tree
    }

    /// A handle another thread can use to end a [`Self::wait_for_batch`] early.
    pub fn waker(&self) -> LiveWaker {
        LiveWaker(Some(self.wake_tx.clone()))
    }

    pub fn watcher_mut(&mut self) -> &mut SourceTreeWatcher {
        &mut self.tree
    }

    /// Non-blocking drain of all queued OS filesystem notifications into [`SourceTreeWatcher`].
    ///
    /// Performs zero filesystem I/O when no events have arrived since the last call.
    pub fn drain_events(
        &mut self,
        now_ms: u64,
        debounce_ms: u64,
    ) -> Result<Option<ChangedFilesBatch>> {
        self.drain_events_and_wake(now_ms, debounce_ms)
            .map(|(batch, _)| batch)
    }

    /// [`Self::drain_events`], also reporting whether a [`LiveWaker`] fired since the last drain.
    fn drain_events_and_wake(
        &mut self,
        now_ms: u64,
        debounce_ms: u64,
    ) -> Result<(Option<ChangedFilesBatch>, bool)> {
        let mut dirty_paths = Vec::new();
        let mut need_rescan = false;
        let mut woke = false;
        while let Ok(sig) = self.rx.try_recv() {
            match sig {
                FsNotifySignal::Paths(paths) => dirty_paths.extend(paths),
                FsNotifySignal::Rescan => need_rescan = true,
                FsNotifySignal::Wake => woke = true,
            }
        }
        let batch = if need_rescan {
            self.tree.poll_changes(now_ms, debounce_ms)?
        } else if !dirty_paths.is_empty() {
            self.tree
                .process_dirty_paths(&dirty_paths, now_ms, debounce_ms)?
        } else {
            self.tree.flush_if_ready(now_ms, debounce_ms)
        };
        Ok((batch, woke))
    }

    /// Block on the OS notification channel (no polling or sleep loops) until a debounced
    /// [`ChangedFilesBatch`] is ready, `timeout` elapses, or a [`LiveWaker`] fires (`Ok(None)`).
    pub fn wait_for_batch(
        &mut self,
        timeout: Duration,
        debounce_ms: u64,
    ) -> Result<Option<ChangedFilesBatch>> {
        let deadline = Instant::now() + timeout;
        loop {
            let now_ms = self.started.elapsed().as_millis() as u64;
            let (batch, woke) = self.drain_events_and_wake(now_ms, debounce_ms)?;
            if batch.is_some() || woke {
                return Ok(batch);
            }

            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(now);
            let wait_dur = match self.tree.remaining_debounce_ms(now_ms, debounce_ms) {
                Some(0) => {
                    if let Some(batch) = self.tree.flush_if_ready(now_ms, debounce_ms) {
                        return Ok(Some(batch));
                    }
                    remaining
                }
                Some(rem_ms) => remaining.min(Duration::from_millis(rem_ms.saturating_add(1))),
                None => remaining,
            };

            match self.rx.recv_timeout(wait_dur) {
                Ok(FsNotifySignal::Paths(paths)) => {
                    let t_ms = self.started.elapsed().as_millis() as u64;
                    if let Some(batch) = self.tree.process_dirty_paths(&paths, t_ms, debounce_ms)? {
                        return Ok(Some(batch));
                    }
                }
                Ok(FsNotifySignal::Rescan) => {
                    let t_ms = self.started.elapsed().as_millis() as u64;
                    if let Some(batch) = self.tree.poll_changes(t_ms, debounce_ms)? {
                        return Ok(Some(batch));
                    }
                }
                Ok(FsNotifySignal::Wake) => {
                    let t_ms = self.started.elapsed().as_millis() as u64;
                    return Ok(self.tree.flush_if_ready(t_ms, debounce_ms));
                }
                Err(RecvTimeoutError::Timeout) => {
                    let t_ms = self.started.elapsed().as_millis() as u64;
                    if let Some(batch) = self.tree.flush_if_ready(t_ms, debounce_ms) {
                        return Ok(Some(batch));
                    }
                    if Instant::now() >= deadline {
                        return Ok(None);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    let t_ms = self.started.elapsed().as_millis() as u64;
                    return Ok(self.tree.flush_if_ready(t_ms, debounce_ms));
                }
            }
        }
    }
}

fn merge_pending_change(
    pending: &mut BTreeMap<PathBuf, FileChangeKind>,
    path: PathBuf,
    next: FileChangeKind,
) {
    match merge_change_kind(pending.get(&path).copied(), next) {
        Some(kind) => {
            pending.insert(path, kind);
        }
        None => {
            pending.remove(&path);
        }
    }
}

/// The net change after `prev` (if any) is followed by `next` on the same path; `None` when the
/// two cancel out (created, then deleted before anyone looked).
pub(crate) fn merge_change_kind(
    prev: Option<FileChangeKind>,
    next: FileChangeKind,
) -> Option<FileChangeKind> {
    use FileChangeKind::{Created, Deleted, Modified};
    match (prev, next) {
        (None, kind) => Some(kind),
        (Some(Created), Deleted) => None,
        (Some(Created), _) => Some(Created),
        (Some(Deleted), Created) => Some(Modified),
        (Some(_), kind) => Some(kind),
    }
}

pub mod scheduler;

// ---------------------------------------------------------------------------
// 2. Live Preview Session Orchestrator & Backend Trait
// ---------------------------------------------------------------------------

/// Configuration for a live device preview and hot-reload session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivePreviewConfig {
    pub repo_root: PathBuf,
    #[serde(default = "default_debounce_ms")]
    pub debounce_ms: u64,
    #[serde(default = "default_watch_extensions_vec")]
    pub watch_extensions: Vec<String>,
    pub device_label: String,
    pub tunnel_url: String,
    pub bundle_id: String,
    #[serde(default = "default_max_consecutive_failures")]
    pub max_consecutive_failures: usize,
    /// Optional cached watched file count populated by [`LivePreviewSession::new`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watched_file_count: Option<usize>,
}

impl LivePreviewConfig {
    pub fn new(
        repo_root: impl Into<PathBuf>,
        device_label: impl Into<String>,
        tunnel_url: impl Into<String>,
        bundle_id: impl Into<String>,
    ) -> Self {
        Self {
            repo_root: repo_root.into(),
            debounce_ms: DEFAULT_LIVE_DEBOUNCE_MS,
            watch_extensions: default_watch_extensions_vec(),
            device_label: device_label.into(),
            tunnel_url: tunnel_url.into(),
            bundle_id: bundle_id.into(),
            max_consecutive_failures: DEFAULT_MAX_CONSECUTIVE_FAILURES,
            watched_file_count: None,
        }
    }

    /// Validate required session parameters before starting a watch loop.
    pub fn validate(&self) -> Result<()> {
        if !self.repo_root.is_dir() {
            bail!(
                "live preview repo_root does not exist or is not a directory: {}",
                self.repo_root.display()
            );
        }
        if self.bundle_id.trim().is_empty() {
            bail!("live preview bundle_id must not be empty");
        }
        let url = self.tunnel_url.trim();
        if !(url.starts_with("https://")
            || url.starts_with("http://")
            || url.starts_with("wss://")
            || url.starts_with("ws://"))
        {
            bail!("live preview tunnel_url '{url}' must use https://, http://, wss://, or ws://");
        }
        if self.watch_extensions.is_empty() {
            bail!("live preview watch_extensions must not be empty");
        }
        if self.max_consecutive_failures == 0 {
            bail!("live preview max_consecutive_failures must be >= 1");
        }
        Ok(())
    }
}

/// Stage where a live hot-reload pass failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveReloadErrorPhase {
    Compile,
    Sign,
    Push,
    DeviceAck,
}

impl LiveReloadErrorPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Compile => "compile",
            Self::Sign => "sign",
            Self::Push => "push",
            Self::DeviceAck => "device_ack",
        }
    }
}

/// Structured error emitted when compiling, signing, pushing, or acknowledging a live reload fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveReloadError {
    pub phase: LiveReloadErrorPhase,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics_hint: Option<String>,
}

/// Measured result of a completed hot-patch compile and device push step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveReloadStepSuccess {
    pub compile_ms: u64,
    pub push_ms: u64,
    pub rebound_classes: Vec<String>,
    pub patch_bytes: usize,
    pub device_ack_ok: bool,
}

/// Outcome of a device push ([`LiveReloadBackend::push`]) or a full rebuild.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LiveReloadStepOutcome {
    Applied(LiveReloadStepSuccess),
    Failed {
        #[serde(default)]
        compile_ms: u64,
        #[serde(default)]
        push_ms: u64,
        error: LiveReloadError,
    },
}

/// Rolling statistics tracked across a [`LivePreviewSession`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LivePreviewStats {
    pub total_reloads: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub consecutive_failures: usize,
    pub avg_compile_ms: f64,
    pub avg_push_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_good_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_good_at_ms: Option<u64>,
    pub degraded: bool,
    /// Compiles stopped because a newer edit arrived.
    #[serde(default)]
    pub total_cancels: u64,
    /// Times a compile waited for host load to drop.
    #[serde(default)]
    pub total_deferrals: u64,
}

/// Structured per-reload receipt emitted for sticky terminal status bars and `--json` / NDJSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveReloadReceipt {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub changed_files: Vec<String>,
    pub ok: bool,
    pub compile_ms: u64,
    pub push_ms: u64,
    pub total_ms: u64,
    pub rebound_classes: Vec<String>,
    pub patch_bytes: usize,
    pub device_ack_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_good_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<LiveReloadError>,
    /// Compiles of these changes that were stopped because a newer edit arrived.
    #[serde(default)]
    pub cancels: u32,
    /// Times these changes waited for host load to drop before compiling.
    #[serde(default)]
    pub deferrals: u32,
}

mod session;
pub use session::{
    LiveCompileOutcome, LivePreviewSession, LivePump, LiveReloadBackend, LiveSessionNotice,
};

// ---------------------------------------------------------------------------
// 3. Sticky Terminal Status Bar, Pairing Banner, and NDJSON Formatters
// ---------------------------------------------------------------------------

fn collapse_single_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_ws = false;
    for ch in raw.chars() {
        if ch.is_whitespace() || ch.is_control() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out.trim_end().to_string()
}

fn summarize_changed_files(files: &[String]) -> String {
    match files.first() {
        None => "(no files)".to_string(),
        Some(first) => {
            let base = Path::new(first)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(first.as_str());
            if files.len() == 1 {
                base.to_string()
            } else {
                format!("{base} (+{} more)", files.len() - 1)
            }
        }
    }
}

/// Render a concise plain-text pairing and watch banner for `xcloom preview --live`.
pub fn render_live_preview_banner(cfg: &LivePreviewConfig) -> String {
    let watched = cfg
        .watched_file_count
        .unwrap_or_else(|| count_watchable_files(&cfg.repo_root, &cfg.watch_extensions));
    let device = if cfg.device_label.trim().is_empty() {
        "paired device"
    } else {
        cfg.device_label.trim()
    };
    format!(
        "xcloom live preview\n\
         bundle_id : {}\n\
         device    : {}\n\
         pairing   : {}\n\
         watching  : {} files (debounce {} ms)\n",
        cfg.bundle_id.trim(),
        device,
        cfg.tunnel_url.trim(),
        watched,
        cfg.debounce_ms
    )
}

/// Render a single-line sticky terminal status receipt for one reload pass.
pub fn render_live_status_line(receipt: &LiveReloadReceipt, stats: &LivePreviewStats) -> String {
    let file_summary = summarize_changed_files(&receipt.changed_files);
    let line = if receipt.ok {
        let count = receipt.rebound_classes.len();
        let noun = if count == 1 { "class" } else { "classes" };
        format!(
            "[#{}] {} | compile {}ms | push {}ms | rebound {} {} | total {}ms",
            receipt.seq,
            file_summary,
            receipt.compile_ms,
            receipt.push_ms,
            count,
            noun,
            receipt.total_ms
        )
    } else {
        let (phase, msg) = match &receipt.error {
            Some(err) => (err.phase.as_str(), collapse_single_line(&err.message)),
            None => ("unknown", "reload failed".to_string()),
        };
        let last_good = match stats.last_good_seq {
            Some(g) => format!("last good #{g}"),
            None => "no good build yet".to_string(),
        };
        let degraded = if stats.degraded { " [DEGRADED]" } else { "" };
        format!(
            "[#{}] {} | FAILED ({}): {} | {}{}",
            receipt.seq, file_summary, phase, msg, last_good, degraded
        )
    };
    // Say why a reload took longer than its compile: newer edits stopped earlier compiles, or
    // the host was busy.
    match (receipt.cancels, receipt.deferrals) {
        (0, 0) => line,
        (c, 0) => format!("{line} | {c} canceled by newer edits"),
        (0, d) => format!("{line} | waited {d}x for host load"),
        (c, d) => format!("{line} | {c} canceled by newer edits, waited {d}x for host load"),
    }
}

/// Render a [`LiveSessionNotice`] for the terminal.
pub fn render_live_notice_line(notice: &LiveSessionNotice) -> String {
    match notice {
        LiveSessionNotice::FullRebuildPending {
            reasons,
            starts_after_ms,
        } => {
            // Reasons are repo-relative paths or a compiler's explanation; show the first whole.
            let what = match reasons.as_slice() {
                [] => "(no reason given)".to_string(),
                [one] => collapse_single_line(one),
                [first, rest @ ..] => {
                    format!("{} (+{} more)", collapse_single_line(first), rest.len())
                }
            };
            if let Some(ms) = starts_after_ms {
                format!("full .dev rebuild pending ({what}); starts after {ms} ms without edits")
            } else {
                format!(
                    "full .dev rebuild pending ({what}); hot reload cannot apply it, run `xcloom preview` to rebuild and reinstall"
                )
            }
        }
    }
}

/// Serialize a [`LiveSessionNotice`] as one NDJSON line (`{"event":"full_rebuild_pending",...}`).
pub fn render_live_notice_ndjson(notice: &LiveSessionNotice) -> Result<String> {
    serde_json::to_string(notice).context("serializing live session notice to NDJSON")
}

/// Serialize a [`LiveReloadReceipt`] as a single compact JSON line for NDJSON streaming.
pub fn render_live_receipt_ndjson(receipt: &LiveReloadReceipt) -> Result<String> {
    let line =
        serde_json::to_string(receipt).context("serializing live reload receipt to NDJSON")?;
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn watcher_detects_edit_create_delete_ignores_build_dirs_and_symlinks_and_debounces() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("app");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(repo.join("Sources")).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(repo.join("DerivedData/Build")).unwrap();
        fs::create_dir_all(repo.join("target/debug")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        fs::write(
            repo.join("Sources/ContentView.swift"),
            "struct ContentView { let a = 1 }\n",
        )
        .unwrap();
        fs::write(repo.join(".git/Ignored.swift"), "let ignored = 1\n").unwrap();
        fs::write(repo.join("DerivedData/Build/Gen.swift"), "let gen = 1\n").unwrap();
        fs::write(repo.join("target/debug/Out.swift"), "let out = 1\n").unwrap();
        fs::write(repo.join("Sources/README.md"), "# docs\n").unwrap();
        fs::write(outside.join("Secret.swift"), "let secret = 1\n").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                outside.join("Secret.swift"),
                repo.join("Sources/LinkedSecret.swift"),
            )
            .unwrap();
            std::os::unix::fs::symlink(&outside, repo.join("Sources/LinkedOutsideDir")).unwrap();
        }

        let mut watcher = SourceTreeWatcher::new(&repo).unwrap();
        assert_eq!(watcher.watched_file_count(), 1);
        assert!(watcher.poll_changes(10, 120).unwrap().is_none());

        // Re-writing identical content should not trigger a rebuild.
        fs::write(
            repo.join("Sources/ContentView.swift"),
            "struct ContentView { let a = 1 }\n",
        )
        .unwrap();
        assert!(watcher.poll_changes(50, 120).unwrap().is_none());
        assert_eq!(watcher.pending_count(), 0);

        // Ignored dirs and non-watchable files should not trigger.
        fs::write(repo.join(".git/Ignored.swift"), "let ignored = 2\n").unwrap();
        fs::write(repo.join("DerivedData/Build/Gen.swift"), "let gen = 2\n").unwrap();
        fs::write(repo.join("target/debug/Out.swift"), "let out = 2\n").unwrap();
        fs::write(repo.join("Sources/README.md"), "# updated\n").unwrap();
        assert!(watcher.poll_changes(80, 120).unwrap().is_none());

        // Atomic editor save (write temp -> rename) + new file inside debounce window.
        let tmp_save = repo.join("Sources/.ContentView.swift.swp");
        fs::write(&tmp_save, "struct ContentView { let a = 2; let b = 3 }\n").unwrap();
        fs::rename(&tmp_save, repo.join("Sources/ContentView.swift")).unwrap();
        assert!(watcher.poll_changes(100, 120).unwrap().is_none());
        assert_eq!(watcher.pending_count(), 1);

        fs::write(
            repo.join("Sources/DetailView.swift"),
            "struct DetailView {}\n",
        )
        .unwrap();
        assert!(watcher.poll_changes(180, 120).unwrap().is_none());
        assert_eq!(watcher.pending_count(), 2);

        // Still inside debounce window (250 - 180 = 70 < 120)
        assert!(watcher.poll_changes(250, 120).unwrap().is_none());

        // Quiet window reached (300 - 180 = 120 >= 120) -> single debounced batch!
        let batch = watcher
            .poll_changes(300, 120)
            .unwrap()
            .expect("expected flushed batch");
        assert_eq!(batch.flushed_at_ms, 300);
        assert_eq!(batch.files.len(), 2);
        assert_eq!(batch.files[0].rel_path, "Sources/ContentView.swift");
        assert_eq!(batch.files[0].kind, FileChangeKind::Modified);
        assert_eq!(batch.files[1].rel_path, "Sources/DetailView.swift");
        assert_eq!(batch.files[1].kind, FileChangeKind::Created);
        assert_eq!(watcher.watched_file_count(), 2);

        // Delete DetailView.swift and verify deletion detection.
        fs::remove_file(repo.join("Sources/DetailView.swift")).unwrap();
        assert!(watcher.poll_changes(400, 120).unwrap().is_none());
        let del_batch = watcher
            .poll_changes(520, 120)
            .unwrap()
            .expect("expected deletion batch");
        assert_eq!(del_batch.files.len(), 1);
        assert_eq!(del_batch.files[0].rel_path, "Sources/DetailView.swift");
        assert_eq!(del_batch.files[0].kind, FileChangeKind::Deleted);
        assert_eq!(watcher.watched_file_count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn watcher_detects_same_length_same_mtime_edit_and_skips_unreadable_subdir() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("proj");
        let sources = repo.join("Sources");
        let locked = repo.join("LockedSubdir");
        fs::create_dir_all(&sources).unwrap();
        fs::create_dir_all(&locked).unwrap();

        let swift_file = sources.join("Home.swift");
        fs::write(&swift_file, "struct Home { let v = 1 }\n").unwrap();
        // Pin an explicit non-millisecond-aligned mtime to simulate Linux ext4 coarse ticks.
        let pin_mtime = |p: &Path| {
            let c_path = CString::new(p.as_os_str().as_bytes()).unwrap();
            let times = [
                libc::timespec {
                    tv_sec: 1_700_000_000,
                    tv_nsec: 123_456_789,
                },
                libc::timespec {
                    tv_sec: 1_700_000_000,
                    tv_nsec: 123_456_789,
                },
            ];
            let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
            assert_eq!(rc, 0, "utimensat failed");
        };
        pin_mtime(&swift_file);

        // Make sibling subdirectory unreadable (unless running as root).
        let is_root = unsafe { libc::geteuid() == 0 };
        if !is_root {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        }

        let mut watcher = SourceTreeWatcher::new(&repo).unwrap();
        assert_eq!(watcher.watched_file_count(), 1);

        // Rewrite exact same byte length and pin the EXACT same mtime!
        fs::write(&swift_file, "struct Home { let v = 2 }\n").unwrap();
        pin_mtime(&swift_file);

        assert!(watcher.poll_changes(100, 50).unwrap().is_none());
        let batch = watcher
            .poll_changes(160, 50)
            .unwrap()
            .expect("same-length same-mtime edit must be detected via content digest");
        assert_eq!(batch.rel_paths(), vec!["Sources/Home.swift".to_string()]);
        assert!(batch.files[0].is_swift());
        assert_eq!(batch.files[0].kind, FileChangeKind::Modified);

        if !is_root {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn swift_entries_are_recognized_by_extension_case_insensitively() {
        let entry = |rel: &str| ChangedFileEntry {
            rel_path: rel.into(),
            abs_path: PathBuf::from("/repo").join(rel),
            kind: FileChangeKind::Modified,
        };
        assert!(entry("Sources/A.swift").is_swift());
        assert!(entry("Sources/B.SWIFT").is_swift());
        for other in [
            "Bridge.h",
            "Legacy.m",
            "Localizable.xcstrings",
            "Main.storyboard",
            "swift",
        ] {
            assert!(!entry(other).is_swift(), "{other}");
        }
    }

    #[test]
    fn merge_change_kind_nets_out_create_then_delete() {
        use FileChangeKind::{Created, Deleted, Modified};
        assert_eq!(merge_change_kind(None, Modified), Some(Modified));
        assert_eq!(merge_change_kind(Some(Created), Modified), Some(Created));
        assert_eq!(merge_change_kind(Some(Created), Deleted), None);
        assert_eq!(merge_change_kind(Some(Deleted), Created), Some(Modified));
        assert_eq!(merge_change_kind(Some(Modified), Deleted), Some(Deleted));
    }

    #[test]
    fn fs_notify_live_watcher_receives_real_os_events_filters_ignored_and_coalesces() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("app");
        fs::create_dir_all(repo.join("Sources")).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(repo.join("DerivedData")).unwrap();
        fs::create_dir_all(repo.join("target")).unwrap();
        fs::create_dir_all(repo.join("Pods")).unwrap();

        let content_view = repo.join("Sources/ContentView.swift");
        fs::write(&content_view, "struct ContentView { let v = 1 }\n").unwrap();

        // Drive the identical notify event-handler/channel/coalesce pipeline with a 5ms
        // PollWatcher so unit tests stay deterministic and never stall on host `fseventsd` IPC
        // (FSEventStream start/stop can block for seconds under shared-machine I/O load).
        let mut watcher = FsNotifyLiveWatcher::with_poll_watcher_for_test(&repo, 5).unwrap();
        assert_eq!(watcher.watched_file_count(), 1);
        assert!(!watcher.backend_name().is_empty());

        // Ignored directories and non-watched extensions must NOT produce a batch.
        fs::write(repo.join(".git/Ignored.swift"), "let a = 1\n").unwrap();
        fs::write(repo.join("DerivedData/Gen.swift"), "let b = 2\n").unwrap();
        fs::write(repo.join("target/Out.swift"), "let c = 3\n").unwrap();
        fs::write(repo.join("Pods/Pod.swift"), "let d = 4\n").unwrap();
        fs::write(repo.join("Sources/Notes.md"), "# ignored\n").unwrap();

        fs::write(
            &content_view,
            "struct ContentView { let v = 2; let updated = true }\n",
        )
        .unwrap();
        let mut observed = BTreeSet::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !observed.contains("Sources/ContentView.swift") && Instant::now() < deadline {
            let rem = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(200));
            if let Some(batch) = watcher.wait_for_batch(rem, 0).unwrap() {
                for entry in batch.files {
                    observed.insert(entry.rel_path);
                }
            }
        }
        assert!(
            observed.contains("Sources/ContentView.swift"),
            "expected ContentView.swift in real OS watcher events, got {observed:?}"
        );
        assert!(
            !observed.iter().any(|p| p.starts_with(".git/")
                || p.starts_with("DerivedData/")
                || p.starts_with("target/")
                || p.starts_with("Pods/")
                || p.ends_with(".md")),
            "ignored dirs and non-watched extensions must never leak into batches: {observed:?}"
        );
    }

    #[test]
    fn incremental_process_dirty_paths_coalesces_bursts_filters_ignored_and_detects_deletions() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("Sources")).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(repo.join("Pods")).unwrap();

        let home = repo.join("Sources/Home.swift");
        fs::write(&home, "struct Home { let n = 1 }\n").unwrap();

        let mut watcher = SourceTreeWatcher::new(&repo).unwrap();
        assert_eq!(watcher.watched_file_count(), 1);

        // Ignored dir and non-watched extension dirty paths produce zero pending changes.
        let ignored_git = repo.join(".git/Gen.swift");
        let ignored_pods = repo.join("Pods/Dep.swift");
        let ignored_md = repo.join("Sources/README.md");
        fs::write(&ignored_git, "let x = 1\n").unwrap();
        fs::write(&ignored_pods, "let y = 1\n").unwrap();
        fs::write(&ignored_md, "# hi\n").unwrap();
        assert!(watcher
            .process_dirty_paths(&[ignored_git, ignored_pods, ignored_md], 10, 100)
            .unwrap()
            .is_none());
        assert_eq!(watcher.pending_count(), 0);

        // Burst of modified + created files coalesced under debounce_ms = 100.
        fs::write(&home, "struct Home { let n = 2 }\n").unwrap();
        assert!(watcher
            .process_dirty_paths(std::slice::from_ref(&home), 20, 100)
            .unwrap()
            .is_none());
        let card = repo.join("Sources/Card.swift");
        fs::write(&card, "struct Card {}\n").unwrap();
        assert!(watcher
            .process_dirty_paths(std::slice::from_ref(&card), 80, 100)
            .unwrap()
            .is_none());
        assert_eq!(watcher.pending_count(), 2);

        // Still inside quiet window at 150 (150 - 80 = 70 < 100)
        assert!(watcher.flush_if_ready(150, 100).is_none());

        // Flushes at 180 (180 - 80 = 100 >= 100)
        let batch = watcher
            .flush_if_ready(180, 100)
            .expect("expected coalesced batch");
        assert_eq!(
            batch.rel_paths(),
            vec!["Sources/Card.swift", "Sources/Home.swift"]
        );
        assert_eq!(batch.files[0].kind, FileChangeKind::Created);
        assert_eq!(batch.files[1].kind, FileChangeKind::Modified);

        // Deletion via dirty path
        fs::remove_file(&card).unwrap();
        let del = watcher
            .process_dirty_paths(std::slice::from_ref(&card), 250, 0)
            .unwrap()
            .expect("expected immediate deletion batch when debounce=0");
        assert_eq!(del.files.len(), 1);
        assert_eq!(del.files[0].rel_path, "Sources/Card.swift");
        assert_eq!(del.files[0].kind, FileChangeKind::Deleted);
    }
}
