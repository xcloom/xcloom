//! Reconcile a reused source worktree against the build's source manifest.
//!
//! A worker that keeps `workspaces/<slot>/src` between builds (a reused VM, or a persistent
//! worker) inherits whatever the previous build's Run Scripts, code generators, and package
//! tools left there. The manifest sync alone keeps files whose size and `mtime` match its
//! stat cache, and it never prunes inside `build/` or `.git`. A script that rewrites a file
//! and restores its `mtime` passes that check.
//!
//! The reconciler runs in two phases around every manifest sync, and once more after the
//! project generator:
//!
//! 1. [`WorkspaceReconciler::before_sync`] walks the worktree without following links. Links
//!    and special files are always removed. Every entry the manifest does not list is removed
//!    too, except:
//!    - `.git`, `.x8.yml`, and the sync's `.xcloom-tree-state.json` at the root;
//!    - the project generator's output: the unlisted contents of `*.xcodeproj` /
//!      `*.xcworkspace` directories at the root or directly in a directory that holds listed
//!      files (never `Pods.xcodeproj`), and `.xcloom-gen-stamp`. They are kept only when every
//!      file matches the record [`record_generated_outputs`] made right after generation;
//!      otherwise the container's unlisted files and the stamp are removed, so the generator
//!      runs again. Without a record, nothing generated is kept. Unrecorded files are removed,
//!      except SwiftPM's `xcshareddata/swiftpm/` state, which `xcodebuild` writes during the
//!      build, inside a container the manifest or the record knows. Keeping valid output lets
//!      the next build skip regeneration and keep `project.pbxproj`'s `mtime` (XCL-REL-014,
//!      XCL-REL-015).
//!
//!    Every listed file is checked against the `(dev, inode, size, ctime, nlink)` the worker
//!    recorded after its last sync; `ctime` cannot be set from user space, so a write or a
//!    `utimes` call changes it, and a hard link to a file elsewhere has `nlink > 1`. A file whose
//!    identity changed, or every file on a full re-hash, is hashed with SHA-256. Files whose
//!    content is not the manifest's (or that cannot be read) are removed so the sync writes them
//!    again, and cached blobs those writes will copy are re-hashed and evicted when corrupt.
//! 2. [`PendingReconcile::after_sync`] checks that no directory on the way to a listed file is
//!    a link, hashes every file the sync wrote, fails when one does not match the manifest, and
//!    records the new identities outside the worktree.
//!
//! Every operation goes through `cap-std` directory handles opened from the worktree root one
//! component at a time without following a link ([`ConfinedTree`]), so a link a build planted
//! anywhere on the way is refused or unlinked, never followed out of the worktree.
//!
//! The state file lives outside `src/` and is bound to the worktree's `(dev, inode)`; a missing,
//! unreadable, or foreign state file, or [`FULL_REHASH_EVERY`] fast passes in a row, forces a
//! full re-hash.

use crate::gen_cache::{
    normalize_manifest_rel, open_blob_cache, split_rel, ConfinedTree, ManifestFileSpec,
    GEN_STAMP_FILENAME, TREE_STATE_FILENAME,
};
use anyhow::{bail, Context, Result};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, Metadata, MetadataExt, OpenOptions, OpenOptionsExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const STATE_VERSION: u32 = 2;
/// Root entries the worker or Git own; kept when they are a real file or directory.
const KEPT_ROOT_ENTRIES: &[&str] = &[TREE_STATE_FILENAME, ".git", ".x8.yml"];
/// Generated containers that are never kept: CocoaPods output is rebuilt by `pod install`.
const NEVER_KEPT_CONTAINERS: &[&str] = &["Pods.xcodeproj"];
/// Fast passes (identity checks only) allowed before the next full content re-hash.
pub(crate) const FULL_REHASH_EVERY: u32 = 16;
/// Forces a full re-hash on every reconcile when set to `1`.
pub(crate) const ENV_FULL_REHASH: &str = "XCLOOM_WORKSPACE_FULL_REHASH";

/// Measured result of one reconcile.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct WorkspaceReconcileReport {
    /// Monotonic time spent in both reconcile phases (not in the sync between them).
    pub reconcile_ms: f64,
    /// Entries removed because the manifest does not list them; a stray directory counts once.
    pub strays_removed: u64,
    /// Listed files the previous build changed or deleted after the worker last synced them.
    /// `None` on paths that keep no per-file record (tarball sync).
    pub rehydrated_files: Option<u64>,
    pub full_rehash: bool,
    /// Cached source blobs whose bytes did not match their digest.
    pub blobs_evicted: u64,
    /// Generated project containers dropped because they no longer matched their record.
    pub generated_invalidated: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FileIdentity {
    sha256: String,
    size: u64,
    dev: u64,
    ino: u64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl FileIdentity {
    /// Same file as recorded. Callers check `nlink == 1` first (see [`current_digest`]).
    fn matches(&self, meta: &Metadata) -> bool {
        self.size == meta.len()
            && self.dev == meta.dev()
            && self.ino == meta.ino()
            && self.ctime_sec == meta.ctime()
            && self.ctime_nsec == meta.ctime_nsec()
    }

    fn of(sha256: String, meta: &Metadata) -> Self {
        Self {
            sha256,
            size: meta.len(),
            dev: meta.dev(),
            ino: meta.ino(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ReconcileState {
    version: u32,
    root_dev: u64,
    root_ino: u64,
    fast_passes_since_full: u32,
    /// Listed files, as the worker last wrote or verified them.
    files: BTreeMap<String, FileIdentity>,
    /// Project generator output (container files and the stamp), recorded right after
    /// generation.
    #[serde(default)]
    generated: BTreeMap<String, FileIdentity>,
}

/// Reconciler for one worktree. `state_path` must be outside `root`.
#[derive(Debug, Clone)]
pub struct WorkspaceReconciler {
    pub root: PathBuf,
    pub state_path: PathBuf,
    pub force_full_rehash: bool,
}

/// Phase-1 result, consumed by [`PendingReconcile::after_sync`].
#[derive(Debug)]
pub(crate) struct PendingReconcile {
    reconciler: WorkspaceReconciler,
    root_dev: u64,
    root_ino: u64,
    pub full_rehash: bool,
    fast_passes_since_full: u32,
    /// Listed files absent from the worktree when the sync starts.
    to_write: HashSet<String>,
    report: WorkspaceReconcileReport,
    spent: Duration,
}

/// SHA-256 of the regular file `name` in `dir`, opened without following a link. The open
/// file must be the one `expect` describes, so an entry swapped after the walk's `lstat` is
/// refused. `Ok(None)` when the file cannot be read (a build left it `chmod 000`): the caller
/// replaces it.
fn sha256_nofollow(dir: &Dir, name: impl AsRef<Path>, expect: &Metadata) -> Result<Option<String>> {
    let name = name.as_ref();
    let mut opts = OpenOptions::new();
    opts.read(true)
        .follow(FollowSymlinks::No)
        .custom_flags(libc::O_NONBLOCK);
    let mut f = match dir.open_with(name, &opts) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening {} for hashing", name.display())),
    };
    let meta = f.metadata()?;
    if !meta.is_file() || meta.dev() != expect.dev() || meta.ino() != expect.ino() {
        bail!("{} changed while it was being checked", name.display());
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some(hex::encode(hasher.finalize())))
}

/// Content digest of `meta`'s file: the recorded one when its identity still matches (and no
/// full re-hash is due), else a fresh SHA-256. `None` for a hard-linked or unreadable file.
fn current_digest(
    dir: &Dir,
    name: &OsStr,
    meta: &Metadata,
    recorded: Option<&FileIdentity>,
    full_rehash: bool,
) -> Result<Option<String>> {
    if meta.nlink() != 1 {
        return Ok(None);
    }
    match recorded {
        Some(id) if !full_rehash && id.matches(meta) => Ok(Some(id.sha256.clone())),
        _ => sha256_nofollow(dir, name, meta),
    }
}

/// Remove the entry `name` of `dir` without following it. Directories are removed with their
/// contents; a link is unlinked itself.
fn remove_entry(dir: &Dir, name: &OsStr, meta: &Metadata) -> Result<()> {
    let res = if meta.is_dir() {
        dir.remove_dir_all(name)
    } else {
        dir.remove_file(name)
    };
    res.with_context(|| format!("removing stray workspace entry {name:?}"))
}

fn rel_of(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

fn round_ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1_000_000.0).round() / 1000.0
}

fn ancestor_dirs<'a>(files: impl Iterator<Item = &'a str>) -> HashSet<String> {
    let mut dirs = HashSet::new();
    for rel in files {
        let mut cur = rel;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if !dirs.insert(parent.to_string()) {
                break;
            }
            cur = parent;
        }
    }
    dirs
}

/// Where an entry sits, for the stray rules in the module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Zone {
    /// Outside every exemption: unlisted means stray.
    Plain,
    /// `.git`, `.x8.yml`, or the tree-state file at the root.
    KeptRoot,
    /// `.xcloom-gen-stamp` at the root.
    GenStamp,
    /// Inside the generated container at this relative path.
    Container(String),
}

fn is_project_bundle(name: &str) -> bool {
    name.ends_with(".xcodeproj") || name.ends_with(".xcworkspace")
}

fn is_keepable_container(name: &str) -> bool {
    is_project_bundle(name) && !NEVER_KEPT_CONTAINERS.contains(&name)
}

/// SwiftPM state `xcodebuild` writes inside a project during the build.
fn is_swiftpm_build_state(rel_in_container: &str) -> bool {
    rel_in_container.contains("xcshareddata/swiftpm/")
}

/// One leaf the walk found: its parent directory handle, name, worktree-relative path,
/// `lstat` metadata, and zone.
struct Leaf<'a> {
    dir: &'a Dir,
    name: &'a OsStr,
    rel: &'a str,
    meta: &'a Metadata,
    zone: &'a Zone,
}

/// Walk the tree under `root` without following links and pass every leaf (file, link,
/// special file, or a directory that is not descended) to `visit`. Real directories are
/// descended when they are listed-file ancestors (`keep_dirs`) or keepable containers, so a
/// container is only ever found at the root or directly inside a listed directory. Each
/// directory is listed in full before its children are entered, so the walk holds one
/// descriptor per level.
fn walk(
    root: &Dir,
    keep_dirs: &HashSet<String>,
    visit: &mut dyn FnMut(Leaf<'_>) -> Result<()>,
) -> Result<()> {
    struct Walk<'k, 'v> {
        keep_dirs: &'k HashSet<String>,
        visit: &'v mut dyn FnMut(Leaf<'_>) -> Result<()>,
    }
    impl Walk<'_, '_> {
        fn go(
            &mut self,
            dir: &Dir,
            prefix: &str,
            container: Option<&str>,
            in_project: bool,
        ) -> Result<()> {
            let mut entries = Vec::new();
            for entry in dir
                .entries()
                .with_context(|| format!("listing workspace directory {prefix:?}"))?
            {
                let entry = entry?;
                entries.push((entry.file_name(), entry.metadata()?));
            }
            for (os_name, meta) in entries {
                let name = os_name.to_string_lossy();
                let rel = rel_of(prefix, &name);
                let real_dir = meta.is_dir();
                let mut leaf = |zone: Zone| {
                    (self.visit)(Leaf {
                        dir,
                        name: &os_name,
                        rel: &rel,
                        meta: &meta,
                        zone: &zone,
                    })
                };
                let zone = if let Some(c) = container {
                    if !real_dir {
                        leaf(Zone::Container(c.to_string()))?;
                        continue;
                    }
                    None
                } else if real_dir && !in_project && is_keepable_container(&name) {
                    // Reached only at the root or inside a listed directory. Nothing inside
                    // a project bundle (say `Pods.xcodeproj/project.xcworkspace`) is a
                    // container of its own.
                    Some(rel.clone())
                } else if prefix.is_empty()
                    && KEPT_ROOT_ENTRIES.contains(&name.as_ref())
                    && (real_dir || meta.is_file())
                {
                    leaf(Zone::KeptRoot)?;
                    continue;
                } else if prefix.is_empty() && name == GEN_STAMP_FILENAME && meta.is_file() {
                    leaf(Zone::GenStamp)?;
                    continue;
                } else if real_dir && self.keep_dirs.contains(&rel) {
                    None
                } else {
                    leaf(Zone::Plain)?;
                    continue;
                };
                let sub = dir
                    .open_dir_nofollow(&os_name)
                    .with_context(|| format!("opening workspace directory {rel}"))?;
                match (container, zone) {
                    (Some(c), _) => self.go(&sub, &rel, Some(c), true)?,
                    (None, Some(c)) => self.go(&sub, &rel, Some(&c), true)?,
                    (None, None) => {
                        let project = in_project || is_project_bundle(&name);
                        self.go(&sub, &rel, None, project)?
                    }
                }
            }
            Ok(())
        }
    }
    Walk { keep_dirs, visit }.go(root, "", None, false)
}

/// Manifest entries the sync never writes (worker-owned state files).
fn is_worker_state_rel(rel: &str) -> bool {
    rel == TREE_STATE_FILENAME || rel == GEN_STAMP_FILENAME
}

/// Open the worktree root without following a link and return it with its metadata.
fn open_root(root: &Path) -> Result<(ConfinedTree, Metadata)> {
    let tree = ConfinedTree::open(root).with_context(|| {
        format!(
            "workspace root {} is not a directory (refusing to reconcile through a link)",
            root.display()
        )
    })?;
    let meta = tree.root().dir_metadata()?;
    Ok((tree, meta))
}

fn load_state(state_path: &Path, root_meta: &Metadata) -> Option<ReconcileState> {
    let raw = fs::read(state_path).ok()?;
    let st: ReconcileState = serde_json::from_slice(&raw).ok()?;
    (st.version == STATE_VERSION
        && st.root_dev == root_meta.dev()
        && st.root_ino == root_meta.ino())
    .then_some(st)
}

fn save_state(state_path: &Path, state: &ReconcileState) -> Result<()> {
    xcloom_core::fs_safe::atomic_write_bytes(state_path, &serde_json::to_vec(state)?)
        .with_context(|| format!("writing {}", state_path.display()))
}

/// Generated output seen by one walk, decided after the walk.
#[derive(Default)]
struct GeneratedSweep {
    /// `(rel, meta)` of every unlisted entry inside a container, by container.
    by_container: BTreeMap<String, Vec<(String, Metadata)>>,
    stamp: Option<Metadata>,
}

impl GeneratedSweep {
    fn note(&mut self, leaf: &Leaf<'_>) {
        match leaf.zone {
            Zone::GenStamp => self.stamp = Some(leaf.meta.clone()),
            Zone::Container(c) => self
                .by_container
                .entry(c.clone())
                .or_default()
                .push((leaf.rel.to_string(), leaf.meta.clone())),
            Zone::Plain | Zone::KeptRoot => {}
        }
    }

    /// Keep generated output only when it matches `record`; remove everything else. Returns
    /// `(entries removed, containers invalidated)`.
    fn settle(
        self,
        record: &BTreeMap<String, FileIdentity>,
        keep_dirs: &HashSet<String>,
        tree: &mut ConfinedTree,
        full_rehash: bool,
    ) -> Result<(u64, u64)> {
        let mut removed = 0u64;
        let mut invalidated = 0u64;
        let mut verified: HashSet<String> = HashSet::new();
        for (container, entries) in &self.by_container {
            let prefix = format!("{container}/");
            // SwiftPM state is kept only in a container the manifest or the record knows, so
            // an unrecorded `Rogue.xcodeproj` holding nothing else is not kept for it.
            let known =
                keep_dirs.contains(container) || record.keys().any(|k| k.starts_with(&prefix));
            let mut keep: Vec<bool> = Vec::with_capacity(entries.len());
            for (rel, meta) in entries {
                let recorded = record.get(rel);
                let ok = match recorded {
                    Some(id) if meta.is_file() => {
                        let (parent, name) = split_rel(rel);
                        let dir = tree.dir(parent, false)?;
                        current_digest(dir, OsStr::new(name), meta, Some(id), full_rehash)?
                            .as_deref()
                            == Some(id.sha256.as_str())
                    }
                    Some(_) => false,
                    None => {
                        known
                            && meta.is_file()
                            && meta.nlink() == 1
                            && is_swiftpm_build_state(&rel[prefix.len()..])
                    }
                };
                if ok && recorded.is_some() {
                    verified.insert(rel.clone());
                }
                keep.push(ok);
            }
            let valid = record
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .all(|k| verified.contains(k));
            if !valid {
                invalidated += 1;
            }
            let keeps_any = valid && keep.iter().any(|k| *k);
            if !keep_dirs.contains(container) && !keeps_any {
                // Nothing of it survives and the manifest lists nothing in it: drop it whole.
                let (parent, name) = split_rel(container);
                tree.dir(parent, false)?
                    .remove_dir_all(name)
                    .with_context(|| format!("removing stale generated {container}"))?;
                tree.forget();
                removed += 1;
                continue;
            }
            for ((rel, meta), ok) in entries.iter().zip(keep) {
                if !(ok && valid) {
                    let (parent, name) = split_rel(rel);
                    remove_entry(tree.dir(parent, false)?, OsStr::new(name), meta)?;
                    tree.forget();
                    removed += 1;
                }
            }
        }
        // Recorded containers that are gone entirely also invalidate the stamp.
        let all_present = record
            .keys()
            .filter(|k| k.as_str() != GEN_STAMP_FILENAME)
            .all(|k| verified.contains(k));
        if let Some(meta) = self.stamp {
            let name = OsStr::new(GEN_STAMP_FILENAME);
            let stamp_ok = invalidated == 0
                && all_present
                && record.get(GEN_STAMP_FILENAME).is_some_and(|id| {
                    current_digest(tree.root(), name, &meta, Some(id), full_rehash)
                        .ok()
                        .flatten()
                        .as_deref()
                        == Some(id.sha256.as_str())
                });
            if !stamp_ok {
                remove_entry(tree.root(), name, &meta)?;
                removed += 1;
            }
        }
        Ok((removed, invalidated))
    }
}

/// Re-hash the cached blobs behind `digests` and evict the ones whose bytes do not match.
/// Returns the number evicted. A missing cache directory holds nothing to check.
fn evict_corrupt_blobs(blob_cache_dir: &Path, digests: &HashSet<String>) -> Result<u64> {
    if !blob_cache_dir.exists() {
        return Ok(0);
    }
    let blobs = open_blob_cache(blob_cache_dir)?;
    let mut evicted = 0;
    for digest in digests {
        if digest.len() <= 2 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(shard) = blobs.open_dir_nofollow(&digest[..2]) else {
            continue;
        };
        let Ok(meta) = shard.symlink_metadata(digest) else {
            continue;
        };
        let intact = meta.is_file()
            && sha256_nofollow(&shard, digest, &meta)
                .ok()
                .flatten()
                .is_some_and(|d| d == *digest);
        if !intact {
            remove_entry(&shard, OsStr::new(digest), &meta)?;
            evicted += 1;
        }
    }
    Ok(evicted)
}

impl WorkspaceReconciler {
    /// Phase 1: remove strays and stale files before the sync fetches and writes blobs.
    pub(crate) fn before_sync(
        self,
        specs: &[ManifestFileSpec],
        blob_cache_dir: &Path,
    ) -> Result<PendingReconcile> {
        let t0 = Instant::now();
        let (mut tree, root_meta) = open_root(&self.root)?;
        let prior = load_state(&self.state_path, &root_meta);
        let full_rehash = self.force_full_rehash
            || prior
                .as_ref()
                .is_none_or(|p| p.fast_passes_since_full >= FULL_REHASH_EVERY);
        let prior_files = prior.as_ref().map(|p| &p.files);

        let mut expected: HashMap<String, &ManifestFileSpec> = HashMap::with_capacity(specs.len());
        for spec in specs {
            let rel = normalize_manifest_rel(&spec.path)
                .with_context(|| format!("unsafe manifest path rejected: {}", spec.path))?;
            if is_worker_state_rel(&rel) {
                continue;
            }
            expected.insert(rel, spec);
        }
        let keep_dirs = ancestor_dirs(expected.keys().map(String::as_str));

        let mut report = WorkspaceReconcileReport {
            full_rehash,
            ..Default::default()
        };
        let mut rehydrated = 0u64;
        let mut present: HashSet<String> = HashSet::with_capacity(expected.len());
        let mut seen: HashSet<String> = HashSet::with_capacity(expected.len());
        let mut generated = GeneratedSweep::default();
        walk(tree.root(), &keep_dirs, &mut |leaf| {
            let Some(spec) = expected.get(leaf.rel) else {
                if *leaf.zone == Zone::Plain {
                    remove_entry(leaf.dir, leaf.name, leaf.meta)?;
                    report.strays_removed += 1;
                } else {
                    generated.note(&leaf);
                }
                return Ok(());
            };
            seen.insert(leaf.rel.to_string());
            let recorded = prior_files.and_then(|f| f.get(leaf.rel));
            if !leaf.meta.is_file() {
                // A listed file replaced by a link, directory, or special file.
                rehydrated += u64::from(recorded.is_some());
                return remove_entry(leaf.dir, leaf.name, leaf.meta);
            }
            let content = current_digest(leaf.dir, leaf.name, leaf.meta, recorded, full_rehash)?;
            let want = spec.sha256.to_ascii_lowercase();
            if content.as_deref() == Some(want.as_str()) && leaf.meta.len() == spec.size {
                present.insert(leaf.rel.to_string());
                return Ok(());
            }
            // Changed since the worker wrote it (a new manifest version is not counted).
            rehydrated +=
                u64::from(recorded.is_some_and(|id| content.as_deref() != Some(&id.sha256)));
            remove_entry(leaf.dir, leaf.name, leaf.meta)
        })?;
        let empty = BTreeMap::new();
        let record = prior.as_ref().map_or(&empty, |p| &p.generated);
        let (gen_removed, invalidated) =
            generated.settle(record, &keep_dirs, &mut tree, full_rehash)?;
        report.strays_removed += gen_removed;
        report.generated_invalidated = invalidated;

        let mut to_write = HashSet::new();
        let mut digests: HashSet<String> = HashSet::new();
        for (rel, spec) in &expected {
            if present.contains(rel) {
                continue;
            }
            // Recorded last time but absent now: the previous build deleted it.
            if !seen.contains(rel) && prior_files.is_some_and(|f| f.contains_key(rel)) {
                rehydrated += 1;
            }
            to_write.insert(rel.clone());
            digests.insert(spec.sha256.to_ascii_lowercase());
        }
        report.rehydrated_files = Some(rehydrated);
        report.blobs_evicted = evict_corrupt_blobs(blob_cache_dir, &digests)?;

        Ok(PendingReconcile {
            root_dev: root_meta.dev(),
            root_ino: root_meta.ino(),
            full_rehash,
            fast_passes_since_full: prior.map_or(0, |p| p.fast_passes_since_full),
            reconciler: self,
            to_write,
            report,
            spent: t0.elapsed(),
        })
    }
}

impl PendingReconcile {
    /// Phase 2: verify what the sync wrote and record every listed file's identity.
    pub(crate) fn after_sync(self, specs: &[ManifestFileSpec]) -> Result<WorkspaceReconcileReport> {
        let t0 = Instant::now();
        let root = &self.reconciler.root;
        let (mut tree, root_meta) = open_root(root)?;
        if root_meta.dev() != self.root_dev || root_meta.ino() != self.root_ino {
            bail!("workspace root {} was replaced during sync", root.display());
        }
        let mut files = BTreeMap::new();
        for spec in specs {
            let Some(rel) = normalize_manifest_rel(&spec.path) else {
                bail!("unsafe manifest path rejected: {}", spec.path);
            };
            if is_worker_state_rel(&rel) {
                continue;
            }
            let (parent, name) = split_rel(&rel);
            // Every directory on the way is opened without following a link.
            let dir = tree
                .dir(parent, false)
                .with_context(|| format!("workspace sync left {rel} unreachable"))?;
            let meta = dir
                .symlink_metadata(name)
                .with_context(|| format!("workspace sync left {rel} missing"))?;
            if !meta.is_file() || meta.nlink() != 1 {
                bail!("workspace sync left {rel} as a link, special, or hard-linked file");
            }
            let want = spec.sha256.to_ascii_lowercase();
            if self.to_write.contains(&rel) {
                let got = sha256_nofollow(dir, name, &meta)?;
                if got.as_deref() != Some(want.as_str()) {
                    bail!("workspace sync wrote {rel} with a SHA-256 other than the manifest's");
                }
            }
            files.insert(rel, FileIdentity::of(want, &meta));
        }
        let state = ReconcileState {
            version: STATE_VERSION,
            root_dev: self.root_dev,
            root_ino: self.root_ino,
            fast_passes_since_full: if self.full_rehash {
                0
            } else {
                self.fast_passes_since_full.saturating_add(1)
            },
            files,
            // Re-recorded after this build's generator step.
            generated: BTreeMap::new(),
        };
        save_state(&self.reconciler.state_path, &state)?;
        let mut report = self.report;
        report.reconcile_ms = round_ms(self.spent + t0.elapsed());
        Ok(report)
    }
}

/// Record the project generator's output (the unlisted files of keepable containers and the
/// stamp) right after the generator step, so the next build can keep it only if unchanged.
/// A no-op when no reconcile state exists for this worktree.
pub fn record_generated_outputs(root: &Path, state_path: &Path) -> Result<()> {
    let (tree, root_meta) = open_root(root)?;
    let Some(mut state) = load_state(state_path, &root_meta) else {
        return Ok(());
    };
    let keep_dirs = ancestor_dirs(state.files.keys().map(String::as_str));
    let mut generated = BTreeMap::new();
    walk(tree.root(), &keep_dirs, &mut |leaf| {
        let generated_zone = matches!(leaf.zone, Zone::Container(_) | Zone::GenStamp);
        if generated_zone
            && !state.files.contains_key(leaf.rel)
            && leaf.meta.is_file()
            && leaf.meta.nlink() == 1
            && let Some(digest) = sha256_nofollow(leaf.dir, leaf.name, leaf.meta)?
        {
            generated.insert(leaf.rel.to_string(), FileIdentity::of(digest, leaf.meta));
        }
        Ok(())
    })?;
    state.generated = generated;
    save_state(state_path, &state)
}

/// Remove every entry under `root` the tarball did not contain (`keep_files`), with the same
/// zones as the manifest reconcile. The tarball path keeps no record, so generated output and
/// the stamp are removed and the generator runs again. Links are unlinked, never followed.
pub(crate) fn remove_strays(
    root: &Path,
    keep_files: &HashSet<String>,
) -> Result<WorkspaceReconcileReport> {
    let t0 = Instant::now();
    let (mut tree, _) = open_root(root)?;
    let keep_dirs = ancestor_dirs(keep_files.iter().map(String::as_str));
    let mut removed = 0u64;
    let mut generated = GeneratedSweep::default();
    walk(tree.root(), &keep_dirs, &mut |leaf| {
        if keep_files.contains(leaf.rel) && leaf.meta.is_file() {
            return Ok(());
        }
        if *leaf.zone == Zone::Plain {
            removed += 1;
            return remove_entry(leaf.dir, leaf.name, leaf.meta);
        }
        generated.note(&leaf);
        Ok(())
    })?;
    let (gen_removed, invalidated) =
        generated.settle(&BTreeMap::new(), &keep_dirs, &mut tree, true)?;
    Ok(WorkspaceReconcileReport {
        reconcile_ms: round_ms(t0.elapsed()),
        strays_removed: removed + gen_removed,
        rehydrated_files: None,
        full_rehash: false,
        blobs_evicted: 0,
        generated_invalidated: invalidated,
    })
}

/// Update the recorded identities after an inline delta rewrote `written` (with their new
/// SHA-256) and deleted `deleted`, so the next reconcile does not count them as changed by
/// the build. A no-op when no state was recorded for this worktree.
pub fn record_inline_delta(
    root: &Path,
    state_path: &Path,
    written: &[(String, String)],
    deleted: &[String],
) -> Result<()> {
    let Ok(raw) = fs::read(state_path) else {
        return Ok(());
    };
    let Ok(mut state) = serde_json::from_slice::<ReconcileState>(&raw) else {
        return Ok(());
    };
    for rel in deleted.iter().filter_map(|r| normalize_manifest_rel(r)) {
        state.files.remove(&rel);
    }
    let mut tree = ConfinedTree::open(root)?;
    for (raw_rel, sha) in written {
        let Some(rel) = normalize_manifest_rel(raw_rel) else {
            continue;
        };
        let (parent, name) = split_rel(&rel);
        let meta = tree.dir(parent, false)?.symlink_metadata(name)?;
        if meta.is_file() && meta.nlink() == 1 {
            state
                .files
                .insert(rel, FileIdentity::of(sha.clone(), &meta));
        }
    }
    save_state(state_path, &state)
}

/// True when `XCLOOM_WORKSPACE_FULL_REHASH=1`.
pub fn full_rehash_forced_by_env() -> bool {
    std::env::var(ENV_FULL_REHASH).is_ok_and(|v| v.trim() == "1")
}

#[cfg(test)]
#[path = "workspace_reconcile_tests.rs"]
mod tests;
