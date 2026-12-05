//! One contract for every directory or file entry in a content-addressed cache root.
//!
//! An entry is valid when its seal says so, not when its path exists. `publish` is the only way
//! an entry gets into place: it renames a finished stage over the target, replaces an existing
//! target that fails its seal (moving the broken one aside first), and then writes the seal.
//! `check` verifies a seal cheaply (every recorded output present with its recorded size), so a
//! half-deleted entry, a zero-length file left by a crash, or a directory some older writer
//! committed without one of its outputs is a miss and is replaced on the next publish.
//!
//! The seal lives next to the entry (`<name>.xcloom-seal`), never inside it: several buckets clone
//! a whole entry into an app bundle, and a manifest inside would end up in the product.
//!
//! Publishing and moving aside hold the directory's publish lock ([`gate::PUBLISH_LOCK_NAME`]),
//! so a second build publishing the same key never sees the first one's entry between its
//! rename and its seal, and a reader never moves aside an entry another build just replaced.
//!
//! Garbage collection and readers coordinate through [`gate`]: builds hold a shared lock on each
//! root they read, the collector takes the exclusive lock, moves victims into `<root>/.trash`, and
//! deletes them after releasing it.

pub mod gate;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::opt_trace::{self, CasOp};

/// Seal schema version. Bump when the meaning of a seal changes; older seals then read as invalid.
pub const SEAL_FORMAT: u32 = 1;
/// Suffix of the sidecar seal file written next to each entry.
pub const SEAL_SUFFIX: &str = ".xcloom-seal";
/// Prefix of entries moved aside before deletion; the collector's stale-temp sweep removes
/// leftovers (it already treats `.tmp*` names as temporary).
pub const QUARANTINE_PREFIX: &str = ".tmp-quarantine-";

static NEXT_SEQ: AtomicU64 = AtomicU64::new(0);
static QUARANTINED: AtomicU64 = AtomicU64::new(0);
static HITS: AtomicU64 = AtomicU64::new(0);
static HITS_WITH_COST: AtomicU64 = AtomicU64::new(0);
static SAVED_RECOMPUTE_US: AtomicU64 = AtomicU64::new(0);

/// Entries this process has moved aside because they failed their check (for build reports).
pub fn quarantined_total() -> u64 {
    QUARANTINED.load(Ordering::Relaxed)
}

/// What producing an entry cost, recorded in its seal by [`publish_dir`] / [`publish_file`].
///
/// The cost is measured per compiler process: `producer_wall_ms` is that process's wall time and
/// `producer_outputs` the number of entries it published. A batch compile cannot attribute its
/// time to single files, so the reader divides (see [`record_hit`]). Producers with no measured
/// process pass `PublishMeta::default()`, and their entries carry no cost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PublishMeta {
    pub producer_wall_ms: Option<u64>,
    pub producer_outputs: Option<u32>,
}

impl PublishMeta {
    /// Cost of one entry out of a process that took `wall_ms` and published `outputs` entries.
    pub fn measured(wall_ms: u64, outputs: usize) -> Self {
        Self {
            producer_wall_ms: Some(wall_ms),
            producer_outputs: Some(u32::try_from(outputs.max(1)).unwrap_or(u32::MAX)),
        }
    }

    /// Recompute time one hit on such an entry saves, in microseconds (`None` without a cost).
    pub fn amortized_us(&self) -> Option<u64> {
        let wall = self.producer_wall_ms?;
        let outputs = u64::from(self.producer_outputs.unwrap_or(1).max(1));
        Some(wall.saturating_mul(1000) / outputs)
    }
}

/// Process-wide totals of [`record_hit`]: `hits` counts every entry it served, `hits_with_cost`
/// those whose seal recorded a producer cost, and `saved_recompute_us` the sum of those costs.
/// Entries pulled from a remote cache are re-sealed without a cost, and entries written by
/// versions that did not record one have none, so the saving is complete only when
/// `hits_with_cost == hits` (see [`RecomputeTotals::is_lower_bound`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecomputeTotals {
    pub hits: u64,
    pub hits_with_cost: u64,
    pub saved_recompute_us: u64,
}

impl RecomputeTotals {
    /// Totals accumulated after `before` was taken.
    pub fn since(self, before: Self) -> Self {
        Self {
            hits: self.hits.saturating_sub(before.hits),
            hits_with_cost: self.hits_with_cost.saturating_sub(before.hits_with_cost),
            saved_recompute_us: self
                .saved_recompute_us
                .saturating_sub(before.saved_recompute_us),
        }
    }

    pub fn saved_recompute_ms(&self) -> u64 {
        self.saved_recompute_us / 1000
    }

    /// True when some served entry carried no cost, so `saved_recompute_us` covers only part of
    /// the reuse.
    pub fn is_lower_bound(&self) -> bool {
        self.hits_with_cost < self.hits
    }
}

/// Current process-wide [`RecomputeTotals`]; builds report the difference across their run.
pub fn recompute_totals() -> RecomputeTotals {
    RecomputeTotals {
        hits: HITS.load(Ordering::Relaxed),
        hits_with_cost: HITS_WITH_COST.load(Ordering::Relaxed),
        saved_recompute_us: SAVED_RECOMPUTE_US.load(Ordering::Relaxed),
    }
}

/// One output recorded in a seal: a regular file (relative path inside a directory entry, or
/// empty for a file entry) and its size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputRecord {
    pub rel_path: String,
    pub size: u64,
}

/// Sidecar record that makes an entry valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seal {
    pub format: u32,
    /// `xcloom` version that wrote the entry.
    pub producer: String,
    pub created_unix: u64,
    /// `true` for a directory entry, `false` for a single file.
    pub dir: bool,
    pub outputs: Vec<OutputRecord>,
    /// Wall time of the compiler process that produced the entry (see [`PublishMeta`]). Optional
    /// and defaulted, so seals from older versions still read under the same format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_wall_ms: Option<u64>,
    /// Number of entries that process published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_outputs: Option<u32>,
}

impl Seal {
    fn meta(&self) -> PublishMeta {
        PublishMeta {
            producer_wall_ms: self.producer_wall_ms,
            producer_outputs: self.producer_outputs,
        }
    }

    fn bytes(&self) -> u64 {
        self.outputs.iter().map(|o| o.size).sum()
    }
}

/// A valid entry's seal facts, read by the same parse that validated it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SealInfo {
    meta: PublishMeta,
    bytes: u64,
}

/// What [`check`] found at an entry path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryState {
    /// Sealed and every recorded output is present with its recorded size.
    Valid,
    /// Nothing at the path.
    Missing,
    /// Present without a seal: written by a version before seals existed, or a publish that was
    /// interrupted between the rename and the seal write. Callers keep their own checks for it.
    Unsealed,
    /// Present but the seal is unreadable, from another format, or disagrees with the contents.
    Invalid(String),
}

/// Result of [`publish_dir`] / [`publish_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishOutcome {
    /// The stage is now the entry.
    Published,
    /// A valid entry was already in place (another build published it first); the stage was
    /// discarded.
    KeptExisting,
    /// An existing entry failed its check and was replaced.
    Replaced { reason: String },
}

/// Path of the seal for the entry at `entry`.
pub fn seal_path(entry: &Path) -> PathBuf {
    let mut name = entry.file_name().unwrap_or_default().to_os_string();
    name.push(SEAL_SUFFIX);
    entry.with_file_name(name)
}

/// Whether `name` is a seal file name (the collector pairs it with its entry).
pub fn is_seal_name(name: &str) -> bool {
    name.ends_with(SEAL_SUFFIX)
}

/// Verify the entry at `entry` against its seal.
pub fn check(entry: &Path) -> EntryState {
    inspect(entry).0
}

/// [`check`], also returning the seal's facts when the entry is valid.
fn inspect(entry: &Path) -> (EntryState, Option<SealInfo>) {
    let Ok(meta) = fs::symlink_metadata(entry) else {
        return (EntryState::Missing, None);
    };
    let raw = match fs::read(seal_path(entry)) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (EntryState::Unsealed, None)
        }
        Err(err) => return (EntryState::Invalid(format!("reading seal: {err}")), None),
    };
    let seal: Seal = match serde_json::from_slice(&raw) {
        Ok(seal) => seal,
        Err(err) => return (EntryState::Invalid(format!("unreadable seal: {err}")), None),
    };
    let state = verify_seal(entry, meta.is_dir(), &seal);
    let info = (state == EntryState::Valid).then(|| SealInfo {
        meta: seal.meta(),
        bytes: seal.bytes(),
    });
    (state, info)
}

fn verify_seal(entry: &Path, is_dir: bool, seal: &Seal) -> EntryState {
    if seal.format != SEAL_FORMAT {
        return EntryState::Invalid(format!("seal format {} != {SEAL_FORMAT}", seal.format));
    }
    if seal.dir != is_dir {
        return EntryState::Invalid("entry kind differs from its seal".into());
    }
    for out in &seal.outputs {
        let path = if out.rel_path.is_empty() {
            entry.to_path_buf()
        } else {
            entry.join(&out.rel_path)
        };
        match fs::metadata(&path) {
            Ok(m) if m.is_file() && m.len() == out.size => {}
            Ok(m) if m.is_file() => {
                return EntryState::Invalid(format!(
                    "{} is {} bytes, sealed as {}",
                    out.rel_path,
                    m.len(),
                    out.size
                ))
            }
            _ => return EntryState::Invalid(format!("{} is missing", display_rel(&out.rel_path))),
        }
    }
    EntryState::Valid
}

/// `check` that treats an unsealed entry as acceptable (callers that still run their own
/// existence checks for entries written before seals existed). Invalid entries are moved aside so
/// the next publish starts clean, and read as a miss.
pub fn usable_or_quarantine(entry: &Path) -> bool {
    usable_info(entry).is_some()
}

/// The build's cache-hit test: [`usable_or_quarantine`], then [`note_hit`] on a hit. A hit on an
/// entry whose seal recorded a producer cost adds that cost, divided by the producer's output
/// count, to [`recompute_totals`]; the seal is the one `check` already parsed, so counting reads
/// nothing more from disk.
pub fn record_hit(entry: &Path) -> bool {
    let Some(info) = usable_info(entry) else {
        opt_trace::push_cas(CasOp::GetMiss, entry, None, PublishMeta::default());
        return false;
    };
    note_hit(entry);
    HITS.fetch_add(1, Ordering::Relaxed);
    if let Some(us) = info.meta.amortized_us() {
        HITS_WITH_COST.fetch_add(1, Ordering::Relaxed);
        SAVED_RECOMPUTE_US.fetch_add(us, Ordering::Relaxed);
    }
    opt_trace::push_cas(CasOp::GetHit, entry, Some(info.bytes), info.meta);
    true
}

/// The producer cost recorded in the seal of the valid entry at `entry` (empty when it has none or
/// is not valid). Copying an entry into another cache root passes this on, so hits on the copy
/// still count what producing the original cost.
pub fn recorded_meta(entry: &Path) -> PublishMeta {
    match inspect(entry) {
        (EntryState::Valid, Some(info)) => info.meta,
        _ => PublishMeta::default(),
    }
}

/// Seal facts of a usable entry (empty for an unsealed one), or `None` for a miss.
fn usable_info(entry: &Path) -> Option<SealInfo> {
    match inspect(entry) {
        (EntryState::Valid, info) => Some(info.unwrap_or_default()),
        (EntryState::Unsealed, _) => Some(SealInfo::default()),
        (EntryState::Missing, _) => None,
        (EntryState::Invalid(_), _) => {
            let lock = entry.parent().and_then(|d| gate::publish_lock(d).ok())?;
            // Another build may have replaced it while we waited for the lock.
            let aside = match inspect(entry) {
                (EntryState::Valid, info) => return Some(info.unwrap_or_default()),
                (EntryState::Unsealed, _) => return Some(SealInfo::default()),
                (EntryState::Missing, _) => return None,
                (EntryState::Invalid(reason), _) => move_aside(entry, &reason).ok().flatten(),
            };
            drop(lock);
            if let Some(aside) = aside {
                remove_any(&aside);
            }
            None
        }
    }
}

/// Publish the finished directory `stage` as `target`. `stage` is consumed (renamed or removed).
/// Files named in `exclude_rel` are removed from the stage first. `meta` is recorded in the seal.
pub fn publish_dir(
    stage: &Path,
    target: &Path,
    exclude_rel: &[&str],
    meta: PublishMeta,
) -> Result<PublishOutcome> {
    for rel in exclude_rel {
        let p = stage.join(rel);
        if p.is_dir() {
            let _ = fs::remove_dir_all(&p);
        } else {
            let _ = fs::remove_file(&p);
        }
    }
    let outputs = record_tree(stage)?;
    publish(stage, target, true, outputs, meta)
}

/// Publish the finished file `stage` as `target`. `stage` is consumed. `meta` is recorded in the
/// seal.
pub fn publish_file(stage: &Path, target: &Path, meta: PublishMeta) -> Result<PublishOutcome> {
    let size = fs::metadata(stage)
        .with_context(|| format!("stat {}", stage.display()))?
        .len();
    let outputs = vec![OutputRecord {
        rel_path: String::new(),
        size,
    }];
    publish(stage, target, false, outputs, meta)
}

fn publish(
    stage: &Path,
    target: &Path,
    dir: bool,
    outputs: Vec<OutputRecord>,
    meta: PublishMeta,
) -> Result<PublishOutcome> {
    let parent = target
        .parent()
        .with_context(|| format!("CAS target {} has no parent", target.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let lock = gate::publish_lock(parent)
        .with_context(|| format!("locking {} for publishing", parent.display()))?;
    let mut replaced = None;
    let mut aside = None;
    match check(target) {
        EntryState::Valid => {
            drop(lock);
            remove_any(stage);
            return Ok(PublishOutcome::KeptExisting);
        }
        EntryState::Missing => {}
        EntryState::Unsealed => {
            aside = move_aside(target, "unsealed entry replaced on publish")?;
            replaced = Some("unsealed".to_string());
        }
        EntryState::Invalid(reason) => {
            aside = move_aside(target, &reason)?;
            replaced = Some(reason);
        }
    }
    let bytes = outputs.iter().map(|o| o.size).sum();
    let result = match fs::rename(stage, target) {
        Ok(()) => write_seal(target, dir, outputs, meta).map(|()| match replaced {
            Some(reason) => PublishOutcome::Replaced { reason },
            None => PublishOutcome::Published,
        }),
        // A writer that does not take the lock (an older xcloom) got there first: keep theirs
        // when it is valid.
        Err(_) if check(target) == EntryState::Valid => Ok(PublishOutcome::KeptExisting),
        Err(err) => Err(err).with_context(|| format!("publishing CAS entry {}", target.display())),
    };
    drop(lock);
    if !matches!(
        result,
        Ok(PublishOutcome::Published | PublishOutcome::Replaced { .. })
    ) {
        remove_any(stage);
    }
    if let Some(aside) = aside {
        remove_any(&aside);
    }
    if matches!(
        result,
        Ok(PublishOutcome::Published | PublishOutcome::Replaced { .. })
    ) {
        opt_trace::push_cas(CasOp::Put, target, Some(bytes), meta);
    }
    result
}

fn write_seal(
    target: &Path,
    dir: bool,
    outputs: Vec<OutputRecord>,
    meta: PublishMeta,
) -> Result<()> {
    let seal = Seal {
        format: SEAL_FORMAT,
        producer: env!("CARGO_PKG_VERSION").to_string(),
        created_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        dir,
        outputs,
        producer_wall_ms: meta.producer_wall_ms,
        producer_outputs: meta.producer_outputs,
    };
    let path = seal_path(target);
    let tmp = path.with_file_name(format!(
        ".tmp-seal-{}-{}",
        std::process::id(),
        NEXT_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&tmp, serde_json::to_vec(&seal)?)
        .with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, &path).with_context(|| format!("writing seal {}", path.display()))
}

/// Publish `alias` as a hard link to the valid file entry `existing` (two keys that resolve to the
/// same bytes), carrying over its producer cost. Returns `false`, writing nothing, when `existing`
/// is not a valid entry.
pub fn alias_file(existing: &Path, alias: &Path) -> Result<bool> {
    let (EntryState::Valid, info) = inspect(existing) else {
        return Ok(false);
    };
    let stage = alias.with_file_name(format!(
        ".tmp-alias-{}-{}",
        std::process::id(),
        NEXT_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::hard_link(existing, &stage)
        .with_context(|| format!("linking {} -> {}", existing.display(), stage.display()))?;
    publish_file(&stage, alias, info.unwrap_or_default().meta)?;
    Ok(true)
}

/// Move the entry at `entry` (and its seal) aside, then delete it. Readers holding open files
/// keep them; new lookups see a miss.
pub fn quarantine(entry: &Path, reason: &str) -> Result<()> {
    let Some(parent) = entry.parent() else {
        return Ok(());
    };
    if fs::symlink_metadata(parent).is_err() {
        return Ok(());
    }
    let lock = gate::publish_lock(parent)
        .with_context(|| format!("locking {} for quarantine", parent.display()))?;
    let aside = move_aside(entry, reason)?;
    drop(lock);
    if let Some(aside) = aside {
        remove_any(&aside);
    }
    Ok(())
}

/// Rename the entry out of its path, then remove its seal: a seal removed first would leave an
/// invalid entry in place reading as `Unsealed`, which readers accept. The caller holds the
/// directory's publish lock and deletes the returned path after releasing it.
fn move_aside(entry: &Path, reason: &str) -> Result<Option<PathBuf>> {
    if std::env::var_os("XCLOOM_CAS_TRACE").is_some() {
        eprintln!("xcloom cas: quarantine {} ({reason})", entry.display());
    }
    let seal = seal_path(entry);
    let aside = entry.with_file_name(format!(
        "{QUARANTINE_PREFIX}{}-{}-{}",
        std::process::id(),
        NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
        entry
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("entry")
    ));
    let moved = match fs::rename(entry, &aside) {
        Ok(()) => {
            QUARANTINED.fetch_add(1, Ordering::Relaxed);
            Some(aside)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(err).with_context(|| format!("quarantining {}", entry.display()));
        }
    };
    let _ = fs::remove_file(&seal);
    Ok(moved)
}

/// Record a cache hit: refresh the seal's mtime at most once an hour so mtime-ordered collection
/// (which reads the newer of entry and seal) keeps recently used entries. The entry itself is not
/// touched, so stat-based content hashes of its files stay valid.
pub fn note_hit(entry: &Path) {
    let seal = seal_path(entry);
    let stale = fs::metadata(&seal)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age.as_secs() >= 3600);
    if stale && let Ok(f) = fs::OpenOptions::new().write(true).open(&seal) {
        let _ = f.set_modified(SystemTime::now());
    }
}

/// Bump the entry's modification time (best effort) so mtime-ordered collection sees a hit as a
/// recent use.
pub fn touch(entry: &Path) {
    if let Ok(f) = fs::File::open(entry) {
        let _ = f.set_modified(SystemTime::now());
    }
}

/// Clone a valid entry (or one file inside it) into a build-private path, so tools never read
/// from a cache root another build may replace. The copy is APFS `clonefile(2)` where possible.
pub fn materialize(src: &Path, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    if fs::symlink_metadata(dest).is_ok() {
        remove_any(dest);
    }
    crate::fs_clone::clone_or_copy_entry(src, dest)
}

fn remove_any(path: &Path) {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => {
            let _ = fs::remove_dir_all(path);
        }
        Ok(_) => {
            let _ = fs::remove_file(path);
        }
        Err(_) => {}
    }
}

fn display_rel(rel: &str) -> &str {
    if rel.is_empty() {
        "entry file"
    } else {
        rel
    }
}

/// Regular files under `dir` with their sizes, relative paths sorted. Symlinks are recorded as
/// zero-size outputs only when they resolve to a file; directories are walked.
fn record_tree(dir: &Path) -> Result<Vec<OutputRecord>> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((cur, rel)) = stack.pop() {
        for ent in fs::read_dir(&cur).with_context(|| format!("reading {}", cur.display()))? {
            let ent = ent?;
            let name = ent.file_name().to_string_lossy().into_owned();
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let ft = ent.file_type()?;
            if ft.is_dir() {
                stack.push((ent.path(), child_rel));
            } else if ft.is_file() {
                out.push(OutputRecord {
                    rel_path: child_rel,
                    size: ent.metadata()?.len(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(out)
}

#[cfg(test)]
mod tests;
