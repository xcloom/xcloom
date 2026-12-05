//! Opaque-body erasure for hot-ready builds and their patches.
//!
//! A SwiftUI `var body: some View` getter returns a type the compiler derives from the view tree,
//! so turning a `Text` into a `VStack { HStack { ... } }` changes that type and its metadata, and
//! a patch built from the edit no longer matches the running app. Built through `AnyView`
//! (`xcloom_branches::stage_swift_with_opaque_body_erasure`), the getter keeps one type across
//! such edits and they hot-patch.
//!
//! The rewrite never touches the user's tree. Builds and patches use a mirror under
//! `<cache_root>/hot-opaque-stage/<repo_id>`: Swift files holding a SwiftUI body are rewritten
//! into it, every other file is cloned (APFS `clonefile(2)`, else copied), `.git` is a symlink to
//! the repo's, and a sync only touches files whose size or modification time changed. The rewrite
//! keeps line numbers, and paths in diagnostics are mapped back to the repo. When the mirror
//! cannot be synced or its build fails, the build runs from the repo and one warning line says so.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use xcloom_worker::{run_local_pipeline, LocalBuildOptions};

/// Directories left out of the mirror: VCS data, build products and xcloom's own state.
const MIRROR_SKIP_DIRS: &[&str] = &[".git", ".build", "DerivedData", ".xcloom", ".swiftpm-cache"];

/// Third-party sources: cloned unchanged (their bodies are not the user's edits) and not walked
/// by the sync before each patch.
const THIRD_PARTY_DIRS: &[&str] = &[
    "Pods",
    "Carthage",
    "SourcePackages",
    "checkouts",
    "vendor",
    "Vendor",
    "target",
];

fn is_third_party(rel: &Path) -> bool {
    rel.components()
        .any(|c| THIRD_PARTY_DIRS.iter().any(|d| c.as_os_str() == *d))
}

/// What a sync looks at: everything (before a build) or first-party files only (before a patch,
/// which never changes third-party code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncScope {
    All,
    FirstParty,
}

/// The mirror for `repo_real` (it may not exist yet).
pub(crate) fn opaque_stage_root(repo_real: &Path) -> PathBuf {
    let canon = fs::canonicalize(repo_real).unwrap_or_else(|_| repo_real.to_path_buf());
    xcloom_core::cache_root::cache_root()
        .join("hot-opaque-stage")
        .join(xcloom_core::config::repo_id_for_dir(&canon))
}

fn manifest_path(stage_root: &Path) -> PathBuf {
    let name = stage_root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    stage_root.with_file_name(format!("{name}.manifest.json"))
}

/// Whether hot-ready builds of `repo_real` go through the mirror: native projects only (a
/// `node_modules` tree is not mirrored), and not when `XCLOOM_LOCAL_DERIVED_DATA_DIR` would give
/// the mirror the repo's own derived data and hot index.
pub(crate) fn opaque_stage_applies(repo_real: &Path) -> bool {
    let shared_dd = std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    // A React Native app's `ios/` sits next to its `node_modules`.
    let rn_parent = repo_real
        .parent()
        .is_some_and(|p| p.join("node_modules").exists());
    !shared_dd
        && !rn_parent
        && !repo_real.join("node_modules").exists()
        && !repo_real.join("pubspec.yaml").exists()
        && std::env::var_os("XCLOOM_HOT_NO_OPAQUE_STAGE").is_none()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct SourceStamp {
    len: u64,
    mtime_ns: i128,
    symlink: bool,
}

fn stamp(meta: &fs::Metadata) -> SourceStamp {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos() as i128);
    SourceStamp {
        len: meta.len(),
        mtime_ns,
        symlink: meta.file_type().is_symlink(),
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StageManifest {
    files: BTreeMap<PathBuf, SourceStamp>,
    /// Swift files whose mirror copy has a body rewritten to `AnyView`.
    #[serde(default)]
    rewritten: BTreeMap<PathBuf, usize>,
}

/// What a sync did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct StageSync {
    pub(crate) written: usize,
    pub(crate) removed: usize,
    /// Swift files in the mirror with at least one `AnyView` body.
    pub(crate) rewritten_files: usize,
}

/// Regular files and symlinks under `root`, relative, skipping [`MIRROR_SKIP_DIRS`] (and
/// [`THIRD_PARTY_DIRS`] for [`SyncScope::FirstParty`]).
fn walk_sources(root: &Path, scope: SyncScope) -> Result<BTreeMap<PathBuf, SourceStamp>> {
    let mut out = BTreeMap::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(rel_dir) = pending.pop() {
        let abs = root.join(&rel_dir);
        for item in fs::read_dir(&abs).with_context(|| format!("listing {}", abs.display()))? {
            let item = item?;
            let name = item.file_name();
            let rel = rel_dir.join(&name);
            let meta = fs::symlink_metadata(item.path())?;
            if meta.is_dir() {
                let third_party =
                    scope == SyncScope::FirstParty && THIRD_PARTY_DIRS.iter().any(|s| name == *s);
                if !third_party && !MIRROR_SKIP_DIRS.iter().any(|s| name == *s) {
                    pending.push(rel);
                }
            } else if meta.is_file() || meta.file_type().is_symlink() {
                out.insert(rel, stamp(&meta));
            }
        }
    }
    Ok(out)
}

/// Write `rel` from the repo into the mirror through a temporary and a rename, so a build or
/// patch reading the mirror sees the old entry or the new one: first-party Swift through the
/// opaque-body rewrite (a file it cannot parse is cloned unchanged), symlinks as the same link,
/// anything else cloned. Returns the number of rewritten bodies.
fn write_mirror_entry(
    repo: &Path,
    stage: &Path,
    rel: &Path,
    symlink: bool,
    seq: usize,
) -> Result<usize> {
    let src = repo.join(rel);
    let dst = stage.join(rel);
    let parent = dst.parent().context("mirror entry without a parent")?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".xos-{}-{seq}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut rewritten = 0;
    if symlink {
        let target = fs::read_link(&src)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &tmp)?;
        #[cfg(not(unix))]
        anyhow::bail!("symlink {} is not supported here", target.display());
    } else {
        let rewrite =
            rel.extension().and_then(|e| e.to_str()) == Some("swift") && !is_third_party(rel);
        match rewrite.then(|| xcloom_branches::stage_swift_with_opaque_body_erasure(&src, &tmp)) {
            Some(Ok(rw)) => rewritten = rw.rewritten_count,
            _ => {
                let _ = fs::remove_file(&tmp);
                xcloom_core::fs_safe::apfs_clone_or_copy(&src, &tmp)?;
            }
        }
    }
    if fs::symlink_metadata(&dst).is_ok_and(|m| m.is_dir()) {
        fs::remove_dir_all(&dst)?;
    }
    if let Err(err) = fs::rename(&tmp, &dst) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("replacing {}", dst.display()));
    }
    Ok(rewritten)
}

/// Remove `rel` from the mirror and every directory it leaves empty, up to the mirror root.
fn remove_mirror_entry(stage: &Path, rel: &Path) {
    let _ = fs::remove_file(stage.join(rel));
    let mut dir = rel.parent();
    while let Some(d) = dir.filter(|d| !d.as_os_str().is_empty()) {
        if fs::remove_dir(stage.join(d)).is_err() {
            break;
        }
        dir = d.parent();
    }
}

/// Bring the mirror of `repo_real` up to date before a build; only entries whose size,
/// modification time or kind changed are written again.
pub(crate) fn sync_opaque_stage(repo_real: &Path) -> Result<(PathBuf, StageSync)> {
    sync_stage(repo_real, SyncScope::All)
}

fn sync_stage(repo_real: &Path, scope: SyncScope) -> Result<(PathBuf, StageSync)> {
    let repo = fs::canonicalize(repo_real).unwrap_or_else(|_| repo_real.to_path_buf());
    let stage = opaque_stage_root(&repo);
    let sync = sync_into(&repo, &stage, scope)?;
    Ok((stage, sync))
}

fn sync_into(repo: &Path, stage: &Path, scope: SyncScope) -> Result<StageSync> {
    fs::create_dir_all(stage)?;
    // One sync per mirror at a time (`xcloom dev` and a `xcloom hot --hook` may overlap).
    let lock_dir = stage.with_file_name(format!(
        "{}.lock",
        stage
            .file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default()
    ));
    fs::create_dir_all(&lock_dir)?;
    let _lock = xcloom_core::cas_entry::gate::publish_lock(&lock_dir)
        .with_context(|| format!("locking {}", lock_dir.display()))?;
    let mpath = manifest_path(stage);
    let mut manifest: StageManifest = fs::read(&mpath)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let sources = walk_sources(repo, scope)?;
    let mut sync = StageSync::default();
    // Removals first: a file replaced by a directory of the same name (or the reverse) is gone
    // before its successor is written.
    let gone: Vec<PathBuf> = manifest
        .files
        .keys()
        .filter(|rel| {
            !sources.contains_key(*rel) && (scope == SyncScope::All || !is_third_party(rel))
        })
        .cloned()
        .collect();
    for rel in gone {
        remove_mirror_entry(stage, &rel);
        manifest.files.remove(&rel);
        manifest.rewritten.remove(&rel);
        sync.removed += 1;
    }
    for (seq, (rel, st)) in sources.iter().enumerate() {
        if manifest.files.get(rel) == Some(st) && stage.join(rel).symlink_metadata().is_ok() {
            continue;
        }
        let n = write_mirror_entry(repo, stage, rel, st.symlink, seq)?;
        if n > 0 {
            manifest.rewritten.insert(rel.clone(), n);
        } else {
            manifest.rewritten.remove(rel);
        }
        manifest.files.insert(rel.clone(), *st);
        sync.written += 1;
    }
    // `.git` is shared, not copied: tools that read the commit see the repo's.
    let git_link = stage.join(".git");
    if repo.join(".git").exists() && fs::symlink_metadata(&git_link).is_err() {
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(repo.join(".git"), &git_link);
    }
    sync.rewritten_files = manifest.rewritten.len();
    if sync.written + sync.removed > 0 || !mpath.is_file() {
        let tmp = mpath.with_extension(format!("json.tmp.{}", std::process::id()));
        fs::write(&tmp, serde_json::to_vec(&manifest)?)?;
        fs::rename(&tmp, &mpath)?;
    }
    Ok(sync)
}

/// The mirror path of a repo path (`None` when `path` is outside the repo).
pub(crate) fn mirror_path(repo_real: &Path, stage_root: &Path, path: &Path) -> Option<PathBuf> {
    let repo = fs::canonicalize(repo_real).unwrap_or_else(|_| repo_real.to_path_buf());
    if !path.is_absolute() {
        return Some(stage_root.join(path));
    }
    // A file that no longer exists still canonicalizes through its directory (`/var` and
    // `/private/var` name the same place on macOS).
    let canon = fs::canonicalize(path).ok().or_else(|| {
        let dir = fs::canonicalize(path.parent()?).ok()?;
        Some(dir.join(path.file_name()?))
    });
    [canon.as_deref(), Some(path)]
        .into_iter()
        .flatten()
        .find_map(|p| {
            p.strip_prefix(&repo)
                .or_else(|_| p.strip_prefix(repo_real))
                .ok()
        })
        .map(|rel| stage_root.join(rel))
}

/// `text` with mirror paths replaced by repo paths (for diagnostics and messages).
pub(crate) fn unmirror_text(text: &str, stage_root: &Path, repo_real: &Path) -> String {
    let repo = fs::canonicalize(repo_real).unwrap_or_else(|_| repo_real.to_path_buf());
    let stage = stage_root.to_string_lossy();
    if stage.is_empty() {
        return text.to_string();
    }
    let canon_stage = fs::canonicalize(stage_root)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| stage.to_string());
    text.replace(&canon_stage, &repo.to_string_lossy())
        .replace(stage.as_ref(), &repo.to_string_lossy())
}

/// The newer of two hot indexes is the build the app runs: patches go to the mirror when its
/// index is at least as new as the repo's.
pub(crate) fn prefer_mirror_index(
    mirror_index: Option<SystemTime>,
    repo_index: Option<SystemTime>,
) -> bool {
    match (mirror_index, repo_index) {
        (Some(m), Some(r)) => m >= r,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

fn index_mtime(source_root: &Path) -> Option<SystemTime> {
    fs::metadata(
        crate::hot_reload_cli::resolve_direct_hot_work_dir(source_root).join("hot-index.json"),
    )
    .ok()?
    .modified()
    .ok()
}

/// Where patches for `repo_real` compile: the mirror (synced first) when the running app was
/// built from it, else the repo itself.
pub(crate) fn patch_source_root(repo_real: &Path) -> PathBuf {
    if !opaque_stage_applies(repo_real) {
        return repo_real.to_path_buf();
    }
    let stage = opaque_stage_root(repo_real);
    if !prefer_mirror_index(index_mtime(&stage), index_mtime(repo_real)) {
        return repo_real.to_path_buf();
    }
    match sync_stage(repo_real, SyncScope::FirstParty) {
        Ok((root, _)) => root,
        Err(err) => {
            eprintln!(
                "warning: hot patch: could not sync the opaque-body mirror ({err:#}); patching from the repo"
            );
            repo_real.to_path_buf()
        }
    }
}

/// Where a hot patch compiles: the repo, or the mirror the running app was built from, with
/// paths translated both ways.
pub(crate) struct PatchSource {
    repo: PathBuf,
    root: PathBuf,
}

impl PatchSource {
    pub(crate) fn for_repo(repo_real: &Path) -> Self {
        Self {
            repo: repo_real.to_path_buf(),
            root: patch_source_root(repo_real),
        }
    }

    fn is_mirror(&self) -> bool {
        self.root != self.repo
    }

    /// The Direct Engine work directory holding the index patches compile against.
    pub(crate) fn work_dir(&self) -> PathBuf {
        crate::hot_reload_cli::resolve_direct_hot_work_dir(&self.root)
    }

    /// `file` (a repo path, or empty for "every modified file") as the patch reads it.
    pub(crate) fn file(&self, file: &Path) -> PathBuf {
        if !self.is_mirror() || file.as_os_str().is_empty() {
            return file.to_path_buf();
        }
        mirror_path(&self.repo, &self.root, file).unwrap_or_else(|| file.to_path_buf())
    }

    fn to_repo(&self, path: &Path) -> PathBuf {
        let canon_root = fs::canonicalize(&self.root).unwrap_or_else(|_| self.root.clone());
        let repo = fs::canonicalize(&self.repo).unwrap_or_else(|_| self.repo.clone());
        path.strip_prefix(&canon_root)
            .or_else(|_| path.strip_prefix(&self.root))
            .map(|rel| repo.join(rel))
            .unwrap_or_else(|_| path.to_path_buf())
    }

    /// A patch result or error with the mirror's paths replaced by the repo's.
    pub(crate) fn to_repo_result(
        &self,
        res: Result<xcloom_direct::DirectHotPatchResult>,
    ) -> Result<xcloom_direct::DirectHotPatchResult> {
        if !self.is_mirror() {
            return res;
        }
        match res {
            Ok(mut r) => {
                r.source_file = self.to_repo(&r.source_file);
                r.compiled_files = r.compiled_files.iter().map(|p| self.to_repo(p)).collect();
                r.rebuild_reason = r
                    .rebuild_reason
                    .map(|s| unmirror_text(&s, &self.root, &self.repo));
                Ok(r)
            }
            Err(err) => Err(anyhow::anyhow!(
                "{}",
                unmirror_text(&format!("{err:#}"), &self.root, &self.repo)
            )),
        }
    }
}

/// A hot-ready build of `opts.repo_dir` through the mirror, falling back to the repo when the
/// mirror cannot be synced, has no SwiftUI body to rewrite, or its build fails. Returns the build
/// report and the directory it was built from.
pub(crate) async fn run_hot_ready_build(opts: LocalBuildOptions) -> Result<(Value, PathBuf)> {
    let repo = opts.repo_dir.clone();
    if opaque_stage_applies(&repo) {
        match sync_opaque_stage(&repo) {
            Ok((stage, sync)) if sync.rewritten_files > 0 => {
                let mut staged = opts.clone();
                staged.repo_dir = stage.clone();
                match run_local_pipeline(staged).await {
                    Ok(res) if res["status"].as_str() == Some("succeeded") => {
                        return Ok((res, stage));
                    }
                    Ok(res) => {
                        let why = res["error"]
                            .as_str()
                            .or_else(|| res["error"]["message"].as_str())
                            .unwrap_or("build failed");
                        eprintln!(
                            "warning: the AnyView-erased build failed ({}); building {} unchanged",
                            unmirror_text(why, &stage, &repo).lines().next().unwrap_or("build failed"),
                            repo.display()
                        );
                    }
                    Err(err) => eprintln!(
                        "warning: the AnyView-erased build failed ({}); building {} unchanged",
                        unmirror_text(&format!("{err:#}"), &stage, &repo)
                            .lines()
                            .next()
                            .unwrap_or("error"),
                        repo.display()
                    ),
                }
            }
            Ok(_) => {}
            Err(err) => eprintln!(
                "warning: could not prepare the AnyView-erased mirror ({err:#}); building {} unchanged",
                repo.display()
            ),
        }
    }
    let res = run_local_pipeline(opts).await?;
    if res["status"].as_str() == Some("succeeded") {
        let work_dir = |root: &Path| crate::hot_reload_cli::resolve_direct_hot_work_dir(root);
        if let Some(stale) =
            mirror_index_to_retire(&work_dir(&repo), &work_dir(&opaque_stage_root(&repo)))
        {
            let _ = fs::remove_file(stale);
        }
    }
    Ok((res, repo))
}

/// After a successful build from the repo the app runs the repo's code, so the mirror's hot index
/// (from an earlier AnyView build) must not be patched against: it is removed. Not when both
/// trees share one work directory (`XCLOOM_LOCAL_DERIVED_DATA_DIR`): that index is the repo's.
fn mirror_index_to_retire(repo_work_dir: &Path, mirror_work_dir: &Path) -> Option<PathBuf> {
    (repo_work_dir != mirror_work_dir).then(|| mirror_work_dir.join("hot-index.json"))
}

#[cfg(test)]
#[path = "hot_opaque_stage_tests.rs"]
mod tests;
