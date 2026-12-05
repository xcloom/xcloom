//! Delta install of a rebuilt `.app` onto a simulator that already has it.
//!
//! `simctl install` copies the whole bundle and re-registers it, a few seconds for a large app.
//! When the rebuild kept everything the system registers (every `Info.plist`, the entitlements,
//! the set of extensions), only the files whose bytes changed are cloned (APFS `clonefile(2)`,
//! else copied) over the installed container and the files the build no longer has are removed;
//! the caller then relaunches with `simctl launch --terminate-running-process`. Anything else,
//! and any failure on the way, falls back to a full `simctl install`. The report says which ran
//! (`install_mode`: `"delta"` or `"full"`).

use anyhow::{bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

/// How a rebuilt app reached the simulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum InstallMode {
    Delta,
    Full,
}

impl InstallMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            InstallMode::Delta => "delta",
            InstallMode::Full => "full",
        }
    }
}

/// One entry of a bundle tree, by path relative to the bundle root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Entry {
    Dir,
    File { len: u64, sha256: [u8; 32] },
    Symlink(PathBuf),
}

pub(crate) type BundleTree = BTreeMap<PathBuf, Entry>;

/// What a delta install changes in the installed bundle.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct DeltaPlan {
    /// Directories to create, parents first.
    pub(crate) create_dirs: Vec<PathBuf>,
    /// Files and symlinks to write (new or changed).
    pub(crate) replace: Vec<PathBuf>,
    /// Files, symlinks and then directories (children first) the build no longer has.
    pub(crate) remove: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DeltaDecision {
    Delta(DeltaPlan),
    Full(String),
}

/// Directories whose children are bundles the system registers on install.
const EXTENSION_DIRS: &[&str] = &[
    "PlugIns",
    "Extensions",
    "Watch",
    "AppClips",
    "SystemExtensions",
];

/// Files whose change the system only picks up on install: the `Info.plist` of the app and of
/// each nested app or extension bundle, provisioning profiles and entitlement files.
fn is_registration_file(rel: &Path) -> bool {
    let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name == "Info.plist" {
        let parent = rel.parent().unwrap_or(Path::new(""));
        let parent_name = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");
        return parent.as_os_str().is_empty()
            || parent_name.ends_with(".appex")
            || parent_name.ends_with(".app");
    }
    name == "embedded.mobileprovision" || name.ends_with(".xcent") || name == "iTunesMetadata.plist"
}

/// The registered bundle a path names when it is (or is directly) a child of an extension
/// directory: `PlugIns/Widget.appex`.
fn extension_bundle(rel: &Path) -> Option<PathBuf> {
    let mut parts = rel.components();
    let first = parts.next()?.as_os_str().to_str()?;
    let second = parts.next()?;
    EXTENSION_DIRS
        .contains(&first)
        .then(|| Path::new(first).join(second))
}

/// The innermost nested app or extension bundle holding `rel` (`PlugIns/W.appex`), if any.
fn nested_bundle(rel: &Path) -> Option<PathBuf> {
    let mut found = None;
    let mut acc = PathBuf::new();
    let parts: Vec<_> = rel.components().collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        acc.push(part);
        let name = part.as_os_str().to_string_lossy();
        if name.ends_with(".appex") || name.ends_with(".app") {
            found = Some(acc.clone());
        }
    }
    found
}

/// Decide between a delta and a full install. `entitlements_equal(bundle)` compares the
/// entitlements of the app (`""`) or of a nested app or extension bundle, which live in its
/// executable's signature: it is asked for the app when its executable changed and for each
/// nested bundle with a changed file. Without the main executable's name the decision is a full
/// install.
pub(crate) fn plan_delta(
    installed: &BundleTree,
    built: &BundleTree,
    main_executable: Option<&Path>,
    mut entitlements_equal: impl FnMut(&Path) -> bool,
) -> DeltaDecision {
    let Some(main_executable) = main_executable else {
        return DeltaDecision::Full("CFBundleExecutable could not be read".to_string());
    };
    let mut plan = DeltaPlan::default();
    let mut main_changed = false;
    let mut changed_bundles = std::collections::BTreeSet::new();
    for (rel, entry) in built {
        let same = installed.get(rel) == Some(entry);
        if same {
            continue;
        }
        if is_registration_file(rel) {
            return DeltaDecision::Full(format!("{} changed", rel.display()));
        }
        if !installed.contains_key(rel)
            && let Some(ext) = extension_bundle(rel)
            && !installed.contains_key(&ext)
        {
            return DeltaDecision::Full(format!("extension {} added", ext.display()));
        }
        if rel.as_path() == main_executable {
            main_changed = true;
        }
        if let Some(bundle) = nested_bundle(rel) {
            changed_bundles.insert(bundle);
        }
        match entry {
            Entry::Dir => {
                if installed.get(rel).is_some() {
                    // A file or symlink became a directory: remove it first.
                    plan.remove.push(rel.clone());
                }
                plan.create_dirs.push(rel.clone());
            }
            Entry::File { .. } | Entry::Symlink(_) => {
                if installed.get(rel) == Some(&Entry::Dir) {
                    return DeltaDecision::Full(format!("{} became a file", rel.display()));
                }
                plan.replace.push(rel.clone());
            }
        }
    }
    let mut removed_dirs = Vec::new();
    for (rel, entry) in installed {
        if built.contains_key(rel) {
            continue;
        }
        if is_registration_file(rel) {
            return DeltaDecision::Full(format!("{} removed", rel.display()));
        }
        if let Some(ext) = extension_bundle(rel)
            && !built.contains_key(&ext)
        {
            return DeltaDecision::Full(format!("extension {} removed", ext.display()));
        }
        match entry {
            Entry::Dir => removed_dirs.push(rel.clone()),
            _ => plan.remove.push(rel.clone()),
        }
    }
    // Children before parents.
    removed_dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    plan.remove.extend(removed_dirs);
    plan.create_dirs.sort_by_key(|p| p.components().count());
    if main_changed && !entitlements_equal(Path::new("")) {
        return DeltaDecision::Full("entitlements changed".to_string());
    }
    for bundle in &changed_bundles {
        if !entitlements_equal(bundle) {
            return DeltaDecision::Full(format!("entitlements of {} changed", bundle.display()));
        }
    }
    DeltaDecision::Delta(plan)
}

/// `(device, inode, size, mtime seconds, mtime nanoseconds)` of a file.
type FileKey = (u64, u64, u64, i64, i64);

/// Content hashes by [`FileKey`], for the life of the process: a dev session rehashes only files
/// a build or an install rewrote.
fn hash_cache() -> &'static Mutex<HashMap<FileKey, [u8; 32]>> {
    static CACHE: OnceLock<Mutex<HashMap<FileKey, [u8; 32]>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn file_sha256(path: &Path, meta: &fs::Metadata) -> Result<[u8; 32]> {
    #[cfg(unix)]
    let key = {
        use std::os::unix::fs::MetadataExt;
        Some((
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
        ))
    };
    #[cfg(not(unix))]
    let key: Option<FileKey> = {
        let _ = meta;
        None
    };
    if let Some(k) = key
        && let Some(h) = hash_cache().lock().ok().and_then(|c| c.get(&k).copied())
    {
        return Ok(h);
    }
    let mut file = fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).with_context(|| format!("reading {}", path.display()))?;
    let digest: [u8; 32] = hasher.finalize().into();
    if let Some(k) = key
        && let Ok(mut c) = hash_cache().lock()
    {
        if c.len() > 200_000 {
            c.clear();
        }
        c.insert(k, digest);
    }
    Ok(digest)
}

/// Every directory, regular file and symlink under `root` (symlinks are not followed).
pub(crate) fn scan_bundle(root: &Path) -> Result<BundleTree> {
    let mut tree = BundleTree::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(rel_dir) = pending.pop() {
        let abs_dir = root.join(&rel_dir);
        for item in
            fs::read_dir(&abs_dir).with_context(|| format!("listing {}", abs_dir.display()))?
        {
            let item = item?;
            let rel = rel_dir.join(item.file_name());
            let meta = fs::symlink_metadata(item.path())?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                tree.insert(rel, Entry::Symlink(fs::read_link(item.path())?));
            } else if ft.is_dir() {
                tree.insert(rel.clone(), Entry::Dir);
                pending.push(rel);
            } else if ft.is_file() {
                let sha256 = file_sha256(&item.path(), &meta)?;
                tree.insert(
                    rel,
                    Entry::File {
                        len: meta.len(),
                        sha256,
                    },
                );
            } else {
                bail!("unexpected file type in bundle: {}", item.path().display());
            }
        }
    }
    Ok(tree)
}

/// Apply `plan` to the installed bundle at `container` from the built bundle at `built`. Each
/// file is cloned to a sibling temporary and renamed over its target, so a reader sees the old
/// or the new file, never a partial one. An error leaves the bundle part-updated; callers then
/// run a full install, which replaces the whole bundle.
pub(crate) fn apply_delta(container: &Path, built: &Path, plan: &DeltaPlan) -> Result<u64> {
    let mut bytes = 0u64;
    for rel in &plan.remove {
        let target = container.join(rel);
        let meta = match fs::symlink_metadata(&target) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err).with_context(|| format!("inspecting {}", target.display()))
            }
        };
        if meta.is_dir() {
            fs::remove_dir(&target).with_context(|| format!("removing {}", target.display()))?;
        } else {
            fs::remove_file(&target).with_context(|| format!("removing {}", target.display()))?;
        }
    }
    for rel in &plan.create_dirs {
        let target = container.join(rel);
        fs::create_dir_all(&target).with_context(|| format!("creating {}", target.display()))?;
    }
    for (seq, rel) in plan.replace.iter().enumerate() {
        let src = built.join(rel);
        let dst = container.join(rel);
        let parent = dst.parent().context("bundle entry without a parent")?;
        // Short, so a long file name cannot push it past NAME_MAX.
        let tmp = parent.join(format!(".xcd-{}-{seq}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let meta = fs::symlink_metadata(&src)?;
        if meta.file_type().is_symlink() {
            let link = fs::read_link(&src)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&link, &tmp)
                .with_context(|| format!("creating symlink {}", tmp.display()))?;
            #[cfg(not(unix))]
            bail!("symlinks are not supported here: {}", link.display());
        } else {
            xcloom_core::fs_safe::apfs_clone_or_copy(&src, &tmp)?;
            bytes += meta.len();
        }
        if let Err(err) = fs::rename(&tmp, &dst) {
            let _ = fs::remove_file(&tmp);
            return Err(err).with_context(|| format!("replacing {}", dst.display()));
        }
    }
    Ok(bytes)
}

/// The bundle's main executable, relative to the bundle root, from its `Info.plist`.
fn main_executable(bundle: &Path) -> Option<PathBuf> {
    let (plist, _) =
        xcloom_core::plist_ext::read_plist_preserving_format(&bundle.join("Info.plist")).ok()?;
    plist
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// What [`install_on_simulator`] did.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct InstallReport {
    pub(crate) install_mode: InstallMode,
    /// Why a full install ran (`None` for a delta).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) full_reason: Option<String>,
    pub(crate) files_replaced: usize,
    pub(crate) files_removed: usize,
    pub(crate) bytes_written: u64,
    pub(crate) install_ms: f64,
}

/// Plan a delta from the installed container to `built`, or say why it must be a full install.
pub(crate) fn decide_for_container(container: &Path, built: &Path) -> Result<DeltaDecision> {
    let installed = scan_bundle(container)?;
    let built_tree = scan_bundle(built)?;
    let exe = main_executable(built);
    Ok(plan_delta(
        &installed,
        &built_tree,
        exe.as_deref(),
        |bundle| {
            xcloom_sign::read_embedded_entitlements(&container.join(bundle))
                == xcloom_sign::read_embedded_entitlements(&built.join(bundle))
        },
    ))
}

/// Put the rebuilt `app` onto simulator `udid`: a delta over the installed container when only
/// file contents changed, else `simctl install`. The caller relaunches it with `simctl launch
/// --terminate-running-process`, which stops the old process: each file is replaced by a rename,
/// so until then the old process keeps the files it has open.
pub(crate) fn install_on_simulator(
    udid: &str,
    bundle_id: &str,
    app: &Path,
) -> Result<InstallReport> {
    let started = Instant::now();
    let full = |reason: String| -> Result<InstallReport> {
        // A full install moves the app to a new container.
        forget_container(udid, bundle_id);
        xcloom_sim::sim_install_app(udid, app)?;
        Ok(InstallReport {
            install_mode: InstallMode::Full,
            full_reason: Some(reason),
            files_replaced: 0,
            files_removed: 0,
            bytes_written: 0,
            install_ms: started.elapsed().as_secs_f64() * 1000.0,
        })
    };
    if bundle_id.trim().is_empty() {
        return full("no bundle identifier".to_string());
    }
    let container = match installed_container(udid, bundle_id) {
        Ok(path) => path,
        Err(err) => return full(format!("not installed yet ({err:#})")),
    };
    let plan = match decide_for_container(&container, app) {
        Ok(DeltaDecision::Delta(plan)) => plan,
        Ok(DeltaDecision::Full(reason)) => return full(reason),
        Err(err) => return full(format!("comparing bundles failed ({err:#})")),
    };
    match apply_delta(&container, app, &plan) {
        Ok(bytes_written) => Ok(InstallReport {
            install_mode: InstallMode::Delta,
            full_reason: None,
            files_replaced: plan.replace.len(),
            files_removed: plan.remove.len(),
            bytes_written,
            install_ms: started.elapsed().as_secs_f64() * 1000.0,
        }),
        Err(err) => full(format!("delta failed ({err:#})")),
    }
}

/// The installed `.app` directory: the remembered one while it still holds an `Info.plist`.
fn installed_container(udid: &str, bundle_id: &str) -> Result<PathBuf> {
    let key = (udid.to_string(), bundle_id.to_string());
    if let Some(path) = container_cache()
        .lock()
        .ok()
        .and_then(|c| c.get(&key).cloned())
        && path.join("Info.plist").is_file()
    {
        return Ok(path);
    }
    let path = query_container(udid, bundle_id)?;
    if let Ok(mut c) = container_cache().lock() {
        c.insert(key, path.clone());
    }
    Ok(path)
}

/// Installed containers by `(udid, bundle_id)` for the life of the process: a container stays
/// where it is until the app is installed again, and asking `simctl` costs about 180 ms.
fn container_cache() -> &'static Mutex<HashMap<(String, String), PathBuf>> {
    static CACHE: OnceLock<Mutex<HashMap<(String, String), PathBuf>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn forget_container(udid: &str, bundle_id: &str) {
    if let Ok(mut c) = container_cache().lock() {
        c.remove(&(udid.to_string(), bundle_id.to_string()));
    }
}

/// `simctl get_app_container <udid> <bundle_id> app`.
fn query_container(udid: &str, bundle_id: &str) -> Result<PathBuf> {
    let out = xcloom_core::simctl_runner::SimctlCommand::get_app_container(udid, bundle_id, "app")
        .output()?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    if !path.is_dir() {
        bail!("container {} is not a directory", path.display());
    }
    Ok(path)
}

#[cfg(test)]
#[path = "sim_delta_install_tests.rs"]
mod tests;
