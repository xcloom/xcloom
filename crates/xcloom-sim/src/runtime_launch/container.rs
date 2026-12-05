//! CoreSimulator app data container path validation and APFS clonefile hydration.

#[cfg(target_os = "macos")]
use super::launch_env::validate_bundle_id;
#[cfg(target_os = "macos")]
use super::XCRUN_BIN;
use crate::udid::validate_explicit_sim_udid as validate_udid;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

/// Validate that a CoreSimulator app data container path is strictly confined inside
/// `.../CoreSimulator/Devices/<udid>/data/Containers/Data/Application/<app_uuid>` with zero
/// `..` traversal components.
pub fn validate_simulator_data_container_path(
    udid: &str,
    container_path: &Path,
) -> Result<PathBuf> {
    let udid = validate_udid(udid)?;
    let raw = container_path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("container path must be valid UTF-8"))?;
    if !raw.starts_with('/') {
        bail!("simulator data container path '{raw}' must be absolute");
    }

    let mut segments = Vec::new();
    for comp in container_path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(part) => {
                let s = part
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF-8 segment in container path"))?;
                segments.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                bail!("simulator data container path '{raw}' must not contain '..'");
            }
            Component::Prefix(_) => {
                bail!("unsupported path prefix in simulator container path '{raw}'");
            }
        }
    }

    let cs_idx = segments
        .iter()
        .position(|&s| s == "CoreSimulator")
        .ok_or_else(|| {
            anyhow::anyhow!(
                "container path '{raw}' is outside CoreSimulator/Devices/{udid}/data/Containers/Data/Application/"
            )
        })?;

    let tail = &segments[cs_idx..];
    if tail.len() != 8
        || tail[0] != "CoreSimulator"
        || tail[1] != "Devices"
        || !tail[2].eq_ignore_ascii_case(udid)
        || tail[3] != "data"
        || tail[4] != "Containers"
        || tail[5] != "Data"
        || tail[6] != "Application"
        || tail[7].is_empty()
    {
        bail!(
            "container path '{raw}' violates confinement under CoreSimulator/Devices/{udid}/data/Containers/Data/Application/<app_uuid>"
        );
    }

    Ok(container_path.to_path_buf())
}

/// Summary of files hydrated into a simulator app data container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationReport {
    pub udid: String,
    pub bundle_id: String,
    pub container_path: PathBuf,
    pub hydrated_roots: Vec<String>,
    pub files_hydrated: usize,
    pub clonefile_count: usize,
    pub copy_fallback_count: usize,
}

/// Mutable state subdirectories cleared by [`clear_app_data_container_contents`] (contents
/// removed while preserving each directory itself).
///
/// Only the app's own data container is touched. State stored outside it survives a clear:
/// Keychain items (the simulator-wide `keychain-2-debug.db`) and App Group containers
/// (`data/Containers/Shared/AppGroup/...`) are not cleared.
pub const MUTABLE_APP_STATE_SUBDIRS: &[&str] = &[
    "Library/Preferences",
    "Documents",
    "Library/Caches",
    "Library/Application Support",
    "Library/Cookies",
    "Library/WebKit",
    "Library/HTTPStorages",
    "Library/Saved Application State",
    "tmp",
];

/// Summary of mutable state cleared inside a confined CoreSimulator app data container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearAppContainerReport {
    pub container_path: PathBuf,
    pub cleared_subdirs: Vec<String>,
    pub removed_entries: usize,
    pub preferences_domains: Vec<String>,
}

fn verify_clear_tree_confined(dir: &Path, canonical_root: &Path) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting {}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            // A symlink inside a wiped subdirectory is never followed: the clear pass unlinks the
            // link itself (`remove_file`), so dangling or escaping targets stay untouched.
            continue;
        }
        if ft.is_dir() {
            let canon_dir = fs::canonicalize(&path)
                .with_context(|| format!("canonicalizing {}", path.display()))?;
            if !canon_dir.starts_with(canonical_root) {
                bail!(
                    "refusing to clear directory '{}' resolving outside app container '{}'",
                    path.display(),
                    canonical_root.display()
                );
            }
            verify_clear_tree_confined(&path, canonical_root)?;
        }
    }
    Ok(())
}

fn remove_dir_contents_confined(dir: &Path, canonical_root: &Path) -> Result<usize> {
    let mut removed = 0usize;
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting {}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_dir() {
            // `remove_file` on a symlink unlinks the link and never touches its target.
            fs::remove_file(&path).with_context(|| format!("removing file {}", path.display()))?;
            removed += 1;
        } else {
            let canon_dir = fs::canonicalize(&path)
                .with_context(|| format!("canonicalizing {}", path.display()))?;
            if !canon_dir.starts_with(canonical_root) {
                bail!(
                    "refusing to remove directory '{}' resolving outside app container '{}'",
                    path.display(),
                    canonical_root.display()
                );
            }
            removed += remove_dir_contents_confined(&path, canonical_root)?;
            fs::remove_dir(&path)
                .with_context(|| format!("removing directory {}", path.display()))?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn validate_clear_container_and_subdirs(
    udid: &str,
    container_path: &Path,
) -> Result<(PathBuf, Vec<(&'static str, PathBuf)>)> {
    validate_simulator_data_container_path(udid, container_path)?;
    let root_meta = fs::symlink_metadata(container_path).with_context(|| {
        format!(
            "inspecting simulator app container {}",
            container_path.display()
        )
    })?;
    if root_meta.file_type().is_symlink() {
        bail!(
            "refusing to clear symlinked app data container '{}'",
            container_path.display()
        );
    }
    if !root_meta.file_type().is_dir() {
        bail!(
            "simulator app data container '{}' is not a directory",
            container_path.display()
        );
    }
    let canonical_container = fs::canonicalize(container_path)
        .with_context(|| format!("canonicalizing app container {}", container_path.display()))?;
    validate_simulator_data_container_path(udid, &canonical_container)?;

    let mut present_subdirs: Vec<(&'static str, PathBuf)> = Vec::new();
    for &rel in MUTABLE_APP_STATE_SUBDIRS {
        let mut cur = canonical_container.clone();
        let mut exists = true;
        for comp in Path::new(rel).components() {
            let Component::Normal(seg) = comp else {
                bail!("invalid mutable state subdir '{rel}'");
            };
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        bail!(
                            "refusing to clear through symlinked path '{}' inside app container",
                            cur.display()
                        );
                    }
                    if !meta.file_type().is_dir() {
                        bail!(
                            "expected directory at '{}' inside app container",
                            cur.display()
                        );
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    exists = false;
                    break;
                }
                Err(err) => {
                    return Err(err).with_context(|| format!("inspecting {}", cur.display()));
                }
            }
        }
        if exists {
            let canon_sub = fs::canonicalize(&cur)
                .with_context(|| format!("canonicalizing {}", cur.display()))?;
            if !canon_sub.starts_with(&canonical_container) {
                bail!(
                    "container subdir '{}' resolves outside '{}'",
                    cur.display(),
                    canonical_container.display()
                );
            }
            verify_clear_tree_confined(&canon_sub, &canonical_container)?;
            present_subdirs.push((rel, canon_sub));
        }
    }

    Ok((canonical_container, present_subdirs))
}

/// Clear the mutable app state subdirectories in [`MUTABLE_APP_STATE_SUBDIRS`] (`Library/Preferences`,
/// `Documents`, `Library/Caches`, `Library/Application Support`, `Library/Cookies`,
/// `Library/WebKit`, `Library/HTTPStorages`, `Library/Saved Application State`, `tmp`) inside a
/// strictly confined CoreSimulator app data container, preserving each subdirectory itself.
///
/// Fails closed before any deletion if the container path, a listed subdirectory, or a nested
/// directory is a symlink or resolves outside the container. Symlinks found inside a wiped
/// subdirectory are unlinked without being followed, whatever they point at.
///
/// Keychain items and App Group containers live outside the app data container and are not
/// cleared.
pub fn clear_app_data_container_contents(
    udid: &str,
    container_path: &Path,
) -> Result<ClearAppContainerReport> {
    let (canonical_container, present_subdirs) =
        validate_clear_container_and_subdirs(udid, container_path)?;

    let prefs_dir = canonical_container.join("Library").join("Preferences");
    let preferences_domains = if prefs_dir.is_dir() {
        super::user_defaults::list_preferences_dir_domains(&prefs_dir, None)?
    } else {
        Vec::new()
    };

    let mut cleared_subdirs = Vec::new();
    let mut removed_entries = 0usize;
    for (rel, sub_path) in present_subdirs {
        removed_entries += remove_dir_contents_confined(&sub_path, &canonical_container)?;
        cleared_subdirs.push(rel.to_string());
    }

    Ok(ClearAppContainerReport {
        container_path: canonical_container,
        cleared_subdirs,
        removed_entries,
        preferences_domains,
    })
}

#[cfg(target_os = "macos")]
fn run_simctl_defaults_delete_lenient(udid: &str, domain_arg: &std::ffi::OsStr) -> Result<()> {
    let out = Command::new(XCRUN_BIN)
        .args(["simctl", "spawn", udid, "defaults", "delete"])
        .arg(domain_arg)
        .output()
        .with_context(|| {
            format!(
                "running xcrun simctl spawn {udid} defaults delete {}",
                Path::new(domain_arg).display()
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let lower = stderr.to_ascii_lowercase();
        if !lower.contains("does not exist") && !lower.contains("not found") {
            bail!(
                "xcrun simctl spawn {udid} defaults delete {} failed ({}): {}",
                Path::new(domain_arg).display(),
                out.status,
                stderr.trim()
            );
        }
    }
    Ok(())
}

/// Terminate `bundle_id`, clear its confined CoreSimulator data container subdirectories, and
/// flush `cfprefsd` via `xcrun simctl spawn <udid> defaults delete` so cached `UserDefaults`
/// keys do not resurrect on relaunch. Keychain items and App Group containers are not cleared.
#[cfg(target_os = "macos")]
pub fn clear_sim_app_state(udid: &str, bundle_id: &str) -> Result<ClearAppContainerReport> {
    let udid = validate_udid(udid)?;
    let bundle_id = validate_bundle_id(bundle_id)?;

    if crate::terminate_sim_app_if_running(udid, bundle_id)? {
        std::thread::sleep(std::time::Duration::from_millis(crate::TERMINATE_SETTLE_MS));
    }

    let container = resolve_sim_app_data_container(udid, bundle_id)?;
    let (canonical_container, _) = validate_clear_container_and_subdirs(udid, &container)?;

    // Discover existing preference domains before wiping so cfprefsd evicts both the primary
    // bundle domain and any suite domains while their backing plists are still registered.
    let prefs_dir = canonical_container.join("Library").join("Preferences");
    let mut domains = std::collections::BTreeSet::new();
    domains.insert(bundle_id.to_string());
    if prefs_dir.is_dir() {
        for d in super::user_defaults::list_preferences_dir_domains(&prefs_dir, None)? {
            domains.insert(d);
        }
    }

    for domain in &domains {
        let plist_path = super::user_defaults::sim_user_defaults_plist_path_for_domain(
            udid,
            domain,
            &canonical_container,
        )?;
        run_simctl_defaults_delete_lenient(udid, plist_path.as_os_str())?;
    }
    run_simctl_defaults_delete_lenient(udid, std::ffi::OsStr::new(bundle_id))?;

    let mut report = clear_app_data_container_contents(udid, &canonical_container)?;
    report.preferences_domains = domains.into_iter().collect();

    // Flush bare bundle domain once more after container wipe in case cfprefsd repopulated cache.
    run_simctl_defaults_delete_lenient(udid, std::ffi::OsStr::new(bundle_id))?;
    Ok(report)
}

/// Non-macOS stub returning an explicit error when `xcrun simctl` is unavailable.
#[cfg(not(target_os = "macos"))]
pub fn clear_sim_app_state(_udid: &str, _bundle_id: &str) -> Result<ClearAppContainerReport> {
    bail!("clearing simulator app state requires macOS with xcrun simctl")
}

/// Counts produced by hydrating `Documents/` and `Library/` from a seed directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HydrationCounts {
    pub hydrated_roots: Vec<String>,
    pub files_hydrated: usize,
    pub clonefile_count: usize,
    pub copy_fallback_count: usize,
}

fn verify_seed_tree_no_symlinks(current: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(current)
        .with_context(|| format!("stat seed entry {}", current.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(current)
            .map(|t| t.display().to_string())
            .unwrap_or_else(|_| "<unreadable>".to_string());
        bail!(
            "symlink '{}' -> '{}' in seed directory is forbidden; container hydration never follows or copies symlinks",
            current.display(),
            target
        );
    }
    if ft.is_dir() {
        for entry in fs::read_dir(current)
            .with_context(|| format!("reading seed dir {}", current.display()))?
        {
            let entry = entry?;
            verify_seed_tree_no_symlinks(&entry.path())?;
        }
        return Ok(());
    }
    if !ft.is_file() {
        bail!(
            "unsupported non-regular seed entry '{}'; only regular files and directories are allowed",
            current.display()
        );
    }
    Ok(())
}

fn clone_or_copy_file_entry(src: &Path, dst: &Path, counts: &mut HydrationCounts) -> Result<()> {
    let meta =
        fs::symlink_metadata(src).with_context(|| format!("stat seed file {}", src.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to hydrate symlink '{}' into simulator container",
            src.display()
        );
    }
    if !meta.file_type().is_file() {
        bail!(
            "refusing to hydrate non-regular entry '{}' into simulator container",
            src.display()
        );
    }

    if let Ok(dst_meta) = fs::symlink_metadata(dst) {
        if dst_meta.file_type().is_dir() {
            bail!(
                "refusing to overwrite existing directory '{}' with seed file '{}'",
                dst.display(),
                src.display()
            );
        }
        if dst_meta.file_type().is_symlink() {
            bail!(
                "refusing to hydrate seed file '{}' over destination symlink '{}'",
                src.display(),
                dst.display()
            );
        }
        fs::remove_file(dst)
            .with_context(|| format!("removing existing file {}", dst.display()))?;
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating destination parent {}", parent.display()))?;
    }
    if xcloom_core::fs_clone::try_apfs_clonefile(src, dst) {
        counts.clonefile_count += 1;
        counts.files_hydrated += 1;
        return Ok(());
    }
    fs::copy(src, dst)
        .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
    fs::set_permissions(dst, meta.permissions())?;
    counts.copy_fallback_count += 1;
    counts.files_hydrated += 1;
    Ok(())
}

fn overlay_seed_dir(
    src_dir: &Path,
    dst_dir: &Path,
    container_root: &Path,
    counts: &mut HydrationCounts,
) -> Result<()> {
    let src_meta = fs::symlink_metadata(src_dir)
        .with_context(|| format!("stat seed dir {}", src_dir.display()))?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_dir() {
        bail!(
            "refusing to hydrate through symlink or non-directory seed entry '{}'",
            src_dir.display()
        );
    }
    if let Ok(dst_meta) = fs::symlink_metadata(dst_dir)
        && dst_meta.file_type().is_symlink()
    {
        bail!(
            "refusing to hydrate through destination symlink '{}'",
            dst_dir.display()
        );
    }
    fs::create_dir_all(dst_dir)
        .with_context(|| format!("creating destination dir {}", dst_dir.display()))?;
    let canonical_dst = fs::canonicalize(dst_dir)?;
    if !canonical_dst.starts_with(container_root) {
        bail!(
            "destination directory '{}' escapes container root '{}'",
            dst_dir.display(),
            container_root.display()
        );
    }

    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let child_src = entry.path();
        let child_dst = dst_dir.join(entry.file_name());
        let meta = fs::symlink_metadata(&child_src)?;
        if meta.file_type().is_symlink() {
            bail!(
                "symlink '{}' in seed directory is forbidden; container hydration never follows or copies symlinks",
                child_src.display()
            );
        }
        if meta.file_type().is_dir() {
            overlay_seed_dir(&child_src, &child_dst, container_root, counts)?;
        } else {
            clone_or_copy_file_entry(&child_src, &child_dst, counts)?;
        }
    }
    Ok(())
}

/// Hydrate `Documents/` and `Library/` from `seed_dir` into an already-validated `container_path`,
/// rejecting any symlink anywhere in the seed tree and using APFS `clonefile(2)` when available.
pub fn hydrate_container_dir(seed_dir: &Path, container_path: &Path) -> Result<HydrationCounts> {
    if !seed_dir.is_dir() {
        bail!("seed directory does not exist: {}", seed_dir.display());
    }
    if !container_path.is_dir() {
        bail!(
            "simulator container directory does not exist: {}",
            container_path.display()
        );
    }

    let canonical_container = fs::canonicalize(container_path)
        .with_context(|| format!("canonicalizing container {}", container_path.display()))?;

    let mut present_roots = Vec::new();
    for sub in ["Documents", "Library"] {
        let candidate = seed_dir.join(sub);
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            verify_seed_tree_no_symlinks(&candidate)?;
            if !meta.file_type().is_dir() {
                bail!("seed entry '{}' must be a directory", candidate.display());
            }
            present_roots.push(sub);
        }
    }

    if present_roots.is_empty() {
        bail!(
            "seed directory '{}' contains neither Documents/ nor Library/",
            seed_dir.display()
        );
    }

    let mut counts = HydrationCounts::default();
    for sub in present_roots {
        let src_sub = seed_dir.join(sub);
        let dst_sub = container_path.join(sub);
        overlay_seed_dir(&src_sub, &dst_sub, &canonical_container, &mut counts)?;
        counts.hydrated_roots.push(sub.to_string());
    }

    Ok(counts)
}

/// Resolve an installed simulator app's data container via `xcrun simctl get_app_container` and
/// verify strict path confinement under
/// `CoreSimulator/Devices/<udid>/data/Containers/Data/Application/<app_uuid>`.
#[cfg(target_os = "macos")]
pub fn resolve_sim_app_data_container(udid: &str, bundle_id: &str) -> Result<PathBuf> {
    let udid = validate_udid(udid)?;
    let bundle_id = validate_bundle_id(bundle_id)?;

    let out = Command::new(XCRUN_BIN)
        .args(["simctl", "get_app_container", udid, bundle_id, "data"])
        .output()
        .context("running xcrun simctl get_app_container")?;
    if !out.status.success() {
        bail!(
            "simctl get_app_container failed for {bundle_id} on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let container_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if container_str.is_empty() || container_str == "(null)" {
        bail!(
            "app '{bundle_id}' on {udid} has no sandboxed data container (simctl get_app_container returned '{container_str}')"
        );
    }
    let container_raw = PathBuf::from(&container_str);
    validate_simulator_data_container_path(udid, &container_raw)?;
    let canonical_container = fs::canonicalize(&container_raw)
        .with_context(|| format!("canonicalizing app container {}", container_raw.display()))?;
    validate_simulator_data_container_path(udid, &canonical_container)?;
    Ok(canonical_container)
}

/// Non-macOS stub returning an explicit error when `xcrun simctl` is unavailable.
#[cfg(not(target_os = "macos"))]
pub fn resolve_sim_app_data_container(_udid: &str, _bundle_id: &str) -> Result<PathBuf> {
    bail!("resolving simulator app data container requires macOS with xcrun simctl")
}

/// Alias for [`resolve_sim_app_data_container`].
pub fn get_simulator_app_data_container(udid: &str, bundle_id: &str) -> Result<PathBuf> {
    resolve_sim_app_data_container(udid, bundle_id)
}

/// Resolve an installed simulator app's data container via `xcrun simctl get_app_container`,
/// verify path confinement under `CoreSimulator/Devices/<udid>/data/Containers/Data/Application/`,
/// and hydrate `Documents/` and `Library/` from `seed_dir` using APFS `clonefile(2)`.
#[cfg(target_os = "macos")]
pub fn hydrate_simulator_app_container(
    udid: &str,
    bundle_id: &str,
    seed_dir: &Path,
) -> Result<HydrationReport> {
    let udid = validate_udid(udid)?;
    let bundle_id = validate_bundle_id(bundle_id)?;
    let canonical_container = resolve_sim_app_data_container(udid, bundle_id)?;

    let counts = hydrate_container_dir(seed_dir, &canonical_container)?;
    Ok(HydrationReport {
        udid: udid.to_string(),
        bundle_id: bundle_id.to_string(),
        container_path: canonical_container,
        hydrated_roots: counts.hydrated_roots,
        files_hydrated: counts.files_hydrated,
        clonefile_count: counts.clonefile_count,
        copy_fallback_count: counts.copy_fallback_count,
    })
}

/// Non-macOS stub returning an explicit error when `xcrun simctl` is unavailable.
#[cfg(not(target_os = "macos"))]
pub fn hydrate_simulator_app_container(
    _udid: &str,
    _bundle_id: &str,
    _seed_dir: &Path,
) -> Result<HydrationReport> {
    bail!("simulator container hydration requires macOS with xcrun simctl")
}
