//! APFS `clonefile(2)` volume matching, confined tree cloning, SHA-256 tree hashing, and keychain I/O.

use super::store::{next_staging_nonce, KEYCHAIN_DB_FILES};
#[cfg(target_os = "macos")]
use crate::runtime_launch::resolve_sim_app_data_container;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CowSnapshotStoreResolution {
    pub store_dir: PathBuf,
    pub relocated_for_cow: bool,
    pub same_volume_as_anchor: bool,
    pub note: Option<String>,
}

/// Default internal-volume root for relocated `ux explore` / `ux session` CoW working snapshots
/// (`<home_state_dir>/ux-cow-snapshots`), located on the same internal APFS volume as CoreSimulator
/// data containers so `clonefile(2)` succeeds even when `--out` or `--session-dir` is on an
/// external volume.
pub fn default_ux_cow_snapshots_root() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())?;
    Some(xcloom_core::cache_root::home_state_dir_in(Path::new(&home)).join("ux-cow-snapshots"))
}

/// Resolve an existing filesystem path on the same volume as a simulator's app data container.
#[cfg(target_os = "macos")]
pub fn sim_volume_anchor_for_app(udid: &str, bundle_id: &str) -> Option<PathBuf> {
    if let Ok(container) = resolve_sim_app_data_container(udid, bundle_id)
        && container.exists()
    {
        return Some(container);
    }
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    let devices_root = PathBuf::from(home)
        .join("Library")
        .join("Developer")
        .join("CoreSimulator")
        .join("Devices");
    let dev_data = devices_root.join(udid).join("data");
    if dev_data.exists() {
        return Some(dev_data);
    }
    let dev_dir = devices_root.join(udid);
    if dev_dir.exists() {
        return Some(dev_dir);
    }
    devices_root.exists().then_some(devices_root)
}

#[cfg(not(target_os = "macos"))]
pub fn sim_volume_anchor_for_app(_udid: &str, _bundle_id: &str) -> Option<PathBuf> {
    None
}

#[cfg(unix)]
pub(crate) fn filesystem_device_id_for_path(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let abs = if path.as_os_str().is_empty() {
        std::env::current_dir().ok()?
    } else if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut cur = abs.as_path();
    loop {
        if let Ok(meta) = fs::metadata(cur) {
            return Some(meta.dev());
        }
        cur = cur.parent()?;
    }
}

#[cfg(not(unix))]
pub(crate) fn filesystem_device_id_for_path(_path: &Path) -> Option<u64> {
    None
}

/// Marker file placed inside relocated `ux-explore-*` CoW working snapshot directories so
/// subsequent runs can sweep directories left behind by SIGKILLed explorer processes.
pub const COW_OWNER_PID_FILENAME: &str = ".owner.pid";

/// Compute the deterministic confined directory name under `ux-cow-snapshots/` for a given
/// namespace key (`"explore:..."` -> `ux-explore-<16hex>`, `"session:..."` -> `ux-session-<16hex>`).
pub fn cow_namespace_leaf(namespace_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(namespace_key.as_bytes());
    let hex_digest = hex::encode(hasher.finalize());
    let prefix = if namespace_key.starts_with("explore:") {
        "ux-explore"
    } else if namespace_key.starts_with("session:") {
        "ux-session"
    } else {
        "ux"
    };
    format!("{prefix}-{}", &hex_digest[..16])
}

/// Record the owning process PID inside a relocated `ux-explore-*` CoW snapshot directory so
/// crashed/SIGKILLed explore runs can be reclaimed by future runs.
pub fn write_cow_owner_pid(dir: &Path, pid: u32) -> Result<()> {
    crate::ux_explore::report::reject_symlink_components(dir, "CoW working snapshot store")?;
    fs::create_dir_all(dir)
        .with_context(|| format!("creating CoW working snapshot store {}", dir.display()))?;
    let marker = dir.join(COW_OWNER_PID_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&marker)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to write owner PID through symlink '{}'",
            marker.display()
        );
    }
    fs::write(&marker, format!("{pid}\n"))
        .with_context(|| format!("writing CoW owner PID marker {}", marker.display()))
}

#[cfg(unix)]
fn is_pid_confirmed_dead(pid: u32) -> bool {
    if pid <= 1 || pid > i32::MAX as u32 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(not(unix))]
fn is_pid_confirmed_dead(_pid: u32) -> bool {
    false
}

/// Remove orphaned relocated `ux-explore-*` working snapshot directories under `cow_root` whose
/// `.owner.pid` belongs to a confirmed-dead process (`ESRCH`). Never touches `ux-session-*`
/// directories, symlinks, or directories without a valid `.owner.pid`.
pub fn sweep_dead_ux_explore_cow_dirs(cow_root: &Path) -> usize {
    sweep_dead_ux_explore_cow_dirs_with(cow_root, is_pid_confirmed_dead)
}

pub(crate) fn sweep_dead_ux_explore_cow_dirs_with<F>(cow_root: &Path, is_dead: F) -> usize
where
    F: Fn(u32) -> bool,
{
    let Ok(root_meta) = fs::symlink_metadata(cow_root) else {
        return 0;
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return 0;
    }
    let Ok(canon_root) = fs::canonicalize(cow_root) else {
        return 0;
    };
    let Ok(entries) = fs::read_dir(&canon_root) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if !name_str.starts_with("ux-explore-") {
            continue;
        }
        let child = entry.path();
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let Ok(canon_child) = fs::canonicalize(&child) else {
            continue;
        };
        if canon_child.parent() != Some(canon_root.as_path()) {
            continue;
        }
        let marker = canon_child.join(COW_OWNER_PID_FILENAME);
        let Ok(marker_meta) = fs::symlink_metadata(&marker) else {
            continue;
        };
        if marker_meta.file_type().is_symlink() || !marker_meta.file_type().is_file() {
            continue;
        }
        let Ok(raw_pid) = fs::read_to_string(&marker) else {
            continue;
        };
        let Ok(pid) = raw_pid.trim().parse::<u32>() else {
            continue;
        };
        if is_dead(pid) && fs::remove_dir_all(&canon_child).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Pure, testable volume-matching resolver for CoW snapshot store placement.
pub(crate) fn resolve_cow_snapshot_store_dir_with_devs(
    preferred_dir: &Path,
    preferred_dev: Option<u64>,
    anchor_dev: Option<u64>,
    fallback_root: Option<&Path>,
    fallback_dev: Option<u64>,
    namespace_key: &str,
) -> CowSnapshotStoreResolution {
    let Some(adev) = anchor_dev else {
        return CowSnapshotStoreResolution {
            store_dir: preferred_dir.to_path_buf(),
            relocated_for_cow: false,
            same_volume_as_anchor: false,
            note: None,
        };
    };

    if preferred_dev == Some(adev) {
        return CowSnapshotStoreResolution {
            store_dir: preferred_dir.to_path_buf(),
            relocated_for_cow: false,
            same_volume_as_anchor: true,
            note: None,
        };
    }

    if let Some(fb_root) = fallback_root
        && fallback_dev == Some(adev)
    {
        let store_dir = fb_root.join(cow_namespace_leaf(namespace_key));
        return CowSnapshotStoreResolution {
                store_dir: store_dir.clone(),
                relocated_for_cow: true,
                same_volume_as_anchor: true,
                note: Some(format!(
                    "relocated CoW working snapshots from '{}' to '{}' on the simulator's APFS volume to avoid cross-volume EXDEV copy fallback",
                    preferred_dir.display(),
                    store_dir.display()
                )),
            };
    }

    CowSnapshotStoreResolution {
        store_dir: preferred_dir.to_path_buf(),
        relocated_for_cow: false,
        same_volume_as_anchor: false,
        note: Some(format!(
            "working snapshot store '{}' is on a different volume from the simulator data container; APFS clonefile(2) will fall back to recursive copy (EXDEV)",
            preferred_dir.display()
        )),
    }
}

/// Select a working snapshot store directory that shares the APFS volume (`st_dev`) of
/// `volume_anchor` whenever possible so `clonefile(2)` succeeds without cross-volume `EXDEV`.
pub fn resolve_cow_snapshot_store_dir(
    preferred_dir: &Path,
    volume_anchor: Option<&Path>,
    fallback_root: Option<&Path>,
    namespace_key: &str,
) -> CowSnapshotStoreResolution {
    let anchor_dev = volume_anchor.and_then(filesystem_device_id_for_path);
    let preferred_dev = filesystem_device_id_for_path(preferred_dir);
    let fallback_dev = fallback_root.and_then(filesystem_device_id_for_path);
    resolve_cow_snapshot_store_dir_with_devs(
        preferred_dir,
        preferred_dev,
        anchor_dev,
        fallback_root,
        fallback_dev,
        namespace_key,
    )
}

/// Derive a simulator device's `data/Library/Keychains` directory directly from a
/// validated CoreSimulator application data container path:
/// `.../CoreSimulator/Devices/<UDID>/data/Containers/Data/Application/<APP_UUID>`.
pub fn sim_keychain_dir_from_container(container_path: &Path) -> Option<PathBuf> {
    // Ancestors: <app_uuid> -> Application -> Data -> Containers -> data
    let app_dir = container_path.parent()?;
    if app_dir.file_name().and_then(|s| s.to_str()) != Some("Application") {
        return None;
    }
    let data_kind_dir = app_dir.parent()?;
    if data_kind_dir.file_name().and_then(|s| s.to_str()) != Some("Data") {
        return None;
    }
    let containers_dir = data_kind_dir.parent()?;
    if containers_dir.file_name().and_then(|s| s.to_str()) != Some("Containers") {
        return None;
    }
    let device_data_dir = containers_dir.parent()?;
    if device_data_dir.file_name().and_then(|s| s.to_str()) != Some("data") {
        return None;
    }
    Some(device_data_dir.join("Library").join("Keychains"))
}

pub(super) struct DirCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl DirCleanupGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

pub(super) fn verify_tree_confined_no_symlinks(
    root: &Path,
    canonical_root: &Path,
    skip_top_level_tmp: bool,
) -> Result<()> {
    verify_tree_confined_rec(root, canonical_root, Path::new(""), skip_top_level_tmp)
}

fn verify_tree_confined_rec(
    root: &Path,
    canonical_root: &Path,
    rel_prefix: &Path,
    skip_top_level_tmp: bool,
) -> Result<()> {
    let dir = if rel_prefix.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_prefix)
    };
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .with_context(|| format!("reading directory {}", dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("iterating directory {}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let file_name = entry.file_name();
        if skip_top_level_tmp && rel_prefix.as_os_str().is_empty() && file_name == "tmp" {
            continue;
        }
        let child_path = entry.path();
        let meta = fs::symlink_metadata(&child_path)
            .with_context(|| format!("stat entry {}", child_path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&child_path)
                .map(|t| t.display().to_string())
                .unwrap_or_else(|_| "<unreadable>".to_string());
            bail!(
                "refusing symlink escape/entry '{}' -> '{}' under '{}'; snapshots never follow or clone symlinks",
                child_path.display(),
                target,
                canonical_root.display()
            );
        }
        if ft.is_dir() {
            let canon = fs::canonicalize(&child_path)
                .with_context(|| format!("canonicalizing directory {}", child_path.display()))?;
            if !canon.starts_with(canonical_root) {
                bail!(
                    "directory '{}' escapes confined root '{}'",
                    child_path.display(),
                    canonical_root.display()
                );
            }
            let next_rel = if rel_prefix.as_os_str().is_empty() {
                PathBuf::from(&file_name)
            } else {
                rel_prefix.join(&file_name)
            };
            verify_tree_confined_rec(root, canonical_root, &next_rel, false)?;
        } else if !ft.is_file() {
            bail!(
                "unsupported non-regular filesystem entry '{}' in snapshot tree",
                child_path.display()
            );
        }
    }
    Ok(())
}

pub(super) fn clone_entry_or_copy(src: &Path, dst: &Path) -> Result<bool> {
    let meta = fs::symlink_metadata(src).with_context(|| format!("stat {}", src.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to clone symlink '{}' in simulator snapshot engine",
            src.display()
        );
    }
    match xcloom_core::fs_clone::try_apfs_clonefile_strict(src, dst) {
        Ok(true) => Ok(true),
        Ok(false) => {
            copy_tree_recursive_no_symlinks(src, dst)?;
            Ok(false)
        }
        Err(err) => {
            // Fall back to regular copy only if the underlying FS does not support clonefile
            // for this inode/path; otherwise surface the OS error explicitly.
            #[cfg(target_os = "macos")]
            if matches!(
                err.raw_os_error(),
                Some(libc::EXDEV) | Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP)
            ) {
                copy_tree_recursive_no_symlinks(src, dst)?;
                return Ok(false);
            }
            Err(err).with_context(|| format!("clonefile {} -> {}", src.display(), dst.display()))
        }
    }
}

fn copy_tree_recursive_no_symlinks(src: &Path, dst: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(src).with_context(|| format!("stat {}", src.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        bail!("refusing to copy symlink '{}'", src.display());
    }
    if ft.is_dir() {
        fs::create_dir_all(dst).with_context(|| format!("creating dir {}", dst.display()))?;
        let mut entries: Vec<_> = fs::read_dir(src)
            .with_context(|| format!("reading dir {}", src.display()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("iterating dir {}", src.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let child_src = entry.path();
            let child_dst = dst.join(entry.file_name());
            copy_tree_recursive_no_symlinks(&child_src, &child_dst)?;
        }
        fs::set_permissions(dst, meta.permissions())
            .with_context(|| format!("setting dir permissions {}", dst.display()))?;
    } else if ft.is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating parent dir {}", parent.display()))?;
        }
        fs::copy(src, dst)
            .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
        fs::set_permissions(dst, meta.permissions())
            .with_context(|| format!("setting file permissions {}", dst.display()))?;
    } else {
        bail!(
            "unsupported non-regular filesystem entry '{}'",
            src.display()
        );
    }
    Ok(())
}

pub(super) fn clone_container_tree(
    src_root: &Path,
    dst_root: &Path,
    exclude_tmp: bool,
) -> Result<bool> {
    if !exclude_tmp {
        return clone_entry_or_copy(src_root, dst_root);
    }

    let src_meta =
        fs::symlink_metadata(src_root).with_context(|| format!("stat {}", src_root.display()))?;
    fs::create_dir_all(dst_root)
        .with_context(|| format!("creating staged data dir {}", dst_root.display()))?;

    let mut entries: Vec<_> = fs::read_dir(src_root)
        .with_context(|| format!("reading container {}", src_root.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("iterating container {}", src_root.display()))?;
    entries.sort_by_key(|e| e.file_name());

    let mut any_cloned = false;
    let mut all_cloned = true;
    for entry in entries {
        let name = entry.file_name();
        if name == "tmp" {
            continue;
        }
        let child_src = entry.path();
        let child_dst = dst_root.join(&name);
        if clone_entry_or_copy(&child_src, &child_dst)? {
            any_cloned = true;
        } else {
            all_cloned = false;
        }
    }
    fs::set_permissions(dst_root, src_meta.permissions())
        .with_context(|| format!("setting permissions on {}", dst_root.display()))?;
    Ok(any_cloned && all_cloned)
}

fn normalize_rel_posix(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Maximum directory recursion depth permitted while hashing a simulator snapshot tree.
pub(super) const MAX_SNAPSHOT_TREE_DEPTH: usize = 64;

struct CountingReader<R> {
    inner: R,
    bytes: u64,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes = self.bytes.saturating_add(n as u64);
        Ok(n)
    }
}

fn sha256_file_hex(path: &Path) -> Result<(u64, String)> {
    let (file, _) = xcloom_core::fs_safe::open_bounded_regular_file(path, None, None)
        .map_err(|e| e.into_anyhow("snapshot file", path, None, None))?;
    let mut reader = CountingReader {
        inner: file,
        bytes: 0,
    };
    let digest = xcloom_core::sha256_reader_hex(&mut reader)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok((reader.bytes, digest))
}

pub(super) struct SnapshotTreeStats {
    pub(super) digest_sha256: String,
    pub(super) total_bytes: u64,
    pub(super) file_count: usize,
}

fn hash_tree_rec(
    root: &Path,
    prefix_label: &str,
    rel_prefix: &Path,
    depth: usize,
    hasher: &mut Sha256,
    total_bytes: &mut u64,
    file_count: &mut usize,
) -> Result<()> {
    let dir = if rel_prefix.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_prefix)
    };
    if depth >= MAX_SNAPSHOT_TREE_DEPTH {
        bail!(
            "snapshot tree '{}' is nested deeper than {MAX_SNAPSHOT_TREE_DEPTH} directories",
            dir.display()
        );
    }
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("iterating {}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };
        let full = entry.path();
        let meta =
            fs::symlink_metadata(&full).with_context(|| format!("stat {}", full.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            bail!(
                "refusing symlink '{}' while hashing snapshot tree",
                full.display()
            );
        }
        let norm = normalize_rel_posix(&rel);
        if ft.is_dir() {
            hasher.update(b"D\0");
            hasher.update(prefix_label.as_bytes());
            hasher.update(b"/");
            hasher.update(norm.as_bytes());
            hasher.update(b"\n");
            hash_tree_rec(
                root,
                prefix_label,
                &rel,
                depth + 1,
                hasher,
                total_bytes,
                file_count,
            )?;
        } else if ft.is_file() {
            let (len, file_hash) = sha256_file_hex(&full)?;
            *total_bytes += len;
            *file_count += 1;
            hasher.update(b"F\0");
            hasher.update(prefix_label.as_bytes());
            hasher.update(b"/");
            hasher.update(norm.as_bytes());
            hasher.update(b"\0");
            hasher.update(len.to_string().as_bytes());
            hasher.update(b"\0");
            hasher.update(file_hash.as_bytes());
            hasher.update(b"\n");
        } else {
            bail!(
                "unsupported non-regular entry '{}' in snapshot tree",
                full.display()
            );
        }
    }
    Ok(())
}

pub(super) fn compute_snapshot_tree_stats(
    data_dir: &Path,
    keychain_dir: Option<&Path>,
) -> Result<SnapshotTreeStats> {
    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;
    let mut file_count = 0usize;
    hash_tree_rec(
        data_dir,
        "data",
        Path::new(""),
        0,
        &mut hasher,
        &mut total_bytes,
        &mut file_count,
    )?;
    if let Some(kc_dir) = keychain_dir {
        hash_tree_rec(
            kc_dir,
            "keychain",
            Path::new(""),
            0,
            &mut hasher,
            &mut total_bytes,
            &mut file_count,
        )?;
    }
    Ok(SnapshotTreeStats {
        digest_sha256: hex::encode(hasher.finalize()),
        total_bytes,
        file_count,
    })
}

pub(super) fn capture_keychain_files(src_kc_dir: &Path, dst_kc_dir: &Path) -> Result<(bool, bool)> {
    let meta = match fs::symlink_metadata(src_kc_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((false, true)),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("stat keychain directory {}", src_kc_dir.display()));
        }
    };
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to follow symlink keychain directory '{}'",
            src_kc_dir.display()
        );
    }
    if !meta.file_type().is_dir() {
        bail!(
            "keychain path '{}' is not a directory",
            src_kc_dir.display()
        );
    }

    let mut present = Vec::new();
    for name in KEYCHAIN_DB_FILES {
        let p = src_kc_dir.join(name);
        match fs::symlink_metadata(&p) {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    bail!(
                        "refusing to capture symlink keychain file '{}'",
                        p.display()
                    );
                }
                if !m.file_type().is_file() {
                    bail!("keychain entry '{}' is not a regular file", p.display());
                }
                present.push((name, p));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| format!("stat keychain file {}", p.display()));
            }
        }
    }

    if present.is_empty() {
        return Ok((false, true));
    }

    fs::create_dir_all(dst_kc_dir)
        .with_context(|| format!("creating snapshot keychain dir {}", dst_kc_dir.display()))?;
    let mut all_cloned = true;
    for (name, src_path) in present {
        let dst_path = dst_kc_dir.join(name);
        if !clone_entry_or_copy(&src_path, &dst_path)? {
            all_cloned = false;
        }
    }
    Ok((true, all_cloned))
}

pub(super) fn restore_keychain_files_transactional(
    snap_kc_dir: &Path,
    live_kc_dir: &Path,
) -> Result<bool> {
    match fs::symlink_metadata(live_kc_dir) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                bail!(
                    "refusing to restore keychain into symlink directory '{}'",
                    live_kc_dir.display()
                );
            }
            if !m.file_type().is_dir() {
                bail!(
                    "target keychain path '{}' is not a directory",
                    live_kc_dir.display()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(live_kc_dir).with_context(|| {
                format!(
                    "creating target keychain directory {}",
                    live_kc_dir.display()
                )
            })?;
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("stat target keychain dir {}", live_kc_dir.display()));
        }
    }

    let nonce = next_staging_nonce();
    let backup_dir = live_kc_dir.join(format!(".xcloom-kc-backup-{nonce}"));
    fs::create_dir_all(&backup_dir)
        .with_context(|| format!("creating keychain backup dir {}", backup_dir.display()))?;
    let mut backup_guard = DirCleanupGuard::new(backup_dir.clone());

    // Back up any existing live keychain SQLite files so rollback can restore them cleanly.
    let mut backed_up: Vec<&'static str> = Vec::new();
    for name in KEYCHAIN_DB_FILES {
        let live_path = live_kc_dir.join(name);
        match fs::symlink_metadata(&live_path) {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    bail!(
                        "refusing to overwrite symlink keychain file '{}'",
                        live_path.display()
                    );
                }
                if !m.file_type().is_file() {
                    bail!(
                        "refusing to overwrite non-regular keychain entry '{}'",
                        live_path.display()
                    );
                }
                let bak_path = backup_dir.join(name);
                fs::rename(&live_path, &bak_path).with_context(|| {
                    format!(
                        "backing up live keychain file {} -> {}",
                        live_path.display(),
                        bak_path.display()
                    )
                })?;
                backed_up.push(name);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                rollback_keychain_backup(&backup_dir, live_kc_dir, &backed_up);
                return Err(err)
                    .with_context(|| format!("stat live keychain file {}", live_path.display()));
            }
        }
    }

    let mut all_cloned = true;
    let mut restored_names: Vec<&'static str> = Vec::new();
    for name in KEYCHAIN_DB_FILES {
        let src = snap_kc_dir.join(name);
        if !src.exists() {
            continue;
        }
        let dst = live_kc_dir.join(name);
        match clone_entry_or_copy(&src, &dst) {
            Ok(cloned) => {
                if !cloned {
                    all_cloned = false;
                }
                restored_names.push(name);
            }
            Err(err) => {
                for rname in &restored_names {
                    let _ = fs::remove_file(live_kc_dir.join(rname));
                }
                rollback_keychain_backup(&backup_dir, live_kc_dir, &backed_up);
                return Err(err).with_context(|| {
                    format!(
                        "restoring keychain file {} -> {}",
                        src.display(),
                        dst.display()
                    )
                });
            }
        }
    }

    // Remove backup dir now that keychain files are cleanly in place.
    backup_guard.disarm();
    let _ = fs::remove_dir_all(&backup_dir);
    Ok(all_cloned)
}

fn rollback_keychain_backup(backup_dir: &Path, live_kc_dir: &Path, backed_up: &[&str]) {
    for name in backed_up {
        let bak_path = backup_dir.join(name);
        let live_path = live_kc_dir.join(name);
        let _ = fs::rename(&bak_path, &live_path);
    }
}
