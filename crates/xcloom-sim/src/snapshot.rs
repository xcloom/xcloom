//! APFS `clonefile(2)` simulator app-state snapshot clone engine.
//!
//! Captures and restores an iOS/tvOS/watchOS/visionOS Simulator application's data
//! container (excluding volatile `tmp/` by default) and optional simulator Keychain
//! SQLite databases (`keychain-2-debug.db{,-wal,-shm}`), using copy-on-write APFS
//! `clonefile(2)` on macOS with a recursive copy fallback across volumes or on Linux.
//!
//! Restores verify manifest metadata, strict zero-symlink path confinement, and a
//! deterministic SHA-256 content digest before cloning into a sibling staging directory
//! and performing an atomic swap with backup and automatic rollback on failure.

use crate::runtime_launch::launch_env::validate_bundle_id;
#[cfg(target_os = "macos")]
use crate::runtime_launch::resolve_sim_app_data_container;
use crate::udid::validate_explicit_sim_udid;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Environment variable overriding the default simulator snapshot store root.
pub const ENV_SIM_SNAPSHOT_DIR: &str = "XCLOOM_SIM_SNAPSHOT_DIR";

/// Manifest filename written inside each `<store_root>/<name>/` directory.
pub const SNAPSHOT_MANIFEST_FILENAME: &str = "snapshot.json";

/// Maximum permitted snapshot name length in bytes/ASCII characters.
pub const MAX_SNAPSHOT_NAME_LEN: usize = 64;

/// Simulator Keychain SQLite database filenames captured when `include_keychain` is enabled.
pub const KEYCHAIN_DB_FILES: [&str; 3] = [
    "keychain-2-debug.db",
    "keychain-2-debug.db-wal",
    "keychain-2-debug.db-shm",
];

static STAGING_NONCE: AtomicU64 = AtomicU64::new(1);

fn next_staging_nonce() -> String {
    let seq = STAGING_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}-{seq}", std::process::id())
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Validate a simulator app snapshot name.
///
/// Permits `[A-Za-z0-9._-]` up to [`MAX_SNAPSHOT_NAME_LEN`] (64) characters while
/// rejecting empty names, `..`, `/`, `\`, leading `.`, and any whitespace or control
/// characters.
pub fn validate_snapshot_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("snapshot name must not be empty");
    }
    if name.len() > MAX_SNAPSHOT_NAME_LEN {
        bail!(
            "snapshot name '{name}' exceeds maximum length of {MAX_SNAPSHOT_NAME_LEN} characters"
        );
    }
    if name.starts_with('.') {
        bail!("snapshot name '{name}' must not start with '.'");
    }
    if name.contains("..") {
        bail!("snapshot name '{name}' must not contain '..'");
    }
    if name.contains('/') || name.contains('\\') {
        bail!("snapshot name '{name}' must not contain path separators");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("snapshot name '{name}' contains unsupported characters (allowed: [A-Za-z0-9._-])");
    }
    Ok(())
}

/// On-disk store holding named simulator app snapshots under `<root>/<name>/`.
///
/// Layout per snapshot:
/// - `<root>/<name>/snapshot.json` — [`SimSnapshotMeta`] manifest
/// - `<root>/<name>/data/` — captured application data container tree
/// - `<root>/<name>/keychain/` — optional simulator Keychain SQLite files
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimSnapshotStore {
    root: PathBuf,
}

impl SimSnapshotStore {
    /// Create a store rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Resolve the default snapshot store root from `XCLOOM_SIM_SNAPSHOT_DIR` or
    /// `~/.cache/xcloom/sim-snapshots`.
    pub fn default_root() -> Result<PathBuf> {
        if let Some(raw) = std::env::var_os(ENV_SIM_SNAPSHOT_DIR) {
            let trimmed = raw.to_string_lossy().trim().to_string();
            if !trimmed.is_empty() {
                return Ok(PathBuf::from(trimmed));
            }
        }
        if let Some(home) = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .filter(|v| !v.is_empty())
        {
            return Ok(
                xcloom_core::cache_root::home_state_dir_in(Path::new(&home)).join("sim-snapshots")
            );
        }
        bail!(
            "cannot resolve default simulator snapshot store root: neither {ENV_SIM_SNAPSHOT_DIR} nor HOME is set"
        );
    }

    /// Open a store using [`Self::default_root`].
    pub fn open_default() -> Result<Self> {
        Ok(Self::new(Self::default_root()?))
    }

    /// Return the configured root path of this store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return `<root>/<name>` after validating `name`.
    pub fn snapshot_dir(&self, name: &str) -> Result<PathBuf> {
        validate_snapshot_name(name)?;
        Ok(self.root.join(name))
    }

    /// Return `<root>/<name>/snapshot.json` after validating `name`.
    pub fn manifest_path(&self, name: &str) -> Result<PathBuf> {
        Ok(self.snapshot_dir(name)?.join(SNAPSHOT_MANIFEST_FILENAME))
    }

    /// Return `<root>/<name>/data` after validating `name`.
    pub fn data_dir(&self, name: &str) -> Result<PathBuf> {
        Ok(self.snapshot_dir(name)?.join("data"))
    }

    /// Return `<root>/<name>/keychain` after validating `name`.
    pub fn keychain_dir(&self, name: &str) -> Result<PathBuf> {
        Ok(self.snapshot_dir(name)?.join("keychain"))
    }

    fn ensure_canonical_root(&self) -> Result<PathBuf> {
        if let Ok(meta) = fs::symlink_metadata(&self.root) {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to use symlink '{}' as simulator snapshot store root",
                    self.root.display()
                );
            }
            if !meta.file_type().is_dir() {
                bail!(
                    "simulator snapshot store root '{}' exists and is not a directory",
                    self.root.display()
                );
            }
        }
        fs::create_dir_all(&self.root).with_context(|| {
            format!(
                "creating simulator snapshot store root {}",
                self.root.display()
            )
        })?;
        fs::canonicalize(&self.root).with_context(|| {
            format!(
                "canonicalizing simulator snapshot store root {}",
                self.root.display()
            )
        })
    }

    fn existing_canonical_root(&self) -> Result<Option<PathBuf>> {
        match fs::symlink_metadata(&self.root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to follow symlink '{}' as simulator snapshot store root",
                        self.root.display()
                    );
                }
                if !meta.file_type().is_dir() {
                    bail!(
                        "simulator snapshot store root '{}' is not a directory",
                        self.root.display()
                    );
                }
                let canon = fs::canonicalize(&self.root).with_context(|| {
                    format!(
                        "canonicalizing simulator snapshot store root {}",
                        self.root.display()
                    )
                })?;
                Ok(Some(canon))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err).with_context(|| {
                format!("stat simulator snapshot store root {}", self.root.display())
            }),
        }
    }
}

/// Persisted metadata manifest (`snapshot.json`) describing a saved app snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimSnapshotMeta {
    pub name: String,
    pub bundle_id: String,
    pub created_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_udid: Option<String>,
    pub container_bytes: u64,
    pub file_count: usize,
    pub includes_keychain: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub digest_sha256: String,
    pub clonefile_used: bool,
}

/// Options for saving a snapshot directly from an app data container path.
#[derive(Debug, Clone)]
pub struct SaveContainerSnapshotOptions {
    pub name: String,
    pub bundle_id: String,
    pub container_path: PathBuf,
    pub source_udid: Option<String>,
    pub keychain_dir: Option<PathBuf>,
    pub include_keychain: bool,
    pub include_tmp: bool,
    pub overwrite: bool,
    pub note: Option<String>,
    pub created_at_unix: Option<u64>,
}

/// Options for high-level simulator snapshot capture via `xcrun simctl`.
#[derive(Debug, Clone, Default)]
pub struct SaveSimSnapshotOptions {
    pub name: String,
    pub include_keychain: bool,
    pub include_tmp: bool,
    pub overwrite: bool,
    pub note: Option<String>,
}

/// Options for restoring a snapshot directly onto a target app data container path.
#[derive(Debug, Clone)]
pub struct RestoreContainerSnapshotOptions {
    pub name: String,
    pub container_path: PathBuf,
    pub expected_bundle_id: Option<String>,
    pub keychain_dir: Option<PathBuf>,
    pub restore_keychain: bool,
}

/// Options for high-level simulator snapshot restore via `xcrun simctl`.
#[derive(Debug, Clone, Default)]
pub struct RestoreSimSnapshotOptions {
    pub name: String,
    pub restore_keychain: bool,
}

/// Receipt returned after restoring a simulator app snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreSnapshotReport {
    pub name: String,
    pub bundle_id: String,
    pub container_path: PathBuf,
    pub restored_files: usize,
    pub restored_bytes: u64,
    pub restored_keychain: bool,
    pub clonefile_used: bool,
    pub digest_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Structured JSON envelope emitted by `xcloom sim snapshot list --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimSnapshotListReport {
    pub ok: bool,
    pub store: PathBuf,
    pub count: usize,
    pub snapshots: Vec<SimSnapshotMeta>,
}

impl SimSnapshotListReport {
    pub fn new(store: impl Into<PathBuf>, snapshots: Vec<SimSnapshotMeta>) -> Self {
        let count = snapshots.len();
        Self {
            ok: true,
            store: store.into(),
            count,
            snapshots,
        }
    }
}

/// Result of selecting a working APFS CoW snapshot store directory for `ux explore` / `ux session`.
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

struct DirCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl DirCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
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

fn verify_tree_confined_no_symlinks(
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

fn clone_entry_or_copy(src: &Path, dst: &Path) -> Result<bool> {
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

fn clone_container_tree(src_root: &Path, dst_root: &Path, exclude_tmp: bool) -> Result<bool> {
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
const MAX_SNAPSHOT_TREE_DEPTH: usize = 64;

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

struct SnapshotTreeStats {
    digest_sha256: String,
    total_bytes: u64,
    file_count: usize,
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

fn compute_snapshot_tree_stats(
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

fn capture_keychain_files(src_kc_dir: &Path, dst_kc_dir: &Path) -> Result<(bool, bool)> {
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

fn restore_keychain_files_transactional(snap_kc_dir: &Path, live_kc_dir: &Path) -> Result<bool> {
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

/// Save a snapshot directly from a local application data container directory.
///
/// Pure filesystem operation (does not invoke `xcrun simctl`), making it directly
/// testable and usable from offline workflows.
pub fn save_container_snapshot(
    store: &SimSnapshotStore,
    opts: &SaveContainerSnapshotOptions,
) -> Result<SimSnapshotMeta> {
    validate_snapshot_name(&opts.name)?;
    let bundle_id = validate_bundle_id(&opts.bundle_id)?.to_string();
    if let Some(ref udid) = opts.source_udid {
        let _ = validate_explicit_sim_udid(udid)?;
    }

    let container_meta = fs::symlink_metadata(&opts.container_path).with_context(|| {
        format!(
            "stat application container '{}'",
            opts.container_path.display()
        )
    })?;
    if container_meta.file_type().is_symlink() {
        bail!(
            "refusing to snapshot symlink container '{}'",
            opts.container_path.display()
        );
    }
    if !container_meta.file_type().is_dir() {
        bail!(
            "application container '{}' is not a directory",
            opts.container_path.display()
        );
    }
    let canonical_container = fs::canonicalize(&opts.container_path).with_context(|| {
        format!(
            "canonicalizing application container '{}'",
            opts.container_path.display()
        )
    })?;

    let exclude_tmp = !opts.include_tmp;
    verify_tree_confined_no_symlinks(&canonical_container, &canonical_container, exclude_tmp)?;

    let canonical_store_root = store.ensure_canonical_root()?;
    let final_dir = canonical_store_root.join(&opts.name);
    if let Ok(existing_meta) = fs::symlink_metadata(&final_dir) {
        if existing_meta.file_type().is_symlink() {
            bail!(
                "refusing to overwrite symlink at snapshot path '{}'",
                final_dir.display()
            );
        }
        if !opts.overwrite {
            bail!(
                "snapshot '{}' already exists in {} (set overwrite to replace)",
                opts.name,
                canonical_store_root.display()
            );
        }
    }

    let nonce = next_staging_nonce();
    let staging_dir = canonical_store_root.join(format!(".tmp-save-{}-{nonce}", opts.name));
    fs::create_dir_all(&staging_dir)
        .with_context(|| format!("creating staging dir {}", staging_dir.display()))?;
    let mut staging_guard = DirCleanupGuard::new(staging_dir.clone());

    let staged_data = staging_dir.join("data");
    let data_cloned = clone_container_tree(&canonical_container, &staged_data, exclude_tmp)?;

    let (includes_keychain, kc_cloned) = if opts.include_keychain {
        if let Some(ref kc_dir) = opts.keychain_dir {
            capture_keychain_files(kc_dir, &staging_dir.join("keychain"))?
        } else {
            (false, true)
        }
    } else {
        (false, true)
    };

    let staged_kc = if includes_keychain {
        Some(staging_dir.join("keychain"))
    } else {
        None
    };
    let stats = compute_snapshot_tree_stats(&staged_data, staged_kc.as_deref())?;

    let meta = SimSnapshotMeta {
        name: opts.name.clone(),
        bundle_id,
        created_at_unix: opts.created_at_unix.unwrap_or_else(current_unix_secs),
        source_udid: opts.source_udid.clone(),
        container_bytes: stats.total_bytes,
        file_count: stats.file_count,
        includes_keychain,
        note: opts
            .note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from),
        digest_sha256: stats.digest_sha256,
        clonefile_used: data_cloned && kc_cloned,
    };

    let manifest_bytes =
        serde_json::to_vec_pretty(&meta).context("serializing snapshot manifest")?;
    fs::write(staging_dir.join(SNAPSHOT_MANIFEST_FILENAME), manifest_bytes)
        .context("writing staged snapshot.json")?;

    // Atomically publish staged snapshot into `<store_root>/<name>`.
    if fs::symlink_metadata(&final_dir).is_ok() {
        let old_backup = canonical_store_root.join(format!(".tmp-old-{}-{nonce}", opts.name));
        fs::rename(&final_dir, &old_backup).with_context(|| {
            format!(
                "moving existing snapshot '{}' aside for overwrite",
                opts.name
            )
        })?;
        if let Err(err) = fs::rename(&staging_dir, &final_dir) {
            let _ = fs::rename(&old_backup, &final_dir);
            return Err(err).with_context(|| {
                format!(
                    "publishing replacement snapshot '{}' (restored previous snapshot)",
                    opts.name
                )
            });
        }
        staging_guard.disarm();
        let _ = fs::remove_dir_all(&old_backup);
    } else {
        fs::rename(&staging_dir, &final_dir)
            .with_context(|| format!("publishing snapshot '{}'", opts.name))?;
        staging_guard.disarm();
    }

    Ok(meta)
}

fn load_and_verify_snapshot(
    store: &SimSnapshotStore,
    name: &str,
) -> Result<(PathBuf, SimSnapshotMeta, SnapshotTreeStats)> {
    validate_snapshot_name(name)?;
    let Some(canonical_root) = store.existing_canonical_root()? else {
        bail!(
            "snapshot '{}' not found (store {} does not exist)",
            name,
            store.root().display()
        );
    };

    let snap_dir = canonical_root.join(name);
    let snap_meta = match fs::symlink_metadata(&snap_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "snapshot '{}' not found in {}",
                name,
                canonical_root.display()
            );
        }
        Err(err) => {
            return Err(err).with_context(|| format!("stat snapshot {}", snap_dir.display()));
        }
    };
    if snap_meta.file_type().is_symlink() {
        bail!(
            "refusing to follow symlink for snapshot '{}' at '{}'",
            name,
            snap_dir.display()
        );
    }
    if !snap_meta.file_type().is_dir() {
        bail!(
            "snapshot '{}' at '{}' is not a directory",
            name,
            snap_dir.display()
        );
    }
    let canonical_snap = fs::canonicalize(&snap_dir)
        .with_context(|| format!("canonicalizing snapshot {}", snap_dir.display()))?;
    if canonical_snap.parent() != Some(canonical_root.as_path()) {
        bail!(
            "snapshot '{}' escapes store root '{}'",
            name,
            canonical_root.display()
        );
    }

    let manifest_path = canonical_snap.join(SNAPSHOT_MANIFEST_FILENAME);
    let manifest_fs_meta = fs::symlink_metadata(&manifest_path)
        .with_context(|| format!("missing manifest for snapshot '{name}'"))?;
    if manifest_fs_meta.file_type().is_symlink() || !manifest_fs_meta.file_type().is_file() {
        bail!(
            "manifest '{}' for snapshot '{}' must be a regular non-symlink file",
            manifest_path.display(),
            name
        );
    }
    let raw = fs::read_to_string(&manifest_path)
        .with_context(|| format!("reading manifest {}", manifest_path.display()))?;
    let meta: SimSnapshotMeta = serde_json::from_str(&raw)
        .with_context(|| format!("parsing manifest {}", manifest_path.display()))?;
    if meta.name != name {
        bail!(
            "snapshot manifest name mismatch: expected '{name}', found '{}'",
            meta.name
        );
    }

    let data_dir = canonical_snap.join("data");
    let data_fs_meta = fs::symlink_metadata(&data_dir)
        .with_context(|| format!("missing data directory for snapshot '{name}'"))?;
    if data_fs_meta.file_type().is_symlink() || !data_fs_meta.file_type().is_dir() {
        bail!(
            "snapshot '{}' data path '{}' must be a non-symlink directory",
            name,
            data_dir.display()
        );
    }
    let canonical_data = fs::canonicalize(&data_dir)
        .with_context(|| format!("canonicalizing {}", data_dir.display()))?;
    if !canonical_data.starts_with(&canonical_snap) {
        bail!("snapshot '{}' data directory escapes snapshot root", name);
    }
    verify_tree_confined_no_symlinks(&canonical_data, &canonical_data, false)?;

    let keychain_dir = if meta.includes_keychain {
        let kc = canonical_snap.join("keychain");
        let kc_meta = fs::symlink_metadata(&kc)
            .with_context(|| format!("missing keychain directory for snapshot '{name}'"))?;
        if kc_meta.file_type().is_symlink() || !kc_meta.file_type().is_dir() {
            bail!(
                "snapshot '{}' keychain path '{}' must be a non-symlink directory",
                name,
                kc.display()
            );
        }
        let canonical_kc =
            fs::canonicalize(&kc).with_context(|| format!("canonicalizing {}", kc.display()))?;
        if !canonical_kc.starts_with(&canonical_snap) {
            bail!(
                "snapshot '{}' keychain directory escapes snapshot root",
                name
            );
        }
        verify_tree_confined_no_symlinks(&canonical_kc, &canonical_kc, false)?;
        Some(canonical_kc)
    } else {
        None
    };

    let stats = compute_snapshot_tree_stats(&canonical_data, keychain_dir.as_deref())?;
    if stats.digest_sha256 != meta.digest_sha256 {
        bail!(
            "snapshot '{}' integrity verification failed (expected digest {}, computed {})",
            name,
            meta.digest_sha256,
            stats.digest_sha256
        );
    }

    Ok((canonical_snap, meta, stats))
}

/// Restore a saved snapshot onto an application data container path using sibling staging,
/// atomic swap with backup, and automatic rollback if any step fails.
pub fn restore_container_snapshot(
    store: &SimSnapshotStore,
    opts: &RestoreContainerSnapshotOptions,
) -> Result<RestoreSnapshotReport> {
    restore_container_snapshot_with_swap(store, opts, |staging, target| {
        fs::rename(staging, target).with_context(|| {
            format!(
                "moving staged snapshot {} -> {}",
                staging.display(),
                target.display()
            )
        })
    })
}

fn restore_container_snapshot_with_swap<F>(
    store: &SimSnapshotStore,
    opts: &RestoreContainerSnapshotOptions,
    swap_into_live: F,
) -> Result<RestoreSnapshotReport>
where
    F: FnOnce(&Path, &Path) -> Result<()>,
{
    let (canonical_snap, meta, stats) = load_and_verify_snapshot(store, &opts.name)?;
    if let Some(ref expected) = opts.expected_bundle_id {
        let expected_trimmed = validate_bundle_id(expected)?;
        if meta.bundle_id != expected_trimmed {
            bail!(
                "snapshot '{}' belongs to bundle '{}', cannot restore into '{}'",
                meta.name,
                meta.bundle_id,
                expected_trimmed
            );
        }
    }

    let live_meta = fs::symlink_metadata(&opts.container_path).with_context(|| {
        format!(
            "stat target application container '{}'",
            opts.container_path.display()
        )
    })?;
    if live_meta.file_type().is_symlink() {
        bail!(
            "refusing to restore into symlink container '{}'",
            opts.container_path.display()
        );
    }
    if !live_meta.file_type().is_dir() {
        bail!(
            "target application container '{}' is not a directory",
            opts.container_path.display()
        );
    }
    let canonical_live = fs::canonicalize(&opts.container_path).with_context(|| {
        format!(
            "canonicalizing target application container '{}'",
            opts.container_path.display()
        )
    })?;
    let container_parent = canonical_live.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "target container '{}' has no parent directory",
            canonical_live.display()
        )
    })?;
    let container_name = canonical_live
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "target container '{}' has invalid directory name",
                canonical_live.display()
            )
        })?;

    // Pre-check keychain target confinement before mutating live container.
    let should_restore_keychain = opts.restore_keychain && meta.includes_keychain;
    if should_restore_keychain
        && let Some(ref kc_dir) = opts.keychain_dir
        && let Ok(kc_meta) = fs::symlink_metadata(kc_dir)
        && kc_meta.file_type().is_symlink()
    {
        bail!(
            "refusing to restore keychain into symlink directory '{}'",
            kc_dir.display()
        );
    }

    let nonce = next_staging_nonce();
    let staging_dir =
        container_parent.join(format!(".xcloom-restore-stage-{container_name}-{nonce}"));
    let backup_dir =
        container_parent.join(format!(".xcloom-restore-backup-{container_name}-{nonce}"));

    let mut staging_guard = DirCleanupGuard::new(staging_dir.clone());
    let snap_data = canonical_snap.join("data");
    let data_cloned = clone_entry_or_copy(&snap_data, &staging_dir)?;

    // Ensure an empty `tmp/` directory always exists in the restored container so
    // `NSTemporaryDirectory()` and `URLSession` downloads never fail with `ENOENT`.
    let staged_tmp = staging_dir.join("tmp");
    if fs::symlink_metadata(&staged_tmp).is_err() {
        fs::create_dir(&staged_tmp).with_context(|| {
            format!(
                "creating empty tmp directory in staged container {}",
                staged_tmp.display()
            )
        })?;
        if let Ok(live_tmp_meta) = fs::symlink_metadata(canonical_live.join("tmp"))
            && live_tmp_meta.file_type().is_dir()
            && !live_tmp_meta.file_type().is_symlink()
        {
            let _ = fs::set_permissions(&staged_tmp, live_tmp_meta.permissions());
        }
    }

    // Preserve the live container's MobileContainerManager identity plist when present so
    // restoring across devices or after an app reinstall never clobbers the container identity.
    const MCM_METADATA_PLIST: &str = ".com.apple.mobile_container_manager.metadata.plist";
    let live_mcm = canonical_live.join(MCM_METADATA_PLIST);
    if let Ok(live_mcm_meta) = fs::symlink_metadata(&live_mcm)
        && live_mcm_meta.file_type().is_file()
        && !live_mcm_meta.file_type().is_symlink()
    {
        let staged_mcm = staging_dir.join(MCM_METADATA_PLIST);
        if fs::symlink_metadata(&staged_mcm).is_ok() {
            let _ = fs::remove_file(&staged_mcm);
        }
        fs::copy(&live_mcm, &staged_mcm).with_context(|| {
            format!(
                "preserving container metadata plist {} -> {}",
                live_mcm.display(),
                staged_mcm.display()
            )
        })?;
        let _ = fs::set_permissions(&staged_mcm, live_mcm_meta.permissions());
    }

    // Preserve live container root directory permissions on the staged replacement.
    let _ = fs::set_permissions(&staging_dir, live_meta.permissions());

    // Step 1: Move live container aside into sibling backup directory.
    fs::rename(&canonical_live, &backup_dir).with_context(|| {
        format!(
            "moving live container {} -> backup {}",
            canonical_live.display(),
            backup_dir.display()
        )
    })?;

    // Step 2: Move staged snapshot into live container path, rolling back on failure.
    if let Err(swap_err) = swap_into_live(&staging_dir, &canonical_live) {
        let rollback_res = fs::rename(&backup_dir, &canonical_live);
        match rollback_res {
            Ok(()) => {
                return Err(swap_err).context(
                    "container restore swap failed; original live container was rolled back cleanly",
                );
            }
            Err(rb_err) => {
                bail!(
                    "container restore swap failed ({swap_err:#}) AND rollback from {} failed ({rb_err})",
                    backup_dir.display()
                );
            }
        }
    }
    staging_guard.disarm();

    // Step 3: Optionally restore simulator Keychain SQLite files; roll back container on failure.
    let mut restored_keychain = false;
    let mut kc_cloned = true;
    if should_restore_keychain && let Some(ref kc_dir) = opts.keychain_dir {
        let snap_kc = canonical_snap.join("keychain");
        match restore_keychain_files_transactional(&snap_kc, kc_dir) {
            Ok(cloned) => {
                restored_keychain = true;
                kc_cloned = cloned;
            }
            Err(kc_err) => {
                let failed_dir = container_parent
                    .join(format!(".xcloom-restore-failed-{container_name}-{nonce}"));
                let _ = fs::rename(&canonical_live, &failed_dir);
                let rb_res = fs::rename(&backup_dir, &canonical_live);
                let _ = fs::remove_dir_all(&failed_dir);
                match rb_res {
                    Ok(()) => {
                        return Err(kc_err).context(
                                "keychain restore failed; live application container was rolled back cleanly",
                            );
                    }
                    Err(rb_err) => {
                        bail!(
                                "keychain restore failed ({kc_err:#}) AND container rollback from {} failed ({rb_err})",
                                backup_dir.display()
                            );
                    }
                }
            }
        }
    }

    // Step 4: Clean up backup directory after commit succeeds.
    let _ = fs::remove_dir_all(&backup_dir);

    Ok(RestoreSnapshotReport {
        name: meta.name,
        bundle_id: meta.bundle_id,
        container_path: canonical_live,
        restored_files: stats.file_count,
        restored_bytes: stats.total_bytes,
        restored_keychain,
        clonefile_used: data_cloned && kc_cloned,
        digest_sha256: stats.digest_sha256,
        warnings: Vec::new(),
    })
}

/// List saved simulator app snapshots, optionally filtered by `bundle_id`, sorted newest first.
pub fn list_app_snapshots(
    store: &SimSnapshotStore,
    bundle_id_filter: Option<&str>,
) -> Result<Vec<SimSnapshotMeta>> {
    let Some(canonical_root) = store.existing_canonical_root()? else {
        return Ok(Vec::new());
    };
    let filter_trimmed = bundle_id_filter.map(str::trim).filter(|s| !s.is_empty());

    let mut out = Vec::new();
    for entry in fs::read_dir(&canonical_root)
        .with_context(|| format!("reading snapshot store {}", canonical_root.display()))?
    {
        let entry = entry?;
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();
        if fname_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let manifest_path = path.join(SNAPSHOT_MANIFEST_FILENAME);
        let manifest_meta = match fs::symlink_metadata(&manifest_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                eprintln!(
                    "xcloom: warning: skipping unreadable snapshot manifest '{}': {err}",
                    manifest_path.display()
                );
                continue;
            }
        };
        if manifest_meta.file_type().is_symlink() || !manifest_meta.file_type().is_file() {
            continue;
        }
        let raw = match fs::read_to_string(&manifest_path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!(
                    "xcloom: warning: skipping unreadable snapshot manifest '{}': {err}",
                    manifest_path.display()
                );
                continue;
            }
        };
        let parsed: SimSnapshotMeta = match serde_json::from_str(&raw) {
            Ok(m) => m,
            Err(err) => {
                eprintln!(
                    "xcloom: warning: skipping corrupt snapshot manifest '{}': {err}",
                    manifest_path.display()
                );
                continue;
            }
        };
        if let Some(filter) = filter_trimmed
            && parsed.bundle_id != filter
        {
            continue;
        }
        out.push(parsed);
    }

    out.sort_by(|a, b| {
        b.created_at_unix
            .cmp(&a.created_at_unix)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(out)
}

/// Delete a named snapshot from `store`, refusing symlinks and verifying confinement.
///
/// Returns `Ok(true)` if the snapshot existed and was removed, or `Ok(false)` if absent.
pub fn delete_app_snapshot(store: &SimSnapshotStore, name: &str) -> Result<bool> {
    validate_snapshot_name(name)?;
    let Some(canonical_root) = store.existing_canonical_root()? else {
        return Ok(false);
    };

    let snap_dir = canonical_root.join(name);
    let meta = match fs::symlink_metadata(&snap_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(err).with_context(|| format!("stat snapshot {}", snap_dir.display()));
        }
    };
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to delete symlink snapshot entry '{}'",
            snap_dir.display()
        );
    }
    if !meta.file_type().is_dir() {
        bail!(
            "refusing to delete non-directory snapshot entry '{}'",
            snap_dir.display()
        );
    }
    let canonical_snap = fs::canonicalize(&snap_dir)
        .with_context(|| format!("canonicalizing snapshot {}", snap_dir.display()))?;
    if canonical_snap.parent() != Some(canonical_root.as_path()) {
        bail!(
            "snapshot '{}' escapes store root '{}'",
            name,
            canonical_root.display()
        );
    }

    fs::remove_dir_all(&canonical_snap)
        .with_context(|| format!("removing snapshot {}", canonical_snap.display()))?;
    Ok(true)
}

#[cfg(any(target_os = "macos", test))]
fn parse_sim_device_state_from_json(raw: &[u8], udid: &str) -> Result<Option<String>> {
    let val: serde_json::Value =
        serde_json::from_slice(raw).context("parsing `xcrun simctl list devices -j` JSON")?;
    let Some(devices_by_rt) = val.get("devices").and_then(|v| v.as_object()) else {
        bail!("`xcrun simctl list devices -j` JSON missing 'devices' object");
    };
    for list in devices_by_rt.values() {
        let Some(arr) = list.as_array() else {
            continue;
        };
        for dev in arr {
            let Some(dev_udid) = dev.get("udid").and_then(|v| v.as_str()).map(str::trim) else {
                continue;
            };
            if dev_udid.eq_ignore_ascii_case(udid) {
                let state = dev
                    .get("state")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Unknown");
                return Ok(Some(state.to_string()));
            }
        }
    }
    Ok(None)
}

#[cfg(any(target_os = "macos", test))]
fn ensure_sim_shutdown_for_keychain(udid: &str, state: Option<&str>, action: &str) -> Result<()> {
    match state {
        Some(s) if s.eq_ignore_ascii_case("Shutdown") => Ok(()),
        Some(other) => bail!(
            "refusing keychain snapshot {action} on simulator '{udid}' while in state '{other}'; shut down the simulator first (`xcrun simctl shutdown {udid}`) so live securityd WAL and device-wide Keychain data cannot be corrupted"
        ),
        None => bail!(
            "refusing keychain snapshot {action} on simulator '{udid}': simulator was not found in `xcrun simctl list devices -j` (must be confirmed Shutdown)"
        ),
    }
}

#[cfg(any(target_os = "macos", test))]
fn is_ignorable_terminate_failure(exit_code: Option<i32>, stderr: &str) -> bool {
    let low = stderr.to_ascii_lowercase();
    low.contains("found nothing to terminate")
        || low.contains("no such process")
        || low.contains("no matching processes")
        || low.contains("not running")
        || (low.contains("invalid device state") && low.contains("shutdown"))
        || low.contains("current state: shutdown")
        || exit_code == Some(3)
}

#[cfg(target_os = "macos")]
fn query_sim_device_state_via_simctl(udid: &str) -> Result<Option<String>> {
    let out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "list", "devices", "-j"])
        .output()
        .context("running xcrun simctl list devices -j")?;
    if !out.status.success() {
        bail!(
            "xcrun simctl list devices -j failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    parse_sim_device_state_from_json(&out.stdout, udid)
}

#[cfg(target_os = "macos")]
fn terminate_sim_app_ignore_not_running(udid: &str, bundle_id: &str) -> Result<()> {
    let out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "terminate", udid, bundle_id])
        .output()
        .context("running xcrun simctl terminate")?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if is_ignorable_terminate_failure(out.status.code(), &stderr) {
        return Ok(());
    }
    bail!(
        "xcrun simctl terminate {udid} {bundle_id} failed (exit {:?}): {}",
        out.status.code(),
        stderr.trim()
    )
}

/// Capture an installed simulator app's data container (and optional Keychain) via `xcrun simctl`.
///
/// Validates an explicit canonical UUID, refuses Keychain capture unless the simulator is
/// `Shutdown`, terminates the app when booted (surfacing unexpected errors), flushes live
/// `cfprefsd` UserDefaults into `Library/Preferences/` via `defaults export`, resolves the confined
/// app data container via `xcrun simctl get_app_container <udid> <bundle_id> data`, and saves a
/// verified APFS `clonefile(2)` snapshot into `store`.
#[cfg(target_os = "macos")]
pub fn save_sim_app_snapshot(
    store: &SimSnapshotStore,
    udid: &str,
    bundle_id: &str,
    opts: &SaveSimSnapshotOptions,
) -> Result<SimSnapshotMeta> {
    let udid = validate_explicit_sim_udid(udid)?;
    let bundle_id = validate_bundle_id(bundle_id)?;
    validate_snapshot_name(&opts.name)?;

    let sim_state = query_sim_device_state_via_simctl(udid)?;
    if opts.include_keychain {
        ensure_sim_shutdown_for_keychain(udid, sim_state.as_deref(), "save")?;
    }
    let is_shutdown = sim_state
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("Shutdown"));
    let is_booted = sim_state
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("Booted"));
    if !is_shutdown {
        terminate_sim_app_ignore_not_running(udid, bundle_id)?;
    }

    let container_path = resolve_sim_app_data_container(udid, bundle_id)?;
    if is_booted && !opts.include_keychain {
        // Export live `cfprefsd` binary plists into the terminated app's `Library/Preferences/`
        // before cloning so un-flushed in-memory UserDefaults are captured in the snapshot.
        let prefs_dir = container_path.join("Library/Preferences");
        if let Err(err) = crate::runtime_launch::export_all_sim_user_defaults(
            udid,
            bundle_id,
            &container_path,
            &prefs_dir,
            &[],
        ) {
            eprintln!(
                "xcloom: warning: unable to export live simulator UserDefaults before snapshot save on {udid} ({err:#}); cloning on-disk Preferences as-is"
            );
        }
    }
    let keychain_dir = sim_keychain_dir_from_container(&container_path);

    save_container_snapshot(
        store,
        &SaveContainerSnapshotOptions {
            name: opts.name.clone(),
            bundle_id: bundle_id.to_string(),
            container_path,
            source_udid: Some(udid.to_string()),
            keychain_dir,
            include_keychain: opts.include_keychain,
            include_tmp: opts.include_tmp,
            overwrite: opts.overwrite,
            note: opts.note.clone(),
            created_at_unix: None,
        },
    )
}

/// Non-macOS stub returning an explicit error when `xcrun simctl` is unavailable.
#[cfg(not(target_os = "macos"))]
pub fn save_sim_app_snapshot(
    _store: &SimSnapshotStore,
    udid: &str,
    bundle_id: &str,
    opts: &SaveSimSnapshotOptions,
) -> Result<SimSnapshotMeta> {
    let _ = validate_explicit_sim_udid(udid)?;
    let _ = validate_bundle_id(bundle_id)?;
    validate_snapshot_name(&opts.name)?;
    bail!("saving simulator app snapshots via xcrun simctl requires macOS")
}

/// Restore a saved snapshot onto an installed simulator app via `xcrun simctl`.
///
/// Validates an explicit canonical UUID, refuses Keychain restore unless the simulator is
/// `Shutdown`, terminates the app when booted (surfacing unexpected errors), resolves the confined
/// app data container via `xcrun simctl get_app_container <udid> <bundle_id> data`, verifies
/// snapshot integrity and bundle ID match, performs an atomic swap with empty `tmp/` recreation
/// and rollback on failure, and flushes `cfprefsd` when restoring onto a booted simulator.
#[cfg(target_os = "macos")]
pub fn restore_sim_app_snapshot(
    store: &SimSnapshotStore,
    udid: &str,
    bundle_id: &str,
    opts: &RestoreSimSnapshotOptions,
) -> Result<RestoreSnapshotReport> {
    let udid = validate_explicit_sim_udid(udid)?;
    let bundle_id = validate_bundle_id(bundle_id)?;
    validate_snapshot_name(&opts.name)?;

    let sim_state = query_sim_device_state_via_simctl(udid)?;
    if opts.restore_keychain {
        ensure_sim_shutdown_for_keychain(udid, sim_state.as_deref(), "restore")?;
    }
    let is_shutdown = sim_state
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("Shutdown"));
    let is_booted = sim_state
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("Booted"));
    if !is_shutdown {
        terminate_sim_app_ignore_not_running(udid, bundle_id)?;
    }

    let container_path = resolve_sim_app_data_container(udid, bundle_id)?;
    let keychain_dir = sim_keychain_dir_from_container(&container_path);
    let existing_domains = if is_booted && !opts.restore_keychain {
        crate::runtime_launch::list_preferences_dir_domains(
            &container_path.join("Library/Preferences"),
            None,
        )
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut report = restore_container_snapshot(
        store,
        &RestoreContainerSnapshotOptions {
            name: opts.name.clone(),
            container_path: container_path.clone(),
            expected_bundle_id: Some(bundle_id.to_string()),
            keychain_dir,
            restore_keychain: opts.restore_keychain,
        },
    )?;

    if is_booted && !opts.restore_keychain {
        let restored_prefs = container_path.join("Library/Preferences");
        match crate::runtime_launch::sync_all_sim_user_defaults_from_snapshot_lenient(
            udid,
            bundle_id,
            &container_path,
            &restored_prefs,
            &existing_domains,
        ) {
            Ok((_imported, warns)) => {
                report.warnings.extend(warns);
            }
            Err(err) => {
                let warn = format!(
                    "unable to synchronize simulator UserDefaults via defaults import on {udid} after restore ({err:#}); cached cfprefsd values may persist until simulator restart"
                );
                eprintln!("xcloom: warning: {warn}");
                report.warnings.push(warn);
            }
        }
    }

    Ok(report)
}

/// Non-macOS stub returning an explicit error when `xcrun simctl` is unavailable.
#[cfg(not(target_os = "macos"))]
pub fn restore_sim_app_snapshot(
    _store: &SimSnapshotStore,
    udid: &str,
    bundle_id: &str,
    opts: &RestoreSimSnapshotOptions,
) -> Result<RestoreSnapshotReport> {
    let _ = validate_explicit_sim_udid(udid)?;
    let _ = validate_bundle_id(bundle_id)?;
    validate_snapshot_name(&opts.name)?;
    bail!("restoring simulator app snapshots via xcrun simctl requires macOS")
}

fn seed_snapshot_restore_options(seed_name: &str) -> RestoreSimSnapshotOptions {
    RestoreSimSnapshotOptions {
        name: seed_name.to_string(),
        // Never implicitly roll back device-wide simulator Keychain on `run --seed` / `matrix --seed`.
        restore_keychain: false,
    }
}

/// Apply a named seed snapshot onto an installed simulator app before `run` or `matrix`.
///
/// Always keeps `restore_keychain: false` so seeding an app container never rolls back the
/// device-wide simulator Keychain while a simulator is booted.
pub fn apply_seed_snapshot(
    store: &SimSnapshotStore,
    udid: &str,
    bundle_id: &str,
    seed_name: &str,
) -> Result<RestoreSnapshotReport> {
    let opts = seed_snapshot_restore_options(seed_name);
    restore_sim_app_snapshot(store, udid, bundle_id, &opts)
}

/// Render a human-readable aligned table of simulator app snapshots.
pub fn render_snapshot_list_table(snapshots: &[SimSnapshotMeta]) -> String {
    if snapshots.is_empty() {
        return "No simulator app snapshots found.\n".to_string();
    }

    let headers = [
        "NAME",
        "BUNDLE_ID",
        "FILES",
        "SIZE",
        "KEYCHAIN",
        "CLONE",
        "CREATED",
        "NOTE",
    ];
    let rows: Vec<[String; 8]> = snapshots
        .iter()
        .map(|s| {
            [
                s.name.clone(),
                s.bundle_id.clone(),
                s.file_count.to_string(),
                xcloom_core::units::format_bytes_binary(s.container_bytes),
                if s.includes_keychain { "yes" } else { "no" }.to_string(),
                if s.clonefile_used { "apfs" } else { "copy" }.to_string(),
                s.created_at_unix.to_string(),
                s.note.clone().unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();

    let mut widths = headers.map(|h| h.len());
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }

    let mut out = String::new();
    for (i, h) in headers.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        if i + 1 == headers.len() {
            out.push_str(h);
        } else {
            out.push_str(&format!("{h:<width$}", width = widths[i]));
        }
    }
    out.push('\n');

    for (i, w) in widths.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        out.push_str(&"-".repeat(*w));
    }
    out.push('\n');

    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            if i + 1 == row.len() {
                out.push_str(cell);
            } else {
                out.push_str(&format!("{cell:<width$}", width = widths[i]));
            }
        }
        out.push('\n');
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_bytes(root: &Path, rel: &str, bytes: &[u8]) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, bytes).unwrap();
    }

    fn build_realistic_app_container(base: &Path) -> (PathBuf, PathBuf) {
        let container = base.join("container");
        let keychain = base.join("Keychains");
        fs::create_dir_all(&container).unwrap();
        fs::create_dir_all(&keychain).unwrap();

        write_bytes(&container, "Documents/notes.txt", b"logged-in-user=alice\n");
        write_bytes(
            &container,
            "Documents/sub/avatar.bin",
            &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A],
        );
        write_bytes(
            &container,
            "Library/Preferences/com.example.app.plist",
            b"<?xml version=\"1.0\"?><plist><dict><key>onboarded</key><true/></dict></plist>",
        );
        write_bytes(
            &container,
            "Library/Application Support/state.sqlite",
            b"SQLite format 3\0snapshot-state-payload-v1",
        );
        write_bytes(&container, "tmp/scratch.tmp", b"volatile-ephemeral-scratch");

        write_bytes(
            &keychain,
            "keychain-2-debug.db",
            b"SQLite format 3\0kc-main-v1",
        );
        write_bytes(&keychain, "keychain-2-debug.db-wal", b"kc-wal-frame-1");
        write_bytes(&keychain, "keychain-2-debug.db-shm", b"kc-shm-page-1");

        (container, keychain)
    }

    #[test]
    fn validates_snapshot_names_strictly() {
        for ok in [
            "logged-in",
            "seed_v1.2",
            "A",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            assert!(
                validate_snapshot_name(ok).is_ok(),
                "expected valid snapshot name '{ok}'"
            );
        }

        let too_long = "a".repeat(MAX_SNAPSHOT_NAME_LEN + 1);
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "foo..bar",
            "a/b",
            r"a\b",
            "has space",
            "tab\there",
            "newline\nname",
            "nul\0byte",
            "ctrl\x07bell",
            "emoji🔥",
            "colon:bad",
            too_long.as_str(),
        ] {
            assert!(
                validate_snapshot_name(bad).is_err(),
                "expected invalid snapshot name '{bad:?}'"
            );
        }
    }

    #[test]
    fn derives_keychain_dir_from_validated_coresimulator_container() {
        let device_data = PathBuf::from(
            "/tmp/sim-fixture/CoreSimulator/Devices/11111111-2222-3333-4444-555555555555/data",
        );
        let container =
            device_data.join("Containers/Data/Application/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE");
        let expected_kc = device_data.join("Library").join("Keychains");
        assert_eq!(
            sim_keychain_dir_from_container(&container),
            Some(expected_kc)
        );
        assert_eq!(
            sim_keychain_dir_from_container(Path::new("/tmp/not-coresim/app")),
            None
        );
    }

    #[test]
    fn full_round_trip_save_mutate_restore_preserves_bytes_excludes_tmp_and_restores_keychain() {
        let td = TempDir::new().unwrap();
        let store = SimSnapshotStore::new(td.path().join("snapshots"));
        let (container, keychain) = build_realistic_app_container(td.path());

        let meta = save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "logged-in-v1".to_string(),
                bundle_id: "com.example.app".to_string(),
                container_path: container.clone(),
                source_udid: Some("11111111-2222-3333-4444-555555555555".to_string()),
                keychain_dir: Some(keychain.clone()),
                include_keychain: true,
                include_tmp: false,
                overwrite: false,
                note: Some("Signed-in onboarding complete".to_string()),
                created_at_unix: Some(1_700_000_100),
            },
        )
        .unwrap();

        assert_eq!(meta.name, "logged-in-v1");
        assert_eq!(meta.bundle_id, "com.example.app");
        assert!(meta.includes_keychain);
        // 4 container files (tmp/scratch.tmp excluded) + 3 keychain files = 7
        assert_eq!(meta.file_count, 7);
        assert!(meta.container_bytes > 0);
        assert_eq!(meta.digest_sha256.len(), 64);
        assert!(!store.data_dir("logged-in-v1").unwrap().join("tmp").exists());
        assert!(store.manifest_path("logged-in-v1").unwrap().is_file());

        #[cfg(target_os = "macos")]
        assert!(
            meta.clonefile_used,
            "expected APFS clonefile(2) to succeed on macOS tempdir"
        );

        // Mutate, add stray files, and delete data in live container + keychain.
        fs::remove_file(container.join("Documents/notes.txt")).unwrap();
        write_bytes(
            &container,
            "Library/Application Support/state.sqlite",
            b"CORRUPTED-MUTATED-STATE",
        );
        write_bytes(&container, "Documents/stray.txt", b"should-vanish");
        write_bytes(&keychain, "keychain-2-debug.db", b"MUTATED-KEYCHAIN");
        fs::remove_file(keychain.join("keychain-2-debug.db-wal")).unwrap();

        // Restore snapshot.
        let report = restore_container_snapshot(
            &store,
            &RestoreContainerSnapshotOptions {
                name: "logged-in-v1".to_string(),
                container_path: container.clone(),
                expected_bundle_id: Some("com.example.app".to_string()),
                keychain_dir: Some(keychain.clone()),
                restore_keychain: true,
            },
        )
        .unwrap();

        assert_eq!(report.name, "logged-in-v1");
        assert_eq!(report.bundle_id, "com.example.app");
        assert_eq!(report.restored_files, 7);
        assert_eq!(report.digest_sha256, meta.digest_sha256);
        assert!(report.restored_keychain);

        #[cfg(target_os = "macos")]
        assert!(
            report.clonefile_used,
            "expected APFS clonefile(2) to succeed on restore on macOS tempdir"
        );

        // Verify exact byte-for-byte restoration of container and keychain, with stray and tmp gone.
        assert_eq!(
            fs::read(container.join("Documents/notes.txt")).unwrap(),
            b"logged-in-user=alice\n"
        );
        assert_eq!(
            fs::read(container.join("Documents/sub/avatar.bin")).unwrap(),
            &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A]
        );
        assert_eq!(
            fs::read(container.join("Library/Preferences/com.example.app.plist")).unwrap(),
            b"<?xml version=\"1.0\"?><plist><dict><key>onboarded</key><true/></dict></plist>"
        );
        assert_eq!(
            fs::read(container.join("Library/Application Support/state.sqlite")).unwrap(),
            b"SQLite format 3\0snapshot-state-payload-v1"
        );
        assert!(!container.join("Documents/stray.txt").exists());
        assert!(
            container.join("tmp").is_dir(),
            "restored container must recreate empty tmp/ for NSTemporaryDirectory"
        );
        assert_eq!(
            fs::read_dir(container.join("tmp")).unwrap().count(),
            0,
            "recreated tmp/ must be empty"
        );
        assert!(!container.join("tmp/scratch.tmp").exists());

        assert_eq!(
            fs::read(keychain.join("keychain-2-debug.db")).unwrap(),
            b"SQLite format 3\0kc-main-v1"
        );
        assert_eq!(
            fs::read(keychain.join("keychain-2-debug.db-wal")).unwrap(),
            b"kc-wal-frame-1"
        );
        assert_eq!(
            fs::read(keychain.join("keychain-2-debug.db-shm")).unwrap(),
            b"kc-shm-page-1"
        );
    }

    #[test]
    fn lists_newest_first_filters_by_bundle_id_renders_table_and_deletes() {
        let td = TempDir::new().unwrap();
        let store = SimSnapshotStore::new(td.path().join("snapshots"));
        let (container, _) = build_realistic_app_container(td.path());

        assert!(list_app_snapshots(&store, None).unwrap().is_empty());
        assert_eq!(
            render_snapshot_list_table(&[]),
            "No simulator app snapshots found.\n"
        );

        save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "older-a".to_string(),
                bundle_id: "com.example.alpha".to_string(),
                container_path: container.clone(),
                source_udid: None,
                keychain_dir: None,
                include_keychain: false,
                include_tmp: false,
                overwrite: false,
                note: Some("first".to_string()),
                created_at_unix: Some(1_700_000_001),
            },
        )
        .unwrap();

        save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "newer-b".to_string(),
                bundle_id: "com.example.beta".to_string(),
                container_path: container.clone(),
                source_udid: None,
                keychain_dir: None,
                include_keychain: false,
                include_tmp: false,
                overwrite: false,
                note: None,
                created_at_unix: Some(1_700_000_050),
            },
        )
        .unwrap();

        save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "newest-a".to_string(),
                bundle_id: "com.example.alpha".to_string(),
                container_path: container,
                source_udid: None,
                keychain_dir: None,
                include_keychain: false,
                include_tmp: false,
                overwrite: false,
                note: Some("latest".to_string()),
                created_at_unix: Some(1_700_000_099),
            },
        )
        .unwrap();

        let all = list_app_snapshots(&store, None).unwrap();
        let names: Vec<&str> = all.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["newest-a", "newer-b", "older-a"]);

        let alpha_only = list_app_snapshots(&store, Some("com.example.alpha")).unwrap();
        let alpha_names: Vec<&str> = alpha_only.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(alpha_names, vec!["newest-a", "older-a"]);

        let table = render_snapshot_list_table(&all);
        assert!(table.contains("NAME"));
        assert!(table.contains("BUNDLE_ID"));
        assert!(table.contains("newest-a"));
        assert!(table.contains("com.example.beta"));

        assert!(delete_app_snapshot(&store, "newer-b").unwrap());
        assert!(!delete_app_snapshot(&store, "newer-b").unwrap());

        let remaining = list_app_snapshots(&store, None).unwrap();
        assert_eq!(remaining.len(), 2);
    }

    #[test]
    fn missing_snapshot_and_bundle_id_mismatch_and_tampering_fail_clearly() {
        let td = TempDir::new().unwrap();
        let store = SimSnapshotStore::new(td.path().join("snapshots"));
        let (container, _) = build_realistic_app_container(td.path());

        let err = restore_container_snapshot(
            &store,
            &RestoreContainerSnapshotOptions {
                name: "does-not-exist".to_string(),
                container_path: container.clone(),
                expected_bundle_id: None,
                keychain_dir: None,
                restore_keychain: false,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("not found"),
            "expected clear not-found error, got: {err:#}"
        );

        save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "saved-ok".to_string(),
                bundle_id: "com.example.one".to_string(),
                container_path: container.clone(),
                source_udid: None,
                keychain_dir: None,
                include_keychain: false,
                include_tmp: false,
                overwrite: false,
                note: None,
                created_at_unix: Some(1_700_000_200),
            },
        )
        .unwrap();

        let mismatch_err = restore_container_snapshot(
            &store,
            &RestoreContainerSnapshotOptions {
                name: "saved-ok".to_string(),
                container_path: container.clone(),
                expected_bundle_id: Some("com.example.two".to_string()),
                keychain_dir: None,
                restore_keychain: false,
            },
        )
        .unwrap_err();
        assert!(
            mismatch_err.to_string().contains("belongs to bundle"),
            "expected bundle mismatch error, got: {mismatch_err:#}"
        );

        // Tamper with stored data file -> digest mismatch refuses restore before touching live container.
        fs::write(
            store
                .data_dir("saved-ok")
                .unwrap()
                .join("Documents/notes.txt"),
            b"tampered!",
        )
        .unwrap();
        let tamper_err = restore_container_snapshot(
            &store,
            &RestoreContainerSnapshotOptions {
                name: "saved-ok".to_string(),
                container_path: container,
                expected_bundle_id: Some("com.example.one".to_string()),
                keychain_dir: None,
                restore_keychain: false,
            },
        )
        .unwrap_err();
        assert!(
            tamper_err.to_string().contains("integrity verification"),
            "expected digest error, got: {tamper_err:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_escapes_on_save_restore_and_delete() {
        use std::os::unix::fs::symlink;

        let td = TempDir::new().unwrap();
        let outside = td.path().join("outside-secret.txt");
        fs::write(&outside, b"top-secret").unwrap();
        let outside_dir = td.path().join("outside-dir");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("keep.txt"), b"must-not-delete").unwrap();

        let store = SimSnapshotStore::new(td.path().join("snapshots"));
        let (container, _) = build_realistic_app_container(td.path());

        // 1. Symlink inside live container -> save refuses.
        symlink(&outside, container.join("Documents/escape.txt")).unwrap();
        let save_err = save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "evil-save".to_string(),
                bundle_id: "com.example.app".to_string(),
                container_path: container.clone(),
                source_udid: None,
                keychain_dir: None,
                include_keychain: false,
                include_tmp: false,
                overwrite: false,
                note: None,
                created_at_unix: Some(1_700_000_300),
            },
        )
        .unwrap_err();
        assert!(
            save_err.to_string().contains("symlink"),
            "expected symlink refusal on save, got: {save_err:#}"
        );
        fs::remove_file(container.join("Documents/escape.txt")).unwrap();

        // 2. Save clean snapshot, then inject symlink into stored data -> restore refuses.
        save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "clean-snap".to_string(),
                bundle_id: "com.example.app".to_string(),
                container_path: container.clone(),
                source_udid: None,
                keychain_dir: None,
                include_keychain: false,
                include_tmp: false,
                overwrite: false,
                note: None,
                created_at_unix: Some(1_700_000_301),
            },
        )
        .unwrap();
        symlink(
            &outside,
            store
                .data_dir("clean-snap")
                .unwrap()
                .join("Documents/sneaky-link"),
        )
        .unwrap();
        let restore_err = restore_container_snapshot(
            &store,
            &RestoreContainerSnapshotOptions {
                name: "clean-snap".to_string(),
                container_path: container,
                expected_bundle_id: None,
                keychain_dir: None,
                restore_keychain: false,
            },
        )
        .unwrap_err();
        assert!(
            restore_err.to_string().contains("symlink"),
            "expected symlink refusal on restore, got: {restore_err:#}"
        );

        // 3. Symlink at `<store_root>/<name>` -> delete refuses and never touches target dir.
        symlink(&outside_dir, store.root().join("linked-snap")).unwrap();
        let del_err = delete_app_snapshot(&store, "linked-snap").unwrap_err();
        assert!(
            del_err.to_string().contains("symlink"),
            "expected symlink refusal on delete, got: {del_err:#}"
        );
        assert!(outside_dir.join("keep.txt").is_file());
    }

    #[test]
    fn rollback_preserves_live_container_on_swap_or_keychain_failure() {
        let td = TempDir::new().unwrap();
        let store = SimSnapshotStore::new(td.path().join("snapshots"));
        let (container, keychain) = build_realistic_app_container(td.path());

        save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "rollback-snap".to_string(),
                bundle_id: "com.example.app".to_string(),
                container_path: container.clone(),
                source_udid: None,
                keychain_dir: Some(keychain.clone()),
                include_keychain: true,
                include_tmp: false,
                overwrite: false,
                note: None,
                created_at_unix: Some(1_700_000_400),
            },
        )
        .unwrap();

        // Write sentinel live state that must survive any failed restore intact.
        write_bytes(&container, "Documents/notes.txt", b"LIVE-MUST-SURVIVE");
        write_bytes(&container, "Documents/live-only.txt", b"KEEP-ME");

        // Case A: Mid-swap failure rolls back live container cleanly.
        let swap_err = restore_container_snapshot_with_swap(
            &store,
            &RestoreContainerSnapshotOptions {
                name: "rollback-snap".to_string(),
                container_path: container.clone(),
                expected_bundle_id: Some("com.example.app".to_string()),
                keychain_dir: None,
                restore_keychain: false,
            },
            |_staging, _live| bail!("injected atomic swap failure"),
        )
        .unwrap_err();
        assert!(
            swap_err.to_string().contains("rolled back"),
            "expected rollback context, got: {swap_err:#}"
        );
        assert_eq!(
            fs::read(container.join("Documents/notes.txt")).unwrap(),
            b"LIVE-MUST-SURVIVE"
        );
        assert_eq!(
            fs::read(container.join("Documents/live-only.txt")).unwrap(),
            b"KEEP-ME"
        );

        // Case B: Keychain restore failure (directory obstacle at keychain-2-debug.db) rolls back
        // the already-swapped live container cleanly too.
        let broken_kc = td.path().join("broken-kc");
        fs::create_dir_all(broken_kc.join("keychain-2-debug.db")).unwrap();
        let kc_err = restore_container_snapshot(
            &store,
            &RestoreContainerSnapshotOptions {
                name: "rollback-snap".to_string(),
                container_path: container.clone(),
                expected_bundle_id: Some("com.example.app".to_string()),
                keychain_dir: Some(broken_kc),
                restore_keychain: true,
            },
        )
        .unwrap_err();
        assert!(
            kc_err.to_string().contains("rolled back"),
            "expected container rollback on keychain failure, got: {kc_err:#}"
        );
        assert_eq!(
            fs::read(container.join("Documents/notes.txt")).unwrap(),
            b"LIVE-MUST-SURVIVE"
        );
        assert_eq!(
            fs::read(container.join("Documents/live-only.txt")).unwrap(),
            b"KEEP-ME"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apfs_clonefile_succeeds_on_target_volume_or_tempdir() {
        let td = match std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from) {
            Some(base_root) if base_root.is_dir() => TempDir::new_in(base_root).unwrap(),
            _ => TempDir::new().unwrap(),
        };
        let store = SimSnapshotStore::new(td.path().join("snapshots"));
        let (container, _) = build_realistic_app_container(td.path());

        let meta = save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "apfs-vol-check".to_string(),
                bundle_id: "com.example.apfs".to_string(),
                container_path: container.clone(),
                source_udid: None,
                keychain_dir: None,
                include_keychain: false,
                include_tmp: false,
                overwrite: false,
                note: None,
                created_at_unix: Some(1_700_000_500),
            },
        )
        .unwrap();
        assert!(
            meta.clonefile_used,
            "expected clonefile_used == true on APFS"
        );

        let report = restore_container_snapshot(
            &store,
            &RestoreContainerSnapshotOptions {
                name: "apfs-vol-check".to_string(),
                container_path: container,
                expected_bundle_id: Some("com.example.apfs".to_string()),
                keychain_dir: None,
                restore_keychain: false,
            },
        )
        .unwrap();
        assert!(
            report.clonefile_used,
            "expected clonefile_used == true on APFS restore"
        );
    }

    #[test]
    fn restores_empty_tmp_preserves_live_mcm_metadata_skips_corrupt_manifest_and_enforces_safety() {
        let td = TempDir::new().unwrap();
        let store = SimSnapshotStore::new(td.path().join("snapshots"));
        let (container, _) = build_realistic_app_container(td.path());
        write_bytes(
            &container,
            ".com.apple.mobile_container_manager.metadata.plist",
            b"SOURCE-DEVICE-IDENTITY",
        );

        // 1. Save excludes tmp/, restore recreates empty tmp/ and preserves live container's MCM plist.
        save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "seed-state".to_string(),
                bundle_id: "com.example.app".to_string(),
                container_path: container.clone(),
                source_udid: Some("11111111-2222-3333-4444-555555555555".to_string()),
                keychain_dir: None,
                include_keychain: false,
                include_tmp: false,
                overwrite: false,
                note: None,
                created_at_unix: Some(1_700_000_600),
            },
        )
        .unwrap();

        let target_container = td.path().join("target-container");
        fs::create_dir_all(target_container.join("tmp")).unwrap();
        write_bytes(
            &target_container,
            ".com.apple.mobile_container_manager.metadata.plist",
            b"LIVE-TARGET-IDENTITY",
        );
        restore_container_snapshot(
            &store,
            &RestoreContainerSnapshotOptions {
                name: "seed-state".to_string(),
                container_path: target_container.clone(),
                expected_bundle_id: Some("com.example.app".to_string()),
                keychain_dir: None,
                restore_keychain: false,
            },
        )
        .unwrap();
        assert!(target_container.join("tmp").is_dir());
        assert_eq!(
            fs::read_dir(target_container.join("tmp")).unwrap().count(),
            0
        );
        assert_eq!(
            fs::read(target_container.join(".com.apple.mobile_container_manager.metadata.plist"))
                .unwrap(),
            b"LIVE-TARGET-IDENTITY"
        );

        // 2. apply_seed_snapshot defaults restore_keychain to false.
        let seed_opts = seed_snapshot_restore_options("seed-state");
        assert_eq!(seed_opts.name, "seed-state");
        assert!(!seed_opts.restore_keychain);
        assert!(!RestoreSimSnapshotOptions::default().restore_keychain);

        // 3. Corrupt manifest in store is skipped cleanly without breaking list_app_snapshots.
        let corrupt_dir = store.root().join("corrupt-entry");
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join(SNAPSHOT_MANIFEST_FILENAME), b"{not-json").unwrap();
        let listed = list_app_snapshots(&store, None).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "seed-state");

        // 4. Keychain Shutdown guard refuses Booted/Booting/Unknown and permits Shutdown.
        let sample_devices = br#"{
          "devices": {
            "com.apple.CoreSimulator.SimRuntime.iOS-18-0": [
              {"udid": "11111111-2222-3333-4444-555555555555", "name": "iPhone A", "state": "Booted"},
              {"udid": "22222222-3333-4444-5555-666666666666", "name": "iPhone B", "state": "Shutdown"}
            ]
          }
        }"#;
        let state_a = parse_sim_device_state_from_json(
            sample_devices,
            "11111111-2222-3333-4444-555555555555",
        )
        .unwrap();
        let state_b = parse_sim_device_state_from_json(
            sample_devices,
            "22222222-3333-4444-5555-666666666666",
        )
        .unwrap();
        assert_eq!(state_a.as_deref(), Some("Booted"));
        assert_eq!(state_b.as_deref(), Some("Shutdown"));
        assert!(ensure_sim_shutdown_for_keychain(
            "11111111-2222-3333-4444-555555555555",
            state_a.as_deref(),
            "restore"
        )
        .is_err());
        assert!(ensure_sim_shutdown_for_keychain(
            "22222222-3333-4444-5555-666666666666",
            state_b.as_deref(),
            "restore"
        )
        .is_ok());
        assert!(ensure_sim_shutdown_for_keychain(
            "33333333-4444-5555-6666-777777777777",
            None,
            "save"
        )
        .is_err());

        // 5. Terminate failure classifier ignores not-running/Shutdown and surfaces real errors.
        assert!(is_ignorable_terminate_failure(
            Some(3),
            "found nothing to terminate"
        ));
        assert!(is_ignorable_terminate_failure(
            Some(149),
            "Invalid device state: Shutdown"
        ));
        assert!(is_ignorable_terminate_failure(
            Some(1),
            "No matching processes belonging to you were found"
        ));
        assert!(!is_ignorable_terminate_failure(
            Some(1),
            "CoreSimulatorService connection interrupted"
        ));

        // 6. Leading `-` UDID and leading `-` bundle ID are rejected.
        assert!(save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "bad-udid".to_string(),
                bundle_id: "com.example.app".to_string(),
                container_path: container.clone(),
                source_udid: Some("-abcdef01".to_string()),
                keychain_dir: None,
                include_keychain: false,
                include_tmp: false,
                overwrite: false,
                note: None,
                created_at_unix: Some(1_700_000_601),
            },
        )
        .is_err());
        assert!(save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "bad-bundle".to_string(),
                bundle_id: "-com.example.app".to_string(),
                container_path: container,
                source_udid: None,
                keychain_dir: None,
                include_keychain: false,
                include_tmp: false,
                overwrite: false,
                note: None,
                created_at_unix: Some(1_700_000_602),
            },
        )
        .is_err());
        assert!(save_sim_app_snapshot(
            &store,
            "booted",
            "com.example.app",
            &SaveSimSnapshotOptions {
                name: "booted-refused".to_string(),
                ..SaveSimSnapshotOptions::default()
            }
        )
        .is_err());
        assert!(restore_sim_app_snapshot(
            &store,
            "-11111111-2222-3333-4444-555555555555",
            "com.example.app",
            &RestoreSimSnapshotOptions {
                name: "seed-state".to_string(),
                restore_keychain: false,
            }
        )
        .is_err());
    }

    #[test]
    fn cow_snapshot_store_relocates_cross_volume_uses_apfs_same_volume_and_wraps_list_json() {
        let td = TempDir::new().unwrap();
        let container = td.path().join("app-container");
        fs::create_dir_all(container.join("Documents")).unwrap();
        fs::write(container.join("Documents/state.json"), b"{\"step\":1}").unwrap();

        // 1. Same-volume resolution keeps preferred_dir and performs real APFS clonefile on macOS.
        let preferred = td.path().join("out/.cow-snapshots");
        let fallback_root = td.path().join("cache/ux-cow-snapshots");
        let same_res = resolve_cow_snapshot_store_dir(
            &preferred,
            Some(&container),
            Some(&fallback_root),
            "explore:test-same",
        );
        assert!(!same_res.relocated_for_cow);
        assert!(same_res.same_volume_as_anchor);
        assert_eq!(same_res.store_dir, preferred);
        assert!(same_res.note.is_none());

        let store = SimSnapshotStore::new(&same_res.store_dir);
        let meta = save_container_snapshot(
            &store,
            &SaveContainerSnapshotOptions {
                name: "ux_n0".to_string(),
                bundle_id: "com.example.demo".to_string(),
                container_path: container.clone(),
                source_udid: None,
                keychain_dir: None,
                include_keychain: false,
                include_tmp: false,
                overwrite: true,
                note: None,
                created_at_unix: Some(1_700_000_700),
            },
        )
        .unwrap();
        assert_eq!(meta.name, "ux_n0");
        assert!(meta.file_count >= 1);
        #[cfg(target_os = "macos")]
        assert!(
            meta.clonefile_used,
            "same-volume APFS snapshot save must report clonefile_used=true"
        );

        // 1b. Non-existent relative `--out` path resolves its real cwd `st_dev` on Unix, and
        //     missing `anchor_dev` reports `same_volume_as_anchor == false` honestly.
        #[cfg(unix)]
        {
            let cwd = std::env::current_dir().unwrap();
            let cwd_dev = filesystem_device_id_for_path(&cwd);
            let rel_dev =
                filesystem_device_id_for_path(Path::new("nonexistent-rel-out/.cow-snapshots"));
            assert!(cwd_dev.is_some());
            assert_eq!(
                rel_dev, cwd_dev,
                "non-existent relative path must resolve to cwd's filesystem device id"
            );
            assert_eq!(filesystem_device_id_for_path(Path::new("")), cwd_dev);
        }
        let no_anchor = resolve_cow_snapshot_store_dir_with_devs(
            &preferred,
            Some(1),
            None,
            Some(&fallback_root),
            Some(1),
            "explore:no-anchor",
        );
        assert!(!no_anchor.relocated_for_cow);
        assert!(
            !no_anchor.same_volume_as_anchor,
            "missing anchor_dev must not falsely report same_volume_as_anchor=true"
        );

        // 2. Cross-volume preferred dir relocates onto anchor's volume when fallback matches anchor,
        //    using distinct `ux-explore-*` / `ux-session-*` prefixes.
        let ext_preferred = Path::new("/mnt/external-disk/out/.cow-snapshots");
        let reloc = resolve_cow_snapshot_store_dir_with_devs(
            ext_preferred,
            Some(99),
            Some(1),
            Some(&fallback_root),
            Some(1),
            "explore:ext-run",
        );
        assert!(reloc.relocated_for_cow);
        assert!(reloc.same_volume_as_anchor);
        assert!(reloc.store_dir.starts_with(&fallback_root));
        assert!(reloc
            .store_dir
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with("ux-explore-")));
        assert!(reloc
            .note
            .as_deref()
            .unwrap_or("")
            .contains("relocated CoW working snapshots"));

        let sess_reloc = resolve_cow_snapshot_store_dir_with_devs(
            ext_preferred,
            Some(99),
            Some(1),
            Some(&fallback_root),
            Some(1),
            "session:/mnt/external-disk/sess",
        );
        assert!(sess_reloc
            .store_dir
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with("ux-session-")));

        // 3. When no fallback shares anchor's volume, reports cross-volume EXDEV note honestly.
        let no_match = resolve_cow_snapshot_store_dir_with_devs(
            ext_preferred,
            Some(99),
            Some(1),
            Some(&fallback_root),
            Some(77),
            "explore:no-match",
        );
        assert!(!no_match.relocated_for_cow);
        assert!(!no_match.same_volume_as_anchor);
        assert_eq!(no_match.store_dir, ext_preferred);
        assert!(no_match.note.as_deref().unwrap_or("").contains("EXDEV"));

        // 3b. Orphan sweep deletes dead-PID `ux-explore-*` dirs while preserving live explores,
        //     `ux-session-*` dirs, and symlinked entries.
        let sweep_root = td.path().join("cow-sweep");
        fs::create_dir_all(&sweep_root).unwrap();
        let dead_explore = sweep_root.join("ux-explore-dead000011112222");
        let live_explore = sweep_root.join("ux-explore-live000011112222");
        let sess_dir = sweep_root.join("ux-session-aaaa000011112222");
        write_cow_owner_pid(&dead_explore, 999_991).unwrap();
        write_cow_owner_pid(&live_explore, std::process::id()).unwrap();
        write_cow_owner_pid(&sess_dir, 999_991).unwrap();
        #[cfg(unix)]
        {
            let outside = td.path().join("outside-keep");
            fs::create_dir_all(&outside).unwrap();
            fs::write(outside.join(COW_OWNER_PID_FILENAME), "999991\n").unwrap();
            std::os::unix::fs::symlink(&outside, sweep_root.join("ux-explore-symlinked")).unwrap();
        }
        let swept = sweep_dead_ux_explore_cow_dirs_with(&sweep_root, |pid| pid == 999_991);
        assert_eq!(swept, 1, "only dead ux-explore-* dir should be swept");
        assert!(!dead_explore.exists());
        assert!(live_explore.is_dir());
        assert!(sess_dir.is_dir(), "ux-session-* must never be swept");
        #[cfg(unix)]
        assert!(
            td.path().join("outside-keep").is_dir(),
            "symlinked ux-explore-* target must never be deleted"
        );

        // 4. `SimSnapshotListReport` serializes structured `{ ok, store, count, snapshots }`.
        let snaps = list_app_snapshots(&store, None).unwrap();
        let report = SimSnapshotListReport::new(store.root(), snaps);
        let val = serde_json::to_value(&report).unwrap();
        assert_eq!(val["ok"], serde_json::json!(true));
        assert_eq!(val["count"], serde_json::json!(1));
        assert_eq!(
            val["store"].as_str(),
            Some(store.root().to_string_lossy().as_ref())
        );
        assert_eq!(val["snapshots"].as_array().map(Vec::len), Some(1));
        assert_eq!(val["snapshots"][0]["name"], serde_json::json!("ux_n0"));
    }

    #[test]
    fn compute_snapshot_tree_stats_bounds_depth_and_hashes_deep_tree_on_small_stack() {
        let td = tempfile::tempdir().unwrap();
        let deep_root = td.path().join("deep");
        fs::create_dir_all(&deep_root).unwrap();

        let payload = b"snapshot-leaf-payload-across-64-levels";
        let leaf_hex = xcloom_core::sha256_reader_hex(&payload[..]).unwrap();

        // Build `MAX_SNAPSHOT_TREE_DEPTH - 1` nested subdirectories so the leaf file is hashed at
        // depth `MAX_SNAPSHOT_TREE_DEPTH - 1` (the deepest allowed level).
        let mut cur = deep_root.clone();
        let mut expected_hasher = Sha256::new();
        let mut rel_parts = Vec::new();
        for lvl in 0..(MAX_SNAPSHOT_TREE_DEPTH - 1) {
            let name = format!("d{lvl:02}");
            cur = cur.join(&name);
            fs::create_dir(&cur).unwrap();
            rel_parts.push(name);
            let norm = rel_parts.join("/");
            expected_hasher.update(b"D\0data/");
            expected_hasher.update(norm.as_bytes());
            expected_hasher.update(b"\n");
        }
        let leaf_path = cur.join("leaf.bin");
        fs::write(&leaf_path, payload).unwrap();
        rel_parts.push("leaf.bin".to_string());
        let leaf_norm = rel_parts.join("/");
        expected_hasher.update(b"F\0data/");
        expected_hasher.update(leaf_norm.as_bytes());
        expected_hasher.update(b"\0");
        expected_hasher.update(payload.len().to_string().as_bytes());
        expected_hasher.update(b"\0");
        expected_hasher.update(leaf_hex.as_bytes());
        expected_hasher.update(b"\n");
        let expected_digest = hex::encode(expected_hasher.finalize());

        // Verify both the 64-directory depth cap and matching digest on a 2 MiB stack thread
        // (confirming heap-buffered SHA-256 works cleanly across MAX_SNAPSHOT_TREE_DEPTH frames).
        let deep_for_ok = deep_root.clone();
        let stats = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || compute_snapshot_tree_stats(&deep_for_ok, None))
            .unwrap()
            .join()
            .unwrap()
            .expect("depth MAX_SNAPSHOT_TREE_DEPTH - 1 must succeed");
        assert_eq!(stats.file_count, 1);
        assert_eq!(stats.total_bytes, payload.len() as u64);
        assert_eq!(stats.digest_sha256, expected_digest);

        // One more nested directory crosses `MAX_SNAPSHOT_TREE_DEPTH` and must fail closed.
        let too_deep = cur.join("too_deep");
        fs::create_dir(&too_deep).unwrap();
        let deep_for_err = deep_root.clone();
        let err = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || compute_snapshot_tree_stats(&deep_for_err, None))
            .unwrap()
            .join()
            .unwrap()
            .err()
            .expect("depth >= MAX_SNAPSHOT_TREE_DEPTH must fail closed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!(
                "nested deeper than {MAX_SNAPSHOT_TREE_DEPTH} directories"
            )),
            "expected depth-cap error, got: {msg}"
        );
    }
}
