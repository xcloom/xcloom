//! Snapshot store layout, name validation, manifest metadata, listing, deletion, and formatting.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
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

pub(super) fn next_staging_nonce() -> String {
    let seq = STAGING_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}-{seq}", std::process::id())
}

pub(super) fn current_unix_secs() -> u64 {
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

    pub(super) fn ensure_canonical_root(&self) -> Result<PathBuf> {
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

    pub(super) fn existing_canonical_root(&self) -> Result<Option<PathBuf>> {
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
