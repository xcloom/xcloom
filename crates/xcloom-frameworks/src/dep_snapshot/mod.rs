//! Content-addressed APFS `clonefile(2)` dependency snapshot store for `Pods/`
//! and `node_modules/`, with atomic staging, strict repository and symlink
//! confinement, store-side restore records, and deterministic LRU GC.
//!
//! # Trust boundary
//!
//! All local caches owned by the invoking OS user (the dependency snapshot
//! store, CAS, and DerivedData) can be read or modified by any untrusted code
//! running under that same OS UID. Same-UID key files or in-process checks
//! cannot stop cache poisoning. Untrusted builds therefore neither read nor
//! write this store ([`DepSnapshotStore::open_for_trust_policy`] rejects any
//! untrusted policy), and real isolation requires running untrusted builds
//! under a separate OS user or on a separate machine (such as a remote
//! untrusted worker slot).
//!
//! Restore verification records live strictly inside `<store_root>/restores/`;
//! worktree-resident JSON files are never read or trusted.

mod fs_ops;
mod store;
mod verify;

#[cfg(test)]
mod tests;

pub use store::DepSnapshotStore;
pub(crate) use verify::has_restore_record;
pub use verify::{
    compute_tree_stat_signature, read_snapshot_stamp, verify_snapshot_stamp,
    verify_snapshot_stamp_with_store,
};

use crate::detect::ProjectDetection;
use crate::env_resolver::{derive_env_tag_from_resolved_env, EnvResolution};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use verify::{compute_tree_content_digest, verify_tree_confinement};

/// Process-global monotonic counter combined with PID and nanosecond timestamp
/// so concurrent writers in the same process (even across distinct `DepSnapshotStore`
/// handles) or after PID reuse never collide on temporary filenames.
static GLOBAL_TEMP_NONCE: AtomicU64 = AtomicU64::new(1);

pub(super) fn next_unique_nonce() -> String {
    let seq = GLOBAL_TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{}-{}", std::process::id(), nanos, seq)
}

/// Legacy worktree stamp filename cleared before package-manager runs.
/// Worktree-resident files with this name are never read or trusted for
/// verification; authoritative restore records live under `<store_root>/restores/`.
pub const STAMP_FILE_NAME: &str = ".xcloom-dep-snapshot.json";

pub(super) const MAX_RECORD_BYTES: u64 = 64 * 1024;

pub(super) const REPO_ROOT_LOCKFILES: &[&str] = &[
    "Podfile.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "Package.resolved",
];

/// Supported dependency directory kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DepKind {
    Pods,
    NodeModules,
}

impl DepKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pods => "pods",
            Self::NodeModules => "node_modules",
        }
    }

    pub fn default_dir_name(self) -> &'static str {
        match self {
            Self::Pods => "Pods",
            Self::NodeModules => "node_modules",
        }
    }
}

impl fmt::Display for DepKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Content-addressed key combining dependency kind, lockfile SHA-256, and environment tag.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DepSnapshotKey {
    pub kind: DepKind,
    pub lockfile_path: String,
    pub lockfile_sha256: String,
    pub env_tag: String,
    pub key: String,
}

impl DepSnapshotKey {
    /// Derives a snapshot key for CocoaPods `Pods/` from `Podfile.lock` and a platform/Xcode tag.
    pub fn for_pods(podfile_lock: &Path, platform_xcode_tag: &str) -> Result<Self, SnapshotError> {
        Self::from_lockfile(DepKind::Pods, podfile_lock, None, platform_xcode_tag)
    }

    /// Derives a snapshot key for `node_modules/` from a JS lockfile and a Node major tag.
    pub fn for_node_modules(
        js_lockfile: &Path,
        node_major_tag: &str,
    ) -> Result<Self, SnapshotError> {
        Self::from_lockfile(DepKind::NodeModules, js_lockfile, None, node_major_tag)
    }

    /// Derives a snapshot key from an on-disk lockfile, with an optional clean display path
    /// (for example `"ios/Podfile.lock"` or `"pnpm-lock.yaml"`).
    pub fn from_lockfile(
        kind: DepKind,
        lockfile_path: &Path,
        display_path: Option<&str>,
        env_tag: &str,
    ) -> Result<Self, SnapshotError> {
        if env_tag.trim().is_empty() {
            return Err(SnapshotError::InvalidInput(
                "env_tag must not be empty".to_string(),
            ));
        }
        let bytes = fs::read(lockfile_path).map_err(|s| io_err(lockfile_path, s))?;
        let label = match display_path {
            Some(p) => sanitize_lockfile_label(p)?,
            None => {
                let name = lockfile_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| {
                        SnapshotError::InvalidInput(format!(
                            "lockfile path {} has no valid filename",
                            lockfile_path.display()
                        ))
                    })?;
                sanitize_lockfile_label(name)?
            }
        };
        Self::from_lockfile_bytes(kind, &label, &bytes, env_tag)
    }

    /// Pure deterministic key derivation from raw lockfile bytes.
    pub fn from_lockfile_bytes(
        kind: DepKind,
        lockfile_label: &str,
        lockfile_bytes: &[u8],
        env_tag: &str,
    ) -> Result<Self, SnapshotError> {
        if env_tag.trim().is_empty() {
            return Err(SnapshotError::InvalidInput(
                "env_tag must not be empty".to_string(),
            ));
        }
        let lockfile_path = sanitize_lockfile_label(lockfile_label)?;
        let lockfile_sha256 = hex::encode(Sha256::digest(lockfile_bytes));
        let env_hash = hex::encode(Sha256::digest(env_tag.as_bytes()));
        let key = format!("{}-{}-{}", kind.as_str(), lockfile_sha256, &env_hash[..16]);
        Ok(Self {
            kind,
            lockfile_path,
            lockfile_sha256,
            env_tag: env_tag.to_string(),
            key,
        })
    }

    /// Derives a v2 snapshot key incorporating `patches/` directory contents,
    /// `package.json` `scripts` digest, and an optional `node_modules_key` (for
    /// React Native / Expo `Pods/` snapshots), while preserving pure lockfile
    /// SHA-256 binding for capture/restore/verify.
    pub fn from_lockfile_v2(
        kind: DepKind,
        lockfile_path: &Path,
        display_path: Option<&str>,
        env_tag: &str,
        inputs: &SnapshotKeyInputs,
    ) -> Result<Self, SnapshotError> {
        compute_snapshot_key_v2(kind, lockfile_path, display_path, env_tag, inputs)
    }
}

/// Additional dependency-affecting inputs hashed by [`compute_snapshot_key_v2`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotKeyInputs {
    /// Repository root used to locate default `patches/` and `package.json` when not overridden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_root: Option<PathBuf>,
    /// Explicit `patches/` directory (defaults to `<repo_root>/patches` if present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patches_dir: Option<PathBuf>,
    /// Explicit `package.json` path (defaults to `<repo_root>/package.json` if present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_json_path: Option<PathBuf>,
    /// Optional `node_modules` snapshot key chained into React Native / Expo `Pods/` keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_modules_key: Option<String>,
}

/// Backwards-compatible free-function wrapper around [`DepSnapshotKey::from_lockfile`].
pub fn compute_snapshot_key(
    kind: DepKind,
    lockfile_path: &Path,
    display_path: Option<&str>,
    env_tag: &str,
) -> Result<DepSnapshotKey, SnapshotError> {
    DepSnapshotKey::from_lockfile(kind, lockfile_path, display_path, env_tag)
}

/// Computes a complete v2 dependency snapshot key that hashes:
/// - `kind` and `lockfile_path` contents (`lockfile_sha256`),
/// - `env_tag` (typically produced by [`derive_env_tag_from_resolved_env`]),
/// - `patches/` directory contents (when present),
/// - `package.json` `scripts` map in deterministic sorted key order (when present),
/// - `node_modules_key` (for React Native / Expo `Pods/` snapshots that depend on JS native modules).
pub fn compute_snapshot_key_v2(
    kind: DepKind,
    lockfile_path: &Path,
    display_path: Option<&str>,
    env_tag: &str,
    inputs: &SnapshotKeyInputs,
) -> Result<DepSnapshotKey, SnapshotError> {
    if env_tag.trim().is_empty() {
        return Err(SnapshotError::InvalidInput(
            "env_tag must not be empty".to_string(),
        ));
    }

    let patches_dir = inputs
        .patches_dir
        .clone()
        .or_else(|| inputs.repo_root.as_ref().map(|r| r.join("patches")));
    let patches_digest = match patches_dir {
        Some(dir) if dir.is_dir() => {
            let canon = fs::canonicalize(&dir).map_err(|s| io_err(&dir, s))?;
            if let Some(repo) = &inputs.repo_root {
                let canon_repo = fs::canonicalize(repo).map_err(|s| io_err(repo, s))?;
                if !canon.starts_with(&canon_repo) {
                    return Err(SnapshotError::SymlinkEscape {
                        path: dir,
                        target: canon,
                        root: canon_repo,
                    });
                }
            }
            verify_tree_confinement(&canon)?;
            Some(compute_tree_content_digest(&canon)?.digest)
        }
        _ => None,
    };

    let pkg_json_path = inputs
        .package_json_path
        .clone()
        .or_else(|| inputs.repo_root.as_ref().map(|r| r.join("package.json")));
    let scripts_digest = match pkg_json_path {
        Some(path) if path.is_file() => compute_package_json_scripts_digest(&path)?,
        _ => None,
    };

    let mut v2_hasher = Sha256::new();
    v2_hasher.update(b"xcloom-dep-key-v2\0");
    v2_hasher.update(env_tag.as_bytes());
    v2_hasher.update(b"\0");
    match &patches_digest {
        Some(d) => {
            v2_hasher.update(b"P\0");
            v2_hasher.update(d.as_bytes());
            v2_hasher.update(b"\0");
        }
        None => v2_hasher.update(b"P-\0"),
    }
    match &scripts_digest {
        Some(d) => {
            v2_hasher.update(b"S\0");
            v2_hasher.update(d.as_bytes());
            v2_hasher.update(b"\0");
        }
        None => v2_hasher.update(b"S-\0"),
    }
    match &inputs.node_modules_key {
        Some(nm) => {
            v2_hasher.update(b"N\0");
            v2_hasher.update(nm.as_bytes());
            v2_hasher.update(b"\0");
        }
        None => v2_hasher.update(b"N-\0"),
    }
    let v2_suffix = hex::encode(v2_hasher.finalize());
    let composite_env_tag = format!("{env_tag}|v2:{}", &v2_suffix[..16]);

    DepSnapshotKey::from_lockfile(kind, lockfile_path, display_path, &composite_env_tag)
}

fn compute_package_json_scripts_digest(path: &Path) -> Result<Option<String>, SnapshotError> {
    let raw = fs::read_to_string(path).map_err(|s| io_err(path, s))?;
    let val: serde_json::Value = serde_json::from_str(&raw).map_err(|err| {
        SnapshotError::InvalidInput(format!("malformed package.json {}: {err}", path.display()))
    })?;
    let Some(scripts_obj) = val.get("scripts").and_then(|v| v.as_object()) else {
        return Ok(None);
    };
    let ordered: BTreeMap<&String, &serde_json::Value> = scripts_obj.iter().collect();
    let canonical_bytes = serde_json::to_vec(&ordered).map_err(|err| {
        SnapshotError::InvalidInput(format!(
            "failed to serialize package.json scripts from {}: {err}",
            path.display()
        ))
    })?;
    Ok(Some(hex::encode(Sha256::digest(&canonical_bytes))))
}

/// Derived deterministic v2 snapshot keys for a detected project and resolved environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSnapshotKeys {
    pub env_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_modules: Option<DepSnapshotKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pods: Option<DepSnapshotKey>,
}

/// Derives deterministic v2 snapshot keys for `detection` using the auto-derived
/// cross-shell environment tag from `env`.
///
/// For React Native and Expo projects, the `Pods/` snapshot key automatically chains
/// the `node_modules/` snapshot key so native pod specs stay bound to JS dependencies.
pub fn compute_project_snapshot_keys(
    detection: &ProjectDetection,
    env: &EnvResolution,
) -> Result<ProjectSnapshotKeys, SnapshotError> {
    let env_tag = derive_env_tag_from_resolved_env(env);
    let base_inputs = SnapshotKeyInputs {
        repo_root: Some(detection.repo_root.clone()),
        patches_dir: None,
        package_json_path: None,
        node_modules_key: None,
    };

    let node_modules = match &detection.js_lockfile {
        Some(lock) => {
            let display = lock
                .strip_prefix(
                    detection
                        .workspace_root
                        .as_deref()
                        .unwrap_or(&detection.repo_root),
                )
                .ok()
                .and_then(|p| p.to_str());
            Some(compute_snapshot_key_v2(
                DepKind::NodeModules,
                lock,
                display,
                &env_tag,
                &base_inputs,
            )?)
        }
        None => None,
    };

    let pods = match &detection.podfile_lock {
        Some(lock) => {
            let display = lock
                .strip_prefix(&detection.repo_root)
                .ok()
                .and_then(|p| p.to_str());
            let mut pods_inputs = base_inputs;
            pods_inputs.node_modules_key = node_modules.as_ref().map(|k| k.key.clone());
            Some(compute_snapshot_key_v2(
                DepKind::Pods,
                lock,
                display,
                &env_tag,
                &pods_inputs,
            )?)
        }
        None => None,
    };

    Ok(ProjectSnapshotKeys {
        env_tag,
        node_modules,
        pods,
    })
}

/// Store-side restore record persisted at
/// `<store_root>/restores/<sha256(canonical_target_path)>.json`.
///
/// Serves as the authoritative trust anchor for O(1) snapshot verification and
/// product-reuse keying; worktree-resident JSON files are never trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepSnapshotStamp {
    pub canonical_target_path: PathBuf,
    pub kind: DepKind,
    pub lockfile_path: String,
    pub lockfile_sha256: String,
    pub snapshot_key: String,
    pub tree_digest: String,
    pub tree_stat_signature: String,
}

/// On-disk manifest stored alongside each snapshot tree in the store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepSnapshotManifest {
    pub key: String,
    pub kind: DepKind,
    pub lockfile_path: String,
    pub lockfile_sha256: String,
    pub env_tag: String,
    pub tree_digest: String,
    pub file_count: u64,
    pub total_bytes: u64,
    pub created_unix_nanos: u64,
    pub last_accessed_unix_nanos: u64,
}

/// Result of capturing a dependency directory into the snapshot store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCaptureOutcome {
    pub key: DepSnapshotKey,
    pub tree_digest: String,
    pub file_count: u64,
    pub total_bytes: u64,
    pub used_apfs_clonefile: bool,
}

/// Result of restoring a dependency directory from the snapshot store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreOutcome {
    pub key: DepSnapshotKey,
    pub restored_dir: PathBuf,
    pub stamp: DepSnapshotStamp,
    pub tree_digest: String,
    pub file_count: u64,
    pub total_bytes: u64,
    pub used_apfs_clonefile: bool,
}

/// Summary returned by [`DepSnapshotStore::gc_snapshots`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    pub evicted_keys: Vec<String>,
    pub reclaimed_bytes: u64,
    pub remaining_bytes: u64,
    pub remaining_snapshots: usize,
    /// Number of stale/orphaned entries removed from `<store_root>/staging/`.
    #[serde(default)]
    pub pruned_staging_entries: usize,
    /// Number of orphaned restore records removed from `<store_root>/restores/`.
    #[serde(default)]
    pub pruned_restore_records: usize,
}

/// Explicit errors from snapshot capture, verification, restore, or GC.
#[derive(Debug)]
pub enum SnapshotError {
    InvalidInput(String),
    UnsafeTarget {
        target: PathBuf,
        detail: String,
    },
    UntrustedBuildForbidden {
        store_root: PathBuf,
    },
    LockfileSourceMismatch {
        kind: DepKind,
        source_dir: PathBuf,
        detail: String,
    },
    SymlinkEscape {
        path: PathBuf,
        target: PathBuf,
        root: PathBuf,
    },
    ManifestCorrupted {
        path: PathBuf,
        detail: String,
    },
    DigestMismatch {
        key: String,
        expected: String,
        actual: String,
    },
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid snapshot input: {msg}"),
            Self::UnsafeTarget { target, detail } => {
                write!(
                    f,
                    "unsafe snapshot restore target {}: {detail}",
                    target.display()
                )
            }
            Self::UntrustedBuildForbidden { store_root } => write!(
                f,
                "untrusted builds may neither read nor write snapshot store {}; isolate untrusted builds under a separate OS user or worker",
                store_root.display()
            ),
            Self::LockfileSourceMismatch {
                kind,
                source_dir,
                detail,
            } => write!(
                f,
                "source {kind} directory {} does not match lockfile: {detail}",
                source_dir.display()
            ),
            Self::SymlinkEscape { path, target, root } => write!(
                f,
                "symlink {} -> {} escapes dependency root {}",
                path.display(),
                target.display(),
                root.display()
            ),
            Self::ManifestCorrupted { path, detail } => {
                write!(f, "corrupted snapshot manifest {}: {detail}", path.display())
            }
            Self::DigestMismatch {
                key,
                expected,
                actual,
            } => write!(
                f,
                "snapshot {key} integrity check failed: expected digest {expected}, computed {actual}"
            ),
            Self::Io { path, source } => {
                write!(f, "snapshot I/O error at {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for SnapshotError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub(super) fn io_err(path: &Path, source: std::io::Error) -> SnapshotError {
    SnapshotError::Io {
        path: path.to_path_buf(),
        source,
    }
}

pub(super) fn unsafe_target(target: &Path, detail: impl Into<String>) -> SnapshotError {
    SnapshotError::UnsafeTarget {
        target: target.to_path_buf(),
        detail: detail.into(),
    }
}

pub(super) fn mismatch(
    kind: DepKind,
    source_dir: &Path,
    detail: impl Into<String>,
) -> SnapshotError {
    SnapshotError::LockfileSourceMismatch {
        kind,
        source_dir: source_dir.to_path_buf(),
        detail: detail.into(),
    }
}

pub(super) fn sanitize_lockfile_label(raw: &str) -> Result<String, SnapshotError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SnapshotError::InvalidInput(
            "lockfile path must be non-empty and contain no NUL bytes".to_string(),
        ));
    }
    let mut parts = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SnapshotError::InvalidInput(format!(
                    "lockfile path must be a confined relative path: {raw}"
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(SnapshotError::InvalidInput(format!(
            "lockfile path resolved to empty: {raw}"
        )));
    }
    Ok(parts.join("/"))
}

pub(super) fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn is_valid_snapshot_key_for(key: &str, kind: DepKind, lockfile_sha256: &str) -> bool {
    let prefix = format!("{}-{}-", kind.as_str(), lockfile_sha256);
    let Some(suffix) = key.strip_prefix(&prefix) else {
        return false;
    };
    suffix.len() == 16
        && suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
