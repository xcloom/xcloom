//! Pre-baked Apple SDK Clang `.pcm` module cache seeding and golden-image baker.
//!
//! Ephemeral macOS VMs start with a cold per-build `module-cache` directory, paying `0.8-2.5 s`
//! to recompile SDK `.pcm` modules (`Foundation`, `UIKit`/`AppKit`, `SwiftUI`) via
//! `swift-frontend -typecheck`. A golden image (or local warm host) can pre-bake those SDK
//! `.pcm` buckets (and top-level `*.swiftmodule` files) once via [`bake_prebaked_sdk_pcm_cache`]
//! into `/usr/local/share/xcloom/sdk-pcm-cache` (or `XCLOOM_PREBAKED_PCM_DIR`).
//!
//! Clang resolves `-module-cache-path` via `realpath` and embeds that literal path into every
//! `.pcm` header (`MODULE_CACHE_PATH`). Loading a `.pcm` from a different path hard-fails
//! `swift-frontend`. Therefore [`bake_prebaked_sdk_pcm_cache`] bakes directly at the exact
//! canonical `baked_module_cache_path`, records it in `manifest.json`, and
//! [`try_seed_prebaked_sdk_pcm_cache`] fails closed with `module_cache_path_mismatch` whenever
//! the runtime `shared_module_cache` canonical path differs (falling back cleanly to normal
//! cold prewarming).

use super::app_build::is_module_cache_cold;
use super::toolchain::{
    frontend_sdk_canon_args, macos_direct_target_triple_for_arch, MacosDirectToolchain,
    NEXT_STAGE_SEQ,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;

/// Environment variable overriding the pre-baked Apple SDK `.pcm` module cache directory.
/// Set to `0`, `off`, `none`, or `false` to disable pre-baked seeding explicitly.
pub const XCLOOM_PREBAKED_PCM_DIR_ENV: &str = "XCLOOM_PREBAKED_PCM_DIR";

/// Optional environment variable overriding the build's `shared_module_cache` directory to a
/// deterministic canonical absolute path (for single-job ephemeral VMs whose `work_dir` carries a
/// per-job UUID so pre-baked `.pcm` caches hit `baked_module_cache_path` 100% of the time).
/// Unset by default so concurrent local builds stay isolated per `<work_dir>/module-cache`.
pub const XCLOOM_SHARED_MODULE_CACHE_PATH_ENV: &str = "XCLOOM_SHARED_MODULE_CACHE_PATH";

/// Default golden-image directory where pre-baked Apple SDK `.pcm` caches are stored.
pub const DEFAULT_PREBAKED_PCM_DIR: &str = "/usr/local/share/xcloom/sdk-pcm-cache";

/// Current `manifest.json` schema version for pre-baked Apple SDK `.pcm` cache slots.
pub const PREBAKED_PCM_MANIFEST_SCHEMA_VERSION: u32 = 1;

const PREBAKED_PCM_MANIFEST_FILENAME: &str = "manifest.json";
const MAX_PREBAKED_PCM_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_PCM_BUCKET_WALK_DEPTH: usize = 8;

/// Canonicalize a module-cache directory path to match Clang's `realpath` behavior (e.g.
/// `/tmp/...` -> `/private/tmp/...`, `/var/...` -> `/private/var/...`), even when the leaf
/// directory does not exist yet.
pub fn canonicalize_module_cache_path(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        bail!("module cache path must not be empty");
    }
    if let Ok(canon) = fs::canonicalize(path) {
        return Ok(canon);
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .context("resolving current_dir for module cache path")?
            .join(path)
    };
    let mut cleaned = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => cleaned.push(p.as_os_str()),
            Component::RootDir => cleaned.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                cleaned.pop();
            }
            Component::Normal(seg) => cleaned.push(seg),
        }
    }
    let mut existing = cleaned.as_path();
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name);
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent;
    }
    let mut resolved = fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf());
    for seg in tail.into_iter().rev() {
        resolved.push(seg);
    }
    Ok(resolved)
}

fn canonical_path_string(path: &Path) -> Result<String> {
    let canon = canonicalize_module_cache_path(path)?;
    canon
        .to_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 module cache path: {}", canon.display()))
}

fn is_safe_bake_target_path(canon: &Path) -> bool {
    let normal_count = canon
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    if !canon.is_absolute() || normal_count < 2 {
        return false;
    }
    let Some(s) = canon.to_str() else {
        return false;
    };
    !matches!(
        s.trim_end_matches('/'),
        "/tmp"
            | "/private/tmp"
            | "/var"
            | "/private/var"
            | "/var/tmp"
            | "/private/var/tmp"
            | "/etc"
            | "/private/etc"
            | "/Users"
            | "/System"
            | "/Library"
            | "/Applications"
    )
}

/// Resolve the build's shared Clang/Swift module cache directory.
///
/// When `subdir == "module-cache"` and `XCLOOM_SHARED_MODULE_CACHE_PATH` is set to a safe
/// absolute path (no `..` components, depth >= 2), returns its canonicalized `realpath` so
/// ephemeral VMs with UUID `work_dir`s match a golden-image pre-baked `.pcm` cache path 1:1.
/// Otherwise returns the canonicalized `<base_dir>/<subdir>` path (matching Clang's `realpath`).
pub fn resolve_shared_module_cache_dir(base_dir: &Path, subdir: &str) -> PathBuf {
    let env_val = env::var(XCLOOM_SHARED_MODULE_CACHE_PATH_ENV).ok();
    resolve_shared_module_cache_dir_with_override(base_dir, subdir, env_val.as_deref())
}

/// An implicit Clang/Swift module cache of a build (`subdir` is `module-cache`, or
/// `watchos-module-cache` for embedded watchOS apps): under the global cache root for a trusted
/// build that has one, otherwise under the build's CAS root. These are the roots the build sandbox
/// lets the build write, so an untrusted build never writes `.pcm` files a trusted build later
/// loads. `XCLOOM_SHARED_MODULE_CACHE_PATH` still takes precedence for `module-cache`.
///
/// Every worktree that builds against the same cache root therefore shares one module cache, the
/// way Xcode shares `ModuleCache.noindex` across projects. A per-worktree cache made the first
/// compile in a new worktree rebuild every SDK `.pcm`, even when all of its targets were restored
/// from the CAS, so the first edit there cost several times a steady-state edit. Sharing is safe:
/// Clang serializes concurrent writers with lock files and atomic renames, each build re-validates
/// modules once against its own fresh session file, and an implicit module's file name hashes its
/// module map path, so modules defined inside one worktree never replace another worktree's.
pub(crate) fn resolve_build_module_cache_dir(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    trusted: bool,
    subdir: &str,
) -> PathBuf {
    let root = global_cache_dir.filter(|_| trusted).unwrap_or(cache_dir);
    resolve_shared_module_cache_dir(root, subdir)
}

/// Deterministic helper backing [`resolve_shared_module_cache_dir`] with an explicit override value.
pub fn resolve_shared_module_cache_dir_with_override(
    base_dir: &Path,
    subdir: &str,
    env_override: Option<&str>,
) -> PathBuf {
    if subdir == "module-cache"
        && let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty())
    {
        let candidate = Path::new(raw);
        let has_parent_ref = candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir));
        if candidate.is_absolute()
            && !has_parent_ref
            && let Ok(canon) = canonicalize_module_cache_path(candidate)
            && is_safe_bake_target_path(&canon)
        {
            return canon;
        }
    }
    let fallback = base_dir.join(subdir);
    canonicalize_module_cache_path(&fallback).unwrap_or(fallback)
}

/// Exact compiler/SDK/path identity required to match or bake a pre-baked `.pcm` cache slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrebakedPcmSpec {
    pub xcode_product_build: String,
    pub sdk_version: String,
    pub sdk_build_version: String,
    pub swift_version: String,
    pub platform: ApplePlatform,
    pub arch: String,
    pub deployment_target: String,
    pub swift_language_mode: String,
    pub is_debug: bool,
    pub emit_debug_info: bool,
    pub extra_c_defs: Vec<String>,
    /// Canonical `realpath` of the `-module-cache-path` embedded by Clang inside `.pcm` headers.
    pub baked_module_cache_path: String,
}

impl PrebakedPcmSpec {
    /// Construct a normalized pre-baked `.pcm` specification from a probed direct toolchain and
    /// target `module-cache` directory path (canonicalized to match Clang's `realpath`).
    #[allow(clippy::too_many_arguments)]
    pub fn from_toolchain(
        tc: &MacosDirectToolchain,
        arch: &str,
        deployment_target: &str,
        swift_language_mode: &str,
        is_debug: bool,
        emit_debug_info: bool,
        extra_c_defs: &[String],
        target_module_cache_path: &Path,
    ) -> Self {
        let baked_module_cache_path = canonical_path_string(target_module_cache_path)
            .unwrap_or_else(|_| target_module_cache_path.display().to_string());
        Self {
            xcode_product_build: tc.xcode_product_build.trim().to_string(),
            sdk_version: tc.sdk_version.trim().to_string(),
            sdk_build_version: tc.sdk_build_version.trim().to_string(),
            swift_version: tc.swift_version.trim().to_string(),
            platform: tc.platform,
            arch: arch.trim().to_string(),
            deployment_target: deployment_target.trim().to_string(),
            swift_language_mode: swift_language_mode.trim().to_string(),
            is_debug,
            emit_debug_info,
            extra_c_defs: normalize_extra_c_defs(extra_c_defs),
            baked_module_cache_path,
        }
    }

    /// Deterministic directory name under `prebaked_root` for this exact toolchain/flag/path tuple.
    pub fn slot_dir_name(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"xcloom-prebaked-pcm-slot-v2\0");
        h.update(self.xcode_product_build.trim().as_bytes());
        h.update(b"\0");
        h.update(self.sdk_version.trim().as_bytes());
        h.update(b"\0");
        h.update(self.sdk_build_version.trim().as_bytes());
        h.update(b"\0");
        h.update(self.swift_version.trim().as_bytes());
        h.update(b"\0");
        h.update(self.platform.as_str().as_bytes());
        h.update(b"\0");
        h.update(self.arch.trim().as_bytes());
        h.update(b"\0");
        h.update(self.deployment_target.trim().as_bytes());
        h.update(b"\0");
        h.update(self.swift_language_mode.trim().as_bytes());
        h.update(b"\0");
        h.update([u8::from(self.is_debug), u8::from(self.emit_debug_info)]);
        for def in normalize_extra_c_defs(&self.extra_c_defs) {
            h.update(def.as_bytes());
            h.update(b"\0");
        }
        h.update(b"MC_PATH\0");
        h.update(self.baked_module_cache_path.trim().as_bytes());
        h.update(b"\0");
        let digest = hex::encode(h.finalize());
        let short = &digest[..16];
        let build_tag = sanitize_slot_label(&self.xcode_product_build);
        let arch_tag = sanitize_slot_label(&self.arch);
        format!(
            "{}-{}-{}-{}",
            self.platform.as_str(),
            arch_tag,
            build_tag,
            short
        )
    }

    fn validate_identity(&self) -> Result<(), &'static str> {
        if self.xcode_product_build.trim().is_empty() {
            return Err("empty_xcode_product_build");
        }
        if self.sdk_version.trim().is_empty() {
            return Err("empty_sdk_version");
        }
        if self.swift_version.trim().is_empty() {
            return Err("empty_swift_version");
        }
        if self.arch.trim().is_empty() {
            return Err("empty_arch");
        }
        if self.deployment_target.trim().is_empty() {
            return Err("empty_deployment_target");
        }
        if self.swift_language_mode.trim().is_empty() {
            return Err("empty_swift_language_mode");
        }
        let mc = self.baked_module_cache_path.trim();
        if mc.is_empty() || !Path::new(mc).is_absolute() {
            return Err("invalid_baked_module_cache_path");
        }
        Ok(())
    }
}

/// On-disk `manifest.json` written by [`bake_prebaked_sdk_pcm_cache`] and verified fail-closed by
/// [`try_seed_prebaked_sdk_pcm_cache`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrebakedPcmManifest {
    pub schema_version: u32,
    pub xcode_product_build: String,
    pub sdk_version: String,
    pub sdk_build_version: String,
    pub swift_version: String,
    pub platform: String,
    pub arch: String,
    pub deployment_target: String,
    pub swift_language_mode: String,
    pub is_debug: bool,
    pub emit_debug_info: bool,
    #[serde(default)]
    pub extra_c_defs: Vec<String>,
    pub baked_module_cache_path: String,
    pub buckets: Vec<String>,
    #[serde(default)]
    pub swiftmodule_files: Vec<String>,
}

impl PrebakedPcmManifest {
    /// Check every toolchain, SDK, target, compiler mode, and module-cache path field strictly
    /// against `spec`.
    pub fn matches_spec(&self, spec: &PrebakedPcmSpec) -> Result<(), &'static str> {
        if self.schema_version != PREBAKED_PCM_MANIFEST_SCHEMA_VERSION {
            return Err("schema_version_mismatch");
        }
        if self.xcode_product_build.trim() != spec.xcode_product_build.trim() {
            return Err("xcode_product_build_mismatch");
        }
        if self.sdk_version.trim() != spec.sdk_version.trim() {
            return Err("sdk_version_mismatch");
        }
        if self.sdk_build_version.trim() != spec.sdk_build_version.trim() {
            return Err("sdk_build_version_mismatch");
        }
        if self.swift_version.trim() != spec.swift_version.trim() {
            return Err("swift_version_mismatch");
        }
        if self.platform.trim() != spec.platform.as_str() {
            return Err("platform_mismatch");
        }
        if self.arch.trim() != spec.arch.trim() {
            return Err("arch_mismatch");
        }
        if self.deployment_target.trim() != spec.deployment_target.trim() {
            return Err("deployment_target_mismatch");
        }
        if self.swift_language_mode.trim() != spec.swift_language_mode.trim() {
            return Err("swift_language_mode_mismatch");
        }
        if self.is_debug != spec.is_debug {
            return Err("is_debug_mismatch");
        }
        if self.emit_debug_info != spec.emit_debug_info {
            return Err("emit_debug_info_mismatch");
        }
        if normalize_extra_c_defs(&self.extra_c_defs) != normalize_extra_c_defs(&spec.extra_c_defs)
        {
            return Err("extra_c_defs_mismatch");
        }
        if self.baked_module_cache_path.trim() != spec.baked_module_cache_path.trim() {
            return Err("module_cache_path_mismatch");
        }
        if self.buckets.is_empty() {
            return Err("empty_buckets");
        }
        Ok(())
    }
}

/// Result of attempting to seed a cold `shared_module_cache` from a pre-baked SDK `.pcm` store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrebakedPcmSeedOutcome {
    /// Destination `shared_module_cache` already contains warmed `.pcm` bucket directories.
    AlreadyWarm,
    /// Validated pre-baked `.pcm` bucket directories (and optional top-level `*.swiftmodule`
    /// files) were cloned into `shared_module_cache`.
    Seeded {
        source_slot_dir: PathBuf,
        cloned_buckets: usize,
        cloned_swiftmodules: usize,
    },
    /// No matching valid pre-baked cache was available; caller falls back to cold prewarming.
    Missed { reason: String },
}

impl PrebakedPcmSeedOutcome {
    pub fn was_seeded(&self) -> bool {
        matches!(self, Self::Seeded { .. })
    }

    pub fn is_warm_or_seeded(&self) -> bool {
        matches!(self, Self::AlreadyWarm | Self::Seeded { .. })
    }
}

fn normalize_extra_c_defs(defs: &[String]) -> Vec<String> {
    let mut out: Vec<String> = defs
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with("-D") {
                s.to_string()
            } else {
                format!("-D{s}")
            }
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn sanitize_slot_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

fn is_safe_bucket_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_safe_swiftmodule_filename(name: &str) -> bool {
    is_safe_bucket_name(name)
        && Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("swiftmodule"))
}

fn validate_pcm_bucket_dir(bucket_dir: &Path) -> Result<usize, &'static str> {
    let meta = fs::symlink_metadata(bucket_dir).map_err(|_| "bucket_missing")?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err("bucket_not_real_dir");
    }
    let mut pcm_count = 0usize;
    validate_pcm_bucket_recursive(bucket_dir, 0, &mut pcm_count)?;
    if pcm_count == 0 {
        return Err("bucket_has_no_pcm_files");
    }
    Ok(pcm_count)
}

fn validate_pcm_bucket_recursive(
    dir: &Path,
    depth: usize,
    pcm_count: &mut usize,
) -> Result<(), &'static str> {
    if depth > MAX_PCM_BUCKET_WALK_DEPTH {
        return Err("bucket_depth_exceeded");
    }
    let rd = fs::read_dir(dir).map_err(|_| "bucket_unreadable")?;
    for entry in rd {
        let entry = entry.map_err(|_| "bucket_entry_unreadable")?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|_| "bucket_entry_stat_failed")?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err("bucket_contains_symlink");
        }
        if ft.is_dir() {
            validate_pcm_bucket_recursive(&path, depth + 1, pcm_count)?;
        } else if ft.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("pcm"))
        {
            *pcm_count += 1;
        }
    }
    Ok(())
}

fn validate_swiftmodule_file(path: &Path) -> Result<(), &'static str> {
    let meta = fs::symlink_metadata(path).map_err(|_| "swiftmodule_missing")?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("swiftmodule_not_regular_file");
    }
    if meta.len() == 0 {
        return Err("swiftmodule_empty");
    }
    Ok(())
}

/// Names of the Clang context-hash bucket directories directly under `module_cache`. Clang
/// creates one bucket per distinct compiler context (target, SDK, `-D` definitions, ...), so a
/// bucket that appears during a build was compiled from scratch rather than seeded.
pub(super) fn module_cache_bucket_names(module_cache: &Path) -> BTreeSet<String> {
    let Ok(rd) = fs::read_dir(module_cache) else {
        return BTreeSet::new();
    };
    rd.flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| !n.starts_with('.') && !n.contains('.'))
        .collect()
}

/// Resolve the configured pre-baked Apple SDK `.pcm` root directory, or `None` when disabled.
pub fn resolve_prebaked_pcm_root() -> Option<PathBuf> {
    match env::var_os(XCLOOM_PREBAKED_PCM_DIR_ENV) {
        Some(raw) => {
            let trimmed = raw.to_string_lossy().trim().to_string();
            if trimmed.is_empty()
                || matches!(
                    trimmed.to_ascii_lowercase().as_str(),
                    "0" | "off" | "none" | "false"
                )
            {
                None
            } else {
                Some(PathBuf::from(trimmed))
            }
        }
        None => Some(PathBuf::from(DEFAULT_PREBAKED_PCM_DIR)),
    }
}

/// Try to seed a cold `shared_module_cache` from the configured `XCLOOM_PREBAKED_PCM_DIR`
/// (default `/usr/local/share/xcloom/sdk-pcm-cache`) using APFS `clonefile(2)`.
pub fn try_seed_prebaked_sdk_pcm_cache(
    shared_module_cache: &Path,
    spec: &PrebakedPcmSpec,
) -> PrebakedPcmSeedOutcome {
    let Some(root) = resolve_prebaked_pcm_root() else {
        return PrebakedPcmSeedOutcome::Missed {
            reason: "disabled_by_env".to_string(),
        };
    };
    try_seed_prebaked_sdk_pcm_cache_from_root(&root, shared_module_cache, spec)
}

/// Try to seed a cold `shared_module_cache` from an explicit `prebaked_root` directory.
pub fn try_seed_prebaked_sdk_pcm_cache_from_root(
    prebaked_root: &Path,
    shared_module_cache: &Path,
    spec: &PrebakedPcmSpec,
) -> PrebakedPcmSeedOutcome {
    if !is_module_cache_cold(shared_module_cache) {
        return PrebakedPcmSeedOutcome::AlreadyWarm;
    }
    if let Err(reason) = spec.validate_identity() {
        return PrebakedPcmSeedOutcome::Missed {
            reason: reason.to_string(),
        };
    }
    let Ok(actual_mc_canon) = canonical_path_string(shared_module_cache) else {
        return PrebakedPcmSeedOutcome::Missed {
            reason: "module_cache_path_canonicalize_failed".to_string(),
        };
    };
    if actual_mc_canon != spec.baked_module_cache_path.trim() {
        return PrebakedPcmSeedOutcome::Missed {
            reason: "module_cache_path_mismatch".to_string(),
        };
    }
    if !prebaked_root.is_dir() {
        return PrebakedPcmSeedOutcome::Missed {
            reason: "prebaked_root_missing".to_string(),
        };
    }

    let keyed_slot = prebaked_root.join(spec.slot_dir_name());
    let slot_dir = if keyed_slot.join(PREBAKED_PCM_MANIFEST_FILENAME).exists() {
        keyed_slot
    } else if prebaked_root.join(PREBAKED_PCM_MANIFEST_FILENAME).exists() {
        prebaked_root.to_path_buf()
    } else {
        return PrebakedPcmSeedOutcome::Missed {
            reason: "manifest_missing".to_string(),
        };
    };

    let slot_meta = match fs::symlink_metadata(&slot_dir) {
        Ok(m) => m,
        Err(_) => {
            return PrebakedPcmSeedOutcome::Missed {
                reason: "slot_dir_stat_failed".to_string(),
            }
        }
    };
    if slot_meta.file_type().is_symlink() || !slot_meta.file_type().is_dir() {
        return PrebakedPcmSeedOutcome::Missed {
            reason: "slot_dir_not_real_dir".to_string(),
        };
    }

    let manifest_path = slot_dir.join(PREBAKED_PCM_MANIFEST_FILENAME);
    let m_meta = match fs::symlink_metadata(&manifest_path) {
        Ok(m) => m,
        Err(_) => {
            return PrebakedPcmSeedOutcome::Missed {
                reason: "manifest_stat_failed".to_string(),
            }
        }
    };
    if m_meta.file_type().is_symlink() || !m_meta.file_type().is_file() {
        return PrebakedPcmSeedOutcome::Missed {
            reason: "manifest_not_regular_file".to_string(),
        };
    }
    if m_meta.len() > MAX_PREBAKED_PCM_MANIFEST_BYTES {
        return PrebakedPcmSeedOutcome::Missed {
            reason: "manifest_too_large".to_string(),
        };
    }
    let manifest_bytes = match fs::read(&manifest_path) {
        Ok(b) => b,
        Err(_) => {
            return PrebakedPcmSeedOutcome::Missed {
                reason: "manifest_read_failed".to_string(),
            }
        }
    };
    let manifest: PrebakedPcmManifest = match serde_json::from_slice(&manifest_bytes) {
        Ok(m) => m,
        Err(_) => {
            return PrebakedPcmSeedOutcome::Missed {
                reason: "manifest_corrupt_json".to_string(),
            }
        }
    };
    if let Err(reason) = manifest.matches_spec(spec) {
        return PrebakedPcmSeedOutcome::Missed {
            reason: reason.to_string(),
        };
    }
    if manifest.baked_module_cache_path.trim() != actual_mc_canon {
        return PrebakedPcmSeedOutcome::Missed {
            reason: "module_cache_path_mismatch".to_string(),
        };
    }

    let mut unique_buckets: BTreeSet<&str> = BTreeSet::new();
    for bucket in &manifest.buckets {
        if !is_safe_bucket_name(bucket) {
            return PrebakedPcmSeedOutcome::Missed {
                reason: "unsafe_bucket_name".to_string(),
            };
        }
        if !unique_buckets.insert(bucket.as_str()) {
            continue;
        }
        if let Err(reason) = validate_pcm_bucket_dir(&slot_dir.join(bucket)) {
            return PrebakedPcmSeedOutcome::Missed {
                reason: reason.to_string(),
            };
        }
    }
    if unique_buckets.is_empty() {
        return PrebakedPcmSeedOutcome::Missed {
            reason: "empty_buckets".to_string(),
        };
    }

    let mut unique_swiftmodules: BTreeSet<&str> = BTreeSet::new();
    for sm in &manifest.swiftmodule_files {
        if !is_safe_swiftmodule_filename(sm) {
            return PrebakedPcmSeedOutcome::Missed {
                reason: "unsafe_swiftmodule_name".to_string(),
            };
        }
        if !unique_swiftmodules.insert(sm.as_str()) {
            continue;
        }
        if let Err(reason) = validate_swiftmodule_file(&slot_dir.join(sm)) {
            return PrebakedPcmSeedOutcome::Missed {
                reason: reason.to_string(),
            };
        }
    }

    if fs::create_dir_all(shared_module_cache).is_err() {
        return PrebakedPcmSeedOutcome::Missed {
            reason: "module_cache_create_failed".to_string(),
        };
    }

    let mut cloned_buckets: Vec<PathBuf> = Vec::with_capacity(unique_buckets.len());
    let mut cloned_files: Vec<PathBuf> = Vec::with_capacity(unique_swiftmodules.len());
    let rollback = |buckets: Vec<PathBuf>, files: Vec<PathBuf>| {
        for prev in buckets {
            let _ = fs::remove_dir_all(prev);
        }
        for prev in files {
            let _ = fs::remove_file(prev);
        }
    };

    for bucket in &unique_buckets {
        let src = slot_dir.join(bucket);
        let dst = shared_module_cache.join(bucket);
        if let Err(err) = clone_or_copy_entry(&src, &dst) {
            rollback(cloned_buckets, cloned_files);
            return PrebakedPcmSeedOutcome::Missed {
                reason: format!("clone_bucket_failed:{err}"),
            };
        }
        cloned_buckets.push(dst);
    }

    for sm in &unique_swiftmodules {
        let src = slot_dir.join(sm);
        let dst = shared_module_cache.join(sm);
        if let Err(err) = clone_or_copy_entry(&src, &dst) {
            rollback(cloned_buckets, cloned_files);
            return PrebakedPcmSeedOutcome::Missed {
                reason: format!("clone_swiftmodule_failed:{err}"),
            };
        }
        cloned_files.push(dst);
    }

    if is_module_cache_cold(shared_module_cache) {
        rollback(cloned_buckets, cloned_files);
        return PrebakedPcmSeedOutcome::Missed {
            reason: "module_cache_remained_cold".to_string(),
        };
    }

    PrebakedPcmSeedOutcome::Seeded {
        source_slot_dir: slot_dir,
        cloned_buckets: cloned_buckets.len(),
        cloned_swiftmodules: cloned_files.len(),
    }
}

/// Shared single-pass `swift-frontend -typecheck` invocation used by both runtime cold prewarming
/// and golden-image [`bake_prebaked_sdk_pcm_cache`] so Clang `.pcm` module hashes match 1:1.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_sdk_pcm_prewarm_invocation(
    fe_bin: &Path,
    sdk_path: &Path,
    sdk_version: &str,
    developer_dir: &Path,
    platform: ApplePlatform,
    module_cache_dir: &Path,
    session_file: Option<&Path>,
    triple: &str,
    swift_language_mode: &str,
    extra_c_defs: &[String],
    is_debug: bool,
    emit_debug_info: bool,
    imports: &str,
    suffix: &str,
) -> Result<()> {
    let tmp_src = module_cache_dir.join(format!(
        ".prewarm-{}-{}-{suffix}.swift",
        std::process::id(),
        NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&tmp_src, imports)
        .with_context(|| format!("writing prewarm probe {}", tmp_src.display()))?;
    let mut cmd = Command::new(fe_bin);
    cmd.args(["-frontend", "-typecheck", "-primary-file"])
        .arg(&tmp_src)
        .args([
            "-target",
            triple,
            "-sdk",
            &sdk_path.display().to_string(),
            "-module-name",
            "XCLoomPrewarm",
            "-swift-version",
            swift_language_mode,
            if is_debug { "-Onone" } else { "-O" },
            "-module-cache-path",
            &module_cache_dir.display().to_string(),
        ]);
    if emit_debug_info {
        cmd.arg("-g");
    }
    for cdef in extra_c_defs {
        cmd.arg("-Xcc").arg(cdef);
    }
    let sdk_target = xcloom_core::config::SdkTarget::from_platform_and_triple(platform, triple);
    cmd.args(frontend_sdk_canon_args(
        sdk_target,
        sdk_version,
        emit_debug_info,
        session_file.filter(|p| p.is_file()),
    ))
    .env("DEVELOPER_DIR", developer_dir)
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    let output = cmd.output();
    let _ = fs::remove_file(&tmp_src);
    let output =
        output.with_context(|| format!("running {} for SDK PCM bake", fe_bin.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "SDK PCM prewarm ({suffix}) failed ({}): {}",
            output.status,
            stderr.trim()
        );
    }
    Ok(())
}

/// Platform UI module imports warmed during Tier-2 prewarming and golden-image baking.
pub(super) fn sdk_pcm_ui_imports(platform: ApplePlatform) -> &'static str {
    match platform {
        ApplePlatform::MacOs => "import Foundation\nimport AppKit\nimport SwiftUI\n",
        ApplePlatform::Ios | ApplePlatform::IosSimulator => {
            "import Foundation\nimport UIKit\nimport SwiftUI\n"
        }
        _ => "import Foundation\nimport SwiftUI\n",
    }
}

/// SDK frameworks iOS apps commonly import beyond Foundation/UIKit/SwiftUI. The golden-image
/// bake warms them too, so a cold VM does not build their `.swiftmodule`s from
/// `.swiftinterface` on the first edit. Build-time prewarming keeps the shorter UI list.
const GOLDEN_BAKE_IOS_APP_FRAMEWORKS: &[&str] = &[
    "ActivityKit",
    "AppIntents",
    "AuthenticationServices",
    "AVFoundation",
    "BackgroundTasks",
    "Charts",
    "CloudKit",
    "Combine",
    "CoreData",
    "CoreLocation",
    "CoreSpotlight",
    "CryptoKit",
    "HealthKit",
    "LocalAuthentication",
    "MapKit",
    "MetricKit",
    "Network",
    "Observation",
    "OSLog",
    "PhotosUI",
    "StoreKit",
    "SwiftData",
    "UserNotifications",
    "WebKit",
    "WidgetKit",
];

/// Probe source for the golden-image bake's app-framework pass, or `None` on platforms without
/// a list. Each import is guarded by `canImport`, so an SDK lacking one still bakes.
///
/// All frameworks go into one file on purpose: Swift builds a cross-import overlay (such as
/// `_MapKit_SwiftUI` or `_PhotosUI_WidgetKit`) only when one source file imports both of its
/// modules, so splitting the list across probes leaves those overlays unbaked. The probe
/// imports SwiftUI itself rather than relying on a framework in the list re-exporting it, so
/// the `_<Framework>_SwiftUI` overlays do not depend on another SDK's export list.
pub(super) fn golden_bake_app_imports(platform: ApplePlatform) -> Option<String> {
    if !matches!(platform, ApplePlatform::Ios | ApplePlatform::IosSimulator) {
        return None;
    }
    let frameworks = GOLDEN_BAKE_IOS_APP_FRAMEWORKS
        .iter()
        .map(|f| format!("#if canImport({f})\nimport {f}\n#endif\n"));
    Some(
        std::iter::once("import SwiftUI\n".to_string())
            .chain(frameworks)
            .collect(),
    )
}

/// Populate a golden-image pre-baked Apple SDK `.pcm` slot under `prebaked_root` with a strict
/// `manifest.json` matching `spec`.
///
/// Bakes directly at `spec.baked_module_cache_path` (which must be an empty or non-existent
/// canonical directory path) so Clang embeds the exact runtime `MODULE_CACHE_PATH` into every
/// `.pcm` header, copies the validated `.pcm` buckets and top-level `*.swiftmodule` files into
/// `prebaked_root/<slot_dir_name>` (stripping `modules.timestamp` and temporary `.swift` probes),
/// and cleans up the bake directory unconditionally before returning.
pub fn bake_prebaked_sdk_pcm_cache(
    tc: &MacosDirectToolchain,
    prebaked_root: &Path,
    spec: &PrebakedPcmSpec,
) -> Result<PathBuf> {
    if let Err(reason) = spec.validate_identity() {
        bail!("invalid pre-baked PCM spec: {reason}");
    }
    if spec.xcode_product_build.trim() != tc.xcode_product_build.trim()
        || spec.sdk_version.trim() != tc.sdk_version.trim()
        || spec.sdk_build_version.trim() != tc.sdk_build_version.trim()
        || spec.swift_version.trim() != tc.swift_version.trim()
        || spec.platform != tc.platform
    {
        bail!("pre-baked PCM spec does not match active MacosDirectToolchain");
    }

    fs::create_dir_all(prebaked_root)
        .with_context(|| format!("creating pre-baked PCM root {}", prebaked_root.display()))?;
    let prebaked_root_canon = canonicalize_module_cache_path(prebaked_root)?;
    let target_mc = canonicalize_module_cache_path(Path::new(spec.baked_module_cache_path.trim()))?;
    let target_mc_str = target_mc
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 target module cache path"))?
        .to_string();
    if target_mc_str != spec.baked_module_cache_path.trim() {
        bail!(
            "spec.baked_module_cache_path '{}' must already be canonical ('{}')",
            spec.baked_module_cache_path,
            target_mc_str
        );
    }
    if !is_safe_bake_target_path(&target_mc) {
        bail!(
            "refusing unsafe baked_module_cache_path '{}'",
            target_mc.display()
        );
    }
    if target_mc.starts_with(&prebaked_root_canon) || prebaked_root_canon.starts_with(&target_mc) {
        bail!(
            "baked_module_cache_path '{}' must not overlap prebaked_root '{}'",
            target_mc.display(),
            prebaked_root_canon.display()
        );
    }

    let existed_before = match fs::symlink_metadata(&target_mc) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                bail!(
                    "baked_module_cache_path '{}' exists and is not a real directory",
                    target_mc.display()
                );
            }
            if fs::read_dir(&target_mc)?.next().is_some() {
                bail!(
                    "baked_module_cache_path '{}' must be empty before baking",
                    target_mc.display()
                );
            }
            true
        }
        Err(_) => {
            fs::create_dir_all(&target_mc).with_context(|| {
                format!(
                    "creating bake module cache directory {}",
                    target_mc.display()
                )
            })?;
            false
        }
    };

    let seq = NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let stage_dir = prebaked_root.join(format!(".bake-stage-{pid}-{seq}"));
    let session_dir = prebaked_root.join(format!(".bake-session-{pid}-{seq}"));
    fs::create_dir_all(&stage_dir)?;
    fs::create_dir_all(&session_dir)?;
    let session_file = session_dir.join("Session.modulevalidation");
    fs::write(&session_file, b"")?;

    let fe_bin = tc.swift_frontend_bin.as_deref().unwrap_or(&tc.swiftc_bin);
    let triple =
        macos_direct_target_triple_for_arch(spec.platform, &spec.arch, &spec.deployment_target);
    let norm_defs = normalize_extra_c_defs(&spec.extra_c_defs);

    let bake_res = (|| -> Result<PathBuf> {
        let run_pass = |imports: &str, suffix: &str| {
            run_sdk_pcm_prewarm_invocation(
                fe_bin,
                &tc.sdk_path,
                &tc.sdk_version,
                &tc.developer_dir,
                spec.platform,
                &target_mc,
                Some(&session_file),
                &triple,
                &spec.swift_language_mode,
                &norm_defs,
                spec.is_debug,
                spec.emit_debug_info,
                imports,
                suffix,
            )
        };
        // Tier-1 Foundation first: every later probe imports it. The Tier-2 UI probe and the
        // app-framework probe then run concurrently; Clang and swift-frontend share the module
        // cache through lock files, so a module both probes need is still built once.
        run_pass("import Foundation\n", "fnd")?;
        let app_imports = golden_bake_app_imports(spec.platform);
        std::thread::scope(|scope| -> Result<()> {
            let ui = scope.spawn(|| run_pass(sdk_pcm_ui_imports(spec.platform), "ui"));
            let apps = app_imports
                .as_deref()
                .map(|imports| scope.spawn(|| run_pass(imports, "apps")));
            // Join both probes before reporting the first failure.
            let join = |handle: std::thread::ScopedJoinHandle<'_, Result<()>>| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("SDK PCM bake probe panicked")))
            };
            let ui_res = join(ui);
            let apps_res = apps.map_or(Ok(()), join);
            ui_res.and(apps_res)
        })?;

        // Collect validated `.pcm` bucket directories and top-level `*.swiftmodule` regular files
        // into `stage_dir`, stripping `modules.timestamp`, `.prewarm-*.swift`, and any other
        // transient files so cloned PCMs still validate once per build session.
        let mut buckets: Vec<String> = Vec::new();
        let mut swiftmodule_files: Vec<String> = Vec::new();
        for ent in fs::read_dir(&target_mc)?.flatten() {
            let p = ent.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()).map(str::to_string) else {
                continue;
            };
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir()
                && is_safe_bucket_name(&name)
                && validate_pcm_bucket_dir(&p).is_ok()
            {
                clone_or_copy_entry(&p, &stage_dir.join(&name))?;
                buckets.push(name);
            } else if meta.file_type().is_file()
                && is_safe_swiftmodule_filename(&name)
                && meta.len() > 0
            {
                clone_or_copy_entry(&p, &stage_dir.join(&name))?;
                swiftmodule_files.push(name);
            }
        }
        buckets.sort();
        buckets.dedup();
        swiftmodule_files.sort();
        swiftmodule_files.dedup();
        if buckets.is_empty() {
            bail!(
                "SDK PCM bake produced zero .pcm bucket directories in {}",
                target_mc.display()
            );
        }

        let manifest = PrebakedPcmManifest {
            schema_version: PREBAKED_PCM_MANIFEST_SCHEMA_VERSION,
            xcode_product_build: spec.xcode_product_build.clone(),
            sdk_version: spec.sdk_version.clone(),
            sdk_build_version: spec.sdk_build_version.clone(),
            swift_version: spec.swift_version.clone(),
            platform: spec.platform.as_str().to_string(),
            arch: spec.arch.clone(),
            deployment_target: spec.deployment_target.clone(),
            swift_language_mode: spec.swift_language_mode.clone(),
            is_debug: spec.is_debug,
            emit_debug_info: spec.emit_debug_info,
            extra_c_defs: norm_defs,
            baked_module_cache_path: target_mc_str,
            buckets,
            swiftmodule_files,
        };
        let manifest_json = serde_json::to_vec_pretty(&manifest)?;
        fs::write(
            stage_dir.join(PREBAKED_PCM_MANIFEST_FILENAME),
            manifest_json,
        )?;

        let dest_dir = prebaked_root.join(spec.slot_dir_name());
        let backup_dir = prebaked_root.join(format!(".bake-old-{pid}-{seq}"));
        let had_existing = dest_dir.exists();
        if had_existing {
            fs::rename(&dest_dir, &backup_dir).with_context(|| {
                format!(
                    "rotating existing pre-baked PCM slot {}",
                    dest_dir.display()
                )
            })?;
        }
        if let Err(err) = fs::rename(&stage_dir, &dest_dir) {
            if had_existing {
                let _ = fs::rename(&backup_dir, &dest_dir);
            }
            return Err(err)
                .with_context(|| format!("committing pre-baked PCM slot {}", dest_dir.display()));
        }
        if had_existing {
            let _ = fs::remove_dir_all(&backup_dir);
        }
        Ok(dest_dir)
    })();

    // Clean up temporary bake output at `target_mc` unconditionally.
    if existed_before {
        if let Ok(rd) = fs::read_dir(&target_mc) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    let _ = fs::remove_dir_all(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    } else {
        let _ = fs::remove_dir_all(&target_mc);
    }
    let _ = fs::remove_dir_all(&session_dir);
    if bake_res.is_err() {
        let _ = fs::remove_dir_all(&stage_dir);
    }
    bake_res
}
