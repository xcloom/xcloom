//! Per-file Swift `.o` CAS lookup, Tier-1/Tier-2 manifest verification, target snapshot
//! persistence, and Swift-generated ObjC header CAS helpers.

use super::super::keys::{atomic_commit_file_to_cas, cas_hit_file, cas_valid_file, CasCounters};
use super::super::swift_abi::{ParsedSwiftAbiDescriptor, SwiftFileCstSummary};
use super::super::toolchain::{cached_diag_sidecar_path, read_cached_sidecar_diagnostics};
use super::dep_paths::DepPathNormalizer;
use super::swiftdeps::{compute_swift_dep_symbols_digest, parse_swiftdeps_bitcode, SwiftFileDeps};
use super::{perfile_cas_enabled, write_json_atomic};
use crate::depcache::parse_make_depfile;
use crate::spm_graph::StatHashCache;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::RwLock;
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::fs_clone::clone_or_copy_entry;

// --- Per-File Swift `.o` CAS (Tier 1 Module-Interface + Tier 2 `.swiftdeps` Symbol Graph) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SwiftTier1Manifest {
    version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ext_deps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ext_deps_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct SwiftTier2Manifest {
    pub(super) version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) ext_deps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) ext_deps_ref: Option<String>,
    pub(super) swift_deps: SwiftFileDeps,
}

/// Target-scoped concurrent memoization for per-file Swift CAS lookup and recording.
///
/// Within one target's post-Stage-1 lookup or post-Stage-2 recording wave, external headers,
/// modulemaps, and own `.swift` paths are immutable; memoizing path classification, external
/// header digests, and deduplicated `ext_deps` blobs collapses millions of redundant
/// `fs::canonicalize()` / `StatHashCache` write-lock operations down to O(unique paths).
type DepHashEntry = Option<(u64, [u8; 32])>;

#[derive(Default)]
pub(in crate::direct_macos) struct SwiftPerFileMemo {
    dep_classify_cache: RwLock<HashMap<PathBuf, Option<String>>>,
    dep_hash_cache: RwLock<HashMap<String, DepHashEntry>>,
    ext_ref_digest_cache: RwLock<HashMap<String, Option<[u8; 32]>>>,
    ext_ref_written: RwLock<HashSet<PathBuf>>,
    ext_ref_loaded: RwLock<HashMap<PathBuf, Vec<String>>>,
}

pub(in crate::direct_macos) struct SwiftPerFileEnv<'a> {
    pub(in crate::direct_macos) target_env_key: [u8; 32],
    pub(in crate::direct_macos) intra_module_iface_digest: [u8; 32],
    pub(in crate::direct_macos) parsed_abi: Option<&'a ParsedSwiftAbiDescriptor>,
    pub(in crate::direct_macos) supplement_digest: Option<[u8; 32]>,
    pub(in crate::direct_macos) enable_testing: bool,
    pub(in crate::direct_macos) uses_appintents: bool,
    pub(in crate::direct_macos) normalizer: &'a DepPathNormalizer,
    /// Canonicalized paths of this module's own `.swift` files (excluded from `.d` external deps
    /// because sibling Swift interactions are tracked by `intra_module_iface_digest` and `.swiftdeps`).
    pub(in crate::direct_macos) own_swift_files: BTreeSet<PathBuf>,
    /// Directories holding upstream `.swiftmodule` files already hashed into `target_env_key` via
    /// canonical ABI digests (excluded from `.d` raw-byte external deps so body-only upstream edits
    /// never cause false per-file `.o` misses on unchanged downstream files).
    pub(in crate::direct_macos) tracked_swiftmodule_dirs: BTreeSet<PathBuf>,
    pub(in crate::direct_macos) cache_dir: &'a Path,
    pub(in crate::direct_macos) global_cache_dir: Option<&'a Path>,
    pub(in crate::direct_macos) stat_cache: &'a StatHashCache,
    pub(in crate::direct_macos) memo: SwiftPerFileMemo,
}

impl<'a> SwiftPerFileEnv<'a> {
    /// Pre-create CAS storage subdirectories once per target before parallel recording.
    pub(in crate::direct_macos) fn ensure_storage_dirs(&self) {
        for base in [Some(self.cache_dir), self.global_cache_dir]
            .into_iter()
            .flatten()
        {
            let root = base.join("perfile-swift");
            for sub in [
                "objs",
                "iface",
                "manifests",
                "ext-deps",
                "snapshots",
                "headers",
            ] {
                let _ = fs::create_dir_all(root.join(sub));
            }
        }
    }

    fn tier1_base_key(&self, rel_path: &str, file_hash_hex: &str) -> String {
        let mut h = Sha256::new();
        h.update(b"xcloom-perfile-swift-t1-v3\0");
        h.update(self.target_env_key);
        h.update(self.intra_module_iface_digest);
        h.update([u8::from(self.uses_appintents)]);
        h.update(rel_path.as_bytes());
        h.update(b"\0");
        h.update(file_hash_hex.as_bytes());
        hex::encode(h.finalize())
    }

    pub(super) fn tier2_base_key(&self, rel_path: &str, file_hash_hex: &str) -> Option<String> {
        if !self.enable_testing {
            return None;
        }
        let supp = self.supplement_digest?;
        self.parsed_abi?;
        let mut h = Sha256::new();
        h.update(b"xcloom-perfile-swift-t2-v4\0");
        h.update(self.target_env_key);
        h.update(supp);
        h.update([u8::from(self.uses_appintents)]);
        h.update(rel_path.as_bytes());
        h.update(b"\0");
        h.update(file_hash_hex.as_bytes());
        Some(hex::encode(h.finalize()))
    }

    fn is_own_swift_file(&self, p: &Path) -> bool {
        if !p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
        {
            return false;
        }
        if self.own_swift_files.contains(p) {
            return true;
        }
        if let Ok(c) = fs::canonicalize(p) {
            return self.own_swift_files.contains(&c);
        }
        false
    }

    fn is_tracked_swiftmodule_artifact(&self, p: &Path) -> bool {
        if self.tracked_swiftmodule_dirs.is_empty() {
            return false;
        }
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let is_mod_artifact = fname.ends_with(".swiftmodule")
            || fname.ends_with(".swiftdoc")
            || fname.ends_with(".swiftsourceinfo")
            || fname.ends_with(".abi.json");
        if !is_mod_artifact {
            return false;
        }
        let check_path = |candidate: &Path| -> bool {
            if let Some(parent) = candidate.parent() {
                if self.tracked_swiftmodule_dirs.contains(parent) {
                    return true;
                }
                if let Some(gp) = parent.parent()
                    && self.tracked_swiftmodule_dirs.contains(gp)
                {
                    return true;
                }
            }
            false
        };
        if check_path(p) {
            return true;
        }
        fs::canonicalize(p).is_ok_and(|c| check_path(&c))
    }

    /// Memoized classification of one raw dependency path from a Swift `.d` file.
    fn classify_dep(&self, abs: PathBuf) -> Option<String> {
        if let Ok(guard) = self.memo.dep_classify_cache.read()
            && let Some(hit) = guard.get(&abs)
        {
            return hit.clone();
        }
        let res = if self.is_own_swift_file(&abs) || self.is_tracked_swiftmodule_artifact(&abs) {
            None
        } else {
            self.normalizer.normalize(&abs, None)
        };
        if let Ok(mut guard) = self.memo.dep_classify_cache.write() {
            guard.insert(abs, res.clone());
        }
        res
    }

    /// Hash one normalized external dep token once per target wave (avoids `StatHashCache`
    /// `< 2s` mtime re-reads and write-lock contention across thousands of sibling Swift files).
    fn hash_dep_token_cached(&self, tok: &str) -> Option<(u64, [u8; 32])> {
        if let Ok(guard) = self.memo.dep_hash_cache.read()
            && let Some(hit) = guard.get(tok)
        {
            return *hit;
        }
        let computed = (|| {
            let Some(concrete) = self.normalizer.denormalize(tok) else {
                if crate::direct_profile_enabled() {
                    eprintln!("[xcloom-perfile-profile] unresolved dep token: {tok}");
                }
                return None;
            };
            if !concrete.is_file() {
                if crate::direct_profile_enabled() {
                    eprintln!(
                        "[xcloom-perfile-profile] missing dep file: {tok} -> {}",
                        concrete.display()
                    );
                }
                return None;
            }
            self.stat_cache.hash_file(&concrete).ok()
        })();
        if let Ok(mut guard) = self.memo.dep_hash_cache.write() {
            guard.insert(tok.to_string(), computed);
        }
        computed
    }

    pub(super) fn hash_ext_deps_cached(
        &self,
        ext_ref: Option<&str>,
        tokens: &[String],
    ) -> Option<[u8; 32]> {
        if let Some(r) = ext_ref
            && let Ok(guard) = self.memo.ext_ref_digest_cache.read()
            && let Some(hit) = guard.get(r)
        {
            return *hit;
        }
        let mut h = Sha256::new();
        h.update(b"xcloom-perfile-deps-v1\0");
        h.update((tokens.len() as u64).to_le_bytes());
        for tok in tokens {
            let (len, dig) = self.hash_dep_token_cached(tok)?;
            h.update(tok.as_bytes());
            h.update(b"\0");
            h.update(len.to_le_bytes());
            h.update(dig);
        }
        let out = Some(h.finalize().into());
        if let Some(r) = ext_ref
            && let Ok(mut guard) = self.memo.ext_ref_digest_cache.write()
        {
            guard.insert(r.to_string(), out);
        }
        out
    }

    fn ensure_ext_deps_blob(&self, root: &Path, ext_ref: &str, ext_json: &[u8]) {
        let path = root.join("ext-deps").join(format!("{ext_ref}.json"));
        if let Ok(guard) = self.memo.ext_ref_written.read()
            && guard.contains(&path)
        {
            return;
        }
        if !path.is_file() {
            let _ = write_json_atomic(&path, ext_json);
        }
        if let Ok(mut guard) = self.memo.ext_ref_written.write() {
            guard.insert(path);
        }
    }

    fn resolve_manifest_ext_deps(
        &self,
        root: &Path,
        inline: &[String],
        ext_ref: Option<&str>,
    ) -> Option<Vec<String>> {
        if !inline.is_empty() {
            return Some(inline.to_vec());
        }
        let Some(r) = ext_ref else {
            return Some(Vec::new());
        };
        let path = root.join("ext-deps").join(format!("{r}.json"));
        if let Ok(guard) = self.memo.ext_ref_loaded.read()
            && let Some(hit) = guard.get(&path)
        {
            return Some(hit.clone());
        }
        let raw = fs::read_to_string(&path).ok()?;
        let parsed: Vec<String> = serde_json::from_str(&raw).ok()?;
        if let Ok(mut guard) = self.memo.ext_ref_loaded.write() {
            guard.insert(path, parsed.clone());
        }
        Some(parsed)
    }
}

pub(super) fn restore_swift_perfile_artifacts(
    cas_root: &Path,
    full_key: &str,
    uses_appintents: bool,
    obj_dst: &Path,
    const_dst: Option<&Path>,
) -> Result<bool> {
    let objs_dir = cas_root.join("objs");
    let cas_obj = objs_dir.join(format!("{full_key}.o"));
    if !cas_hit_file(&cas_obj) {
        return Ok(false);
    }
    let cas_const = objs_dir.join(format!("{full_key}.swiftconstvalues"));
    if uses_appintents && (!cas_valid_file(&cas_const) || const_dst.is_none()) {
        return Ok(false);
    }
    if let Some(parent) = obj_dst.parent() {
        fs::create_dir_all(parent)?;
    }
    clone_or_copy_entry(&cas_obj, obj_dst)?;
    let cas_diag = cached_diag_sidecar_path(&cas_obj);
    let dst_diag = cached_diag_sidecar_path(obj_dst);
    if cas_valid_file(&cas_diag) {
        let _ = clone_or_copy_entry(&cas_diag, &dst_diag);
    } else {
        let _ = fs::remove_file(&dst_diag);
    }
    if uses_appintents && let Some(cdst) = const_dst {
        if let Some(parent) = cdst.parent() {
            fs::create_dir_all(parent)?;
        }
        clone_or_copy_entry(&cas_const, cdst)?;
    }
    Ok(true)
}

fn try_restore_swift_perfile_hit(
    root: &Path,
    is_global: bool,
    full_key: &str,
    uses_appintents: bool,
    obj_dst: &Path,
    const_dst: Option<&Path>,
    counters: &CasCounters,
) -> Result<bool> {
    if !restore_swift_perfile_artifacts(root, full_key, uses_appintents, obj_dst, const_dst)? {
        return Ok(false);
    }
    if is_global {
        counters.record_global_use("perfile-swift/objs", &format!("{full_key}.o"));
    }
    counters.perfile_o_hits.fetch_add(1, Ordering::Relaxed);
    counters.record_diagnostics(&read_cached_sidecar_diagnostics(obj_dst));
    Ok(true)
}

struct PreparedSwiftExtDeps {
    ext_json: Vec<u8>,
    ext_ref: String,
    ext_dig: [u8; 32],
    ext_dig_hex: String,
}

fn prepare_swift_depfile_ext_deps(
    env: &SwiftPerFileEnv<'_>,
    obj_path: &Path,
    const_path: Option<&Path>,
    depfile_d_path: &Path,
    base_cwd: Option<&Path>,
) -> Result<Option<PreparedSwiftExtDeps>> {
    if !perfile_cas_enabled() || !obj_path.is_file() || !depfile_d_path.is_file() {
        return Ok(None);
    }
    if env.uses_appintents && !const_path.is_some_and(Path::is_file) {
        return Ok(None);
    }
    let raw_d = match fs::read_to_string(depfile_d_path) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    let parsed_d = parse_make_depfile(&raw_d);
    if parsed_d.is_empty() {
        return Ok(None);
    }
    let mut ext_set: BTreeSet<String> = BTreeSet::new();
    for dep in parsed_d {
        let abs = if dep.is_absolute() {
            dep
        } else if let Some(cwd) = base_cwd {
            cwd.join(dep)
        } else {
            env.normalizer.source_root.join(dep)
        };
        if let Some(tok) = env.classify_dep(abs) {
            ext_set.insert(tok);
        }
    }
    let ext_deps: Vec<String> = ext_set.into_iter().collect();
    let ext_json = serde_json::to_vec(&ext_deps)?;
    let ext_ref = hex::encode(&Sha256::digest(&ext_json)[..16]);
    let Some(ext_dig) = env.hash_ext_deps_cached(Some(&ext_ref), &ext_deps) else {
        return Ok(None);
    };
    let ext_dig_hex = hex::encode(&ext_dig[..16]);
    Ok(Some(PreparedSwiftExtDeps {
        ext_json,
        ext_ref,
        ext_dig,
        ext_dig_hex,
    }))
}

/// Attempt to restore a single Swift source file's `.o` (and `.swiftconstvalues` if AppIntents)
/// from per-file CAS via `clonefile(2)`.
///
/// Checks Tier 1 (whole-module interface match) then Tier 2 (fine-grained `.swiftdeps` symbol
/// graph against current `ABIRoot`). Always fails closed on missing manifests or changed deps.
pub(in crate::direct_macos) fn lookup_swift_perfile_cas(
    env: &SwiftPerFileEnv<'_>,
    rel_path: &str,
    file_hash_hex: &str,
    obj_dst: &Path,
    const_dst: Option<&Path>,
    counters: &CasCounters,
) -> Result<bool> {
    if !perfile_cas_enabled() {
        return Ok(false);
    }
    let local_root = env.cache_dir.join("perfile-swift");
    let global_root = env.global_cache_dir.map(|g| g.join("perfile-swift"));
    let roots: Vec<(&Path, bool)> = std::iter::once((local_root.as_path(), false))
        .chain(global_root.as_deref().map(|g| (g, true)))
        .collect();
    let resolve_ext_dig = |root: &Path, ext_deps: &[String], ext_deps_ref: Option<&str>| {
        let resolved = env.resolve_manifest_ext_deps(root, ext_deps, ext_deps_ref)?;
        env.hash_ext_deps_cached(ext_deps_ref, &resolved)
    };
    let try_restore = |root: &Path, is_global: bool, full_key: &str| {
        try_restore_swift_perfile_hit(
            root,
            is_global,
            full_key,
            env.uses_appintents,
            obj_dst,
            const_dst,
            counters,
        )
    };

    // Tier 1: Module-interface match
    let t1_base = env.tier1_base_key(rel_path, file_hash_hex);
    for &(root, is_global) in &roots {
        let mpath = root.join("iface").join(format!("{t1_base}.json"));
        let Ok(raw) = fs::read_to_string(&mpath) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<SwiftTier1Manifest>(&raw) else {
            continue;
        };
        if manifest.version != 1 {
            continue;
        }
        let Some(ext_dig) =
            resolve_ext_dig(root, &manifest.ext_deps, manifest.ext_deps_ref.as_deref())
        else {
            continue;
        };
        let full_key = format!("t1-{t1_base}-{}", hex::encode(&ext_dig[..16]));
        if try_restore(root, is_global, &full_key)? {
            return Ok(true);
        }
    }

    // Tier 2: Fine-grained `.swiftdeps` + current `ABIRoot` per-symbol fingerprint match
    if let (Some(t2_base), Some(abi)) =
        (env.tier2_base_key(rel_path, file_hash_hex), env.parsed_abi)
    {
        for &(root, is_global) in &roots {
            let mpath = root.join("manifests").join(format!("{t2_base}.json"));
            let Ok(raw) = fs::read_to_string(&mpath) else {
                continue;
            };
            let Ok(manifest) = serde_json::from_str::<SwiftTier2Manifest>(&raw) else {
                continue;
            };
            if manifest.version != 1 {
                continue;
            }
            let Some(ext_dig) =
                resolve_ext_dig(root, &manifest.ext_deps, manifest.ext_deps_ref.as_deref())
            else {
                continue;
            };
            let sym_dig = compute_swift_dep_symbols_digest(&manifest.swift_deps, abi);
            let full_key = format!(
                "t2-{t2_base}-{}-{}",
                hex::encode(&ext_dig[..12]),
                hex::encode(&sym_dig[..12])
            );
            if try_restore(root, is_global, &full_key)? {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

/// Compact metadata returned when recording one file into per-file Swift CAS, used to populate
/// `SwiftTargetSnapshot` without re-reading `.d` or `.swiftdeps` from disk.
#[derive(Debug, Clone)]
pub(in crate::direct_macos) struct SwiftRecordedFileMeta {
    pub(in crate::direct_macos) t1_full_key: String,
    pub(in crate::direct_macos) ext_deps_ref: String,
    pub(in crate::direct_macos) ext_deps_digest_hex: String,
    pub(in crate::direct_macos) swift_deps: Option<SwiftFileDeps>,
}

/// Cached artifact for a body-only or isolated-additive variant of a file relative to the
/// immutable Stage-1 baseline in `SwiftTargetSnapshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::direct_macos) struct SwiftSnapshotVariant {
    pub(in crate::direct_macos) obj_key: String,
    pub(in crate::direct_macos) ext_deps_ref: String,
    pub(in crate::direct_macos) ext_deps_digest_hex: String,
}

/// Per-file baseline entry stored in a `SwiftTargetSnapshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::direct_macos) struct SwiftTargetSnapshotFile {
    pub(in crate::direct_macos) content_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::direct_macos) cst: Option<SwiftFileCstSummary>,
    pub(in crate::direct_macos) t1_obj_key: String,
    pub(in crate::direct_macos) ext_deps_ref: String,
    pub(in crate::direct_macos) ext_deps_digest_hex: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(in crate::direct_macos) variant_artifacts: BTreeMap<String, SwiftSnapshotVariant>,
}

/// Cross-worktree baseline snapshot for a leaf / non-`emit_module` Swift target, enabling the
/// fail-closed CST incremental fast-path (skipping whole-module Stage-1 `-emit-module` on
/// body-only and isolated unreferenced additive edits).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::direct_macos) struct SwiftTargetSnapshot {
    pub(in crate::direct_macos) version: u32,
    pub(in crate::direct_macos) target_env_key_hex: String,
    pub(in crate::direct_macos) uses_appintents: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::direct_macos) objc_header_rel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::direct_macos) objc_header_cas_key: Option<String>,
    pub(in crate::direct_macos) intra_module_iface_digest_hex: String,
    pub(in crate::direct_macos) swiftdeps_complete: bool,
    pub(in crate::direct_macos) all_referenced_names: BTreeSet<String>,
    pub(in crate::direct_macos) files: BTreeMap<String, SwiftTargetSnapshotFile>,
}

fn swift_snapshot_path(base_cache_dir: &Path, target_env_key: &[u8; 32]) -> PathBuf {
    let fname = format!("{}.json", hex::encode(&target_env_key[..16]));
    base_cache_dir.join("perfile-swift/snapshots").join(fname)
}

pub(in crate::direct_macos) fn load_swift_target_snapshot(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    target_env_key: &[u8; 32],
) -> Option<SwiftTargetSnapshot> {
    let expected_hex = hex::encode(target_env_key);
    for base in [Some(cache_dir), global_cache_dir].into_iter().flatten() {
        let path = swift_snapshot_path(base, target_env_key);
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(snap) = serde_json::from_str::<SwiftTargetSnapshot>(&raw) else {
            continue;
        };
        if snap.version == 3 && snap.target_env_key_hex == expected_hex {
            return Some(snap);
        }
    }
    None
}

pub(in crate::direct_macos) fn save_swift_target_snapshot(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    target_env_key: &[u8; 32],
    snapshot: &SwiftTargetSnapshot,
) {
    let Ok(bytes) = serde_json::to_vec(snapshot) else {
        return;
    };
    // Snapshots are updated in place. Drop any seal a `--remote-cas` pull attached to the
    // previous version BEFORE replacing it: a seal describing the old bytes next to the new
    // file reads as `Invalid`, and a concurrent reader or push would quarantine the snapshot.
    for base in [Some(cache_dir), global_cache_dir].into_iter().flatten() {
        let path = swift_snapshot_path(base, target_env_key);
        let _ = fs::remove_file(xcloom_core::cas_entry::seal_path(&path));
        let _ = write_json_atomic(&path, &bytes);
    }
}

/// Delete the snapshot for `target_env_key` (and its seal) from every cache root, so later
/// edits never diff against a stale baseline.
pub(in crate::direct_macos) fn remove_swift_target_snapshot(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    target_env_key: &[u8; 32],
) {
    for base in [Some(cache_dir), global_cache_dir].into_iter().flatten() {
        let path = swift_snapshot_path(base, target_env_key);
        let _ = fs::remove_file(xcloom_core::cas_entry::seal_path(&path));
        let _ = fs::remove_file(&path);
    }
}

pub(in crate::direct_macos) fn store_swift_objc_header_cas(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    objc_hdr_path: &Path,
) -> Option<String> {
    let bytes = fs::read(objc_hdr_path).ok()?;
    let key = hex::encode(Sha256::digest(&bytes));
    let rel = format!("perfile-swift/headers/{key}.h");
    for base in [Some(cache_dir), global_cache_dir].into_iter().flatten() {
        let dst = base.join(&rel);
        if !dst.is_file() {
            let _ = write_json_atomic(&dst, &bytes);
        }
    }
    Some(key)
}

pub(in crate::direct_macos) fn restore_swift_objc_header_cas(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    cas_key: &str,
    dst: &Path,
) -> bool {
    // The key comes from a snapshot that may have been pulled from `--remote-cas`: accept only
    // a SHA-256 hex digest so it can never name a path outside `perfile-swift/headers/`.
    if cas_key.len() != 64
        || !cas_key
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return false;
    }
    let rel = format!("perfile-swift/headers/{cas_key}.h");
    for base in [Some(cache_dir), global_cache_dir].into_iter().flatten() {
        let src = base.join(&rel);
        if cas_valid_file(&src) {
            if let Some(parent) = dst.parent()
                && fs::create_dir_all(parent).is_err()
            {
                return false;
            }
            // Skip write if destination already holds identical bytes (keeps ObjC mtime intact!).
            if dst.is_file()
                && let Ok(cur) = fs::read(dst)
                && hex::encode(Sha256::digest(&cur)) == cas_key
            {
                return true;
            }
            if clone_or_copy_entry(&src, dst).is_ok() {
                return true;
            }
        }
    }
    false
}

/// Verify that a deduplicated `ext_deps_ref` blob still matches `expected_digest_hex` (first 32
/// hex chars = 16 bytes) in the current worktree, using `SwiftPerFileEnv::memo` so shared
/// header/modulemap sets are hashed only once per target.
pub(in crate::direct_macos) fn verify_swift_ext_deps_ref(
    env: &SwiftPerFileEnv<'_>,
    ext_deps_ref: &str,
    expected_digest_hex: &str,
) -> bool {
    let local_root = env.cache_dir.join("perfile-swift");
    let global_root = env.global_cache_dir.map(|g| g.join("perfile-swift"));
    for root in [Some(&local_root), global_root.as_ref()]
        .into_iter()
        .flatten()
    {
        if let Some(ext_deps) = env.resolve_manifest_ext_deps(root, &[], Some(ext_deps_ref)) {
            if let Some(dig) = env.hash_ext_deps_cached(Some(ext_deps_ref), &ext_deps) {
                return hex::encode(&dig[..16]) == expected_digest_hex;
            }
            return false;
        }
    }
    false
}

/// Check whether `t1_obj_key` exists in local or global `perfile-swift/objs/` (including
/// `.swiftconstvalues` when `uses_appintents == true`).
pub(in crate::direct_macos) fn has_swift_perfile_artifact_key(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    full_key: &str,
    uses_appintents: bool,
) -> bool {
    for base in [Some(cache_dir), global_cache_dir].into_iter().flatten() {
        let objs = base.join("perfile-swift/objs");
        if objs.join(format!("{full_key}.o")).is_file()
            && (!uses_appintents || objs.join(format!("{full_key}.swiftconstvalues")).is_file())
        {
            return true;
        }
    }
    false
}

/// Restore a previously recorded per-file Swift artifact by exact `full_key` via `clonefile(2)`.
pub(in crate::direct_macos) fn restore_swift_perfile_by_key(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    full_key: &str,
    uses_appintents: bool,
    obj_dst: &Path,
    const_dst: Option<&Path>,
    counters: &CasCounters,
) -> Result<bool> {
    let local_root = cache_dir.join("perfile-swift");
    let global_root = global_cache_dir.map(|g| g.join("perfile-swift"));
    for (root, is_global) in [
        Some((&local_root, false)),
        global_root.as_ref().map(|g| (g, true)),
    ]
    .into_iter()
    .flatten()
    {
        if restore_swift_perfile_artifacts(root, full_key, uses_appintents, obj_dst, const_dst)? {
            if is_global {
                counters.record_global_use("perfile-swift/objs", &format!("{full_key}.o"));
            }
            counters.perfile_o_hits.fetch_add(1, Ordering::Relaxed);
            counters.record_diagnostics(&read_cached_sidecar_diagnostics(obj_dst));
            return Ok(true);
        }
    }
    Ok(false)
}

/// Store a freshly compiled `.o` (and optional `.swiftconstvalues`) from the CST incremental fast
/// path under a content-addressed key in `perfile-swift/objs/`, returning the stored
/// `(full_key, ext_deps_ref, ext_deps_digest_hex)` so `SwiftTargetSnapshot` stays up to date for
/// chained edits even when Stage-1 `-emit-module` was skipped. `produced` is the cost of the
/// compiler process that wrote `obj_path`, sealed with the `.o`.
#[allow(clippy::too_many_arguments)]
pub(in crate::direct_macos) fn record_swift_fastpath_artifact(
    env: &SwiftPerFileEnv<'_>,
    rel_path: &str,
    file_hash_hex: &str,
    obj_path: &Path,
    const_path: Option<&Path>,
    depfile_d_path: &Path,
    base_cwd: Option<&Path>,
    is_body_only: bool,
    produced: PublishMeta,
) -> Result<Option<(String, String, String)>> {
    let Some(PreparedSwiftExtDeps {
        ext_json,
        ext_ref,
        ext_dig,
        ext_dig_hex,
    }) = prepare_swift_depfile_ext_deps(env, obj_path, const_path, depfile_d_path, base_cwd)?
    else {
        return Ok(None);
    };
    let local_root = env.cache_dir.join("perfile-swift");
    let global_root = env.global_cache_dir.map(|g| g.join("perfile-swift"));
    env.ensure_storage_dirs();
    env.ensure_ext_deps_blob(&local_root, &ext_ref, &ext_json);
    if let Some(ref g) = global_root {
        env.ensure_ext_deps_blob(g, &ext_ref, &ext_json);
    }

    let full_key = if is_body_only {
        let t1_base = env.tier1_base_key(rel_path, file_hash_hex);
        let t1_full = format!("t1-{t1_base}-{ext_dig_hex}");
        let t1_manifest = serde_json::to_vec(&SwiftTier1Manifest {
            version: 1,
            ext_deps: Vec::new(),
            ext_deps_ref: Some(ext_ref.clone()),
        })?;
        let _ = write_json_atomic(
            &local_root.join("iface").join(format!("{t1_base}.json")),
            &t1_manifest,
        );
        if let Some(ref g) = global_root {
            let _ = write_json_atomic(
                &g.join("iface").join(format!("{t1_base}.json")),
                &t1_manifest,
            );
        }
        t1_full
    } else {
        let mut kh = Sha256::new();
        kh.update(b"xcloom-perfile-swift-fp-v3\0");
        kh.update(env.target_env_key);
        kh.update(env.intra_module_iface_digest);
        kh.update([u8::from(env.uses_appintents)]);
        kh.update(rel_path.as_bytes());
        kh.update(b"\0");
        kh.update(file_hash_hex.as_bytes());
        kh.update(b"\0");
        kh.update(&ext_dig[..16]);
        format!("fp-{}", hex::encode(&kh.finalize()[..24]))
    };

    let src_diag = cached_diag_sidecar_path(obj_path);
    for root in [Some(&local_root), global_root.as_ref()]
        .into_iter()
        .flatten()
    {
        let objs_dir = root.join("objs");
        let dst_obj = objs_dir.join(format!("{full_key}.o"));
        if src_diag.is_file() {
            let _ = atomic_commit_file_to_cas(
                &src_diag,
                &cached_diag_sidecar_path(&dst_obj),
                PublishMeta::default(),
            );
        }
        let _ = atomic_commit_file_to_cas(obj_path, &dst_obj, produced);
        if env.uses_appintents
            && let Some(cp) = const_path
        {
            let dst_const = objs_dir.join(format!("{full_key}.swiftconstvalues"));
            let _ = atomic_commit_file_to_cas(cp, &dst_const, PublishMeta::default());
        }
    }
    Ok(Some((full_key, ext_ref, ext_dig_hex)))
}

/// Commit a freshly compiled Swift `.o` (plus optional `.swiftconstvalues`) and its normalized
/// `.d` / `.swiftdeps` manifests into per-file CAS.
#[allow(clippy::too_many_arguments)]
pub(in crate::direct_macos) fn record_swift_perfile_cas(
    env: &SwiftPerFileEnv<'_>,
    rel_path: &str,
    file_hash_hex: &str,
    obj_path: &Path,
    const_path: Option<&Path>,
    depfile_d_path: &Path,
    swiftdeps_path: Option<&Path>,
    base_cwd: Option<&Path>,
    produced: PublishMeta,
) -> Result<()> {
    let _ = record_swift_perfile_cas_with_meta(
        env,
        rel_path,
        file_hash_hex,
        obj_path,
        const_path,
        depfile_d_path,
        swiftdeps_path,
        base_cwd,
        produced,
    )?;
    Ok(())
}

/// Commit a freshly compiled Swift `.o` (plus optional `.swiftconstvalues`) and its normalized
/// `.d` / `.swiftdeps` manifests into per-file CAS, returning compact snapshot metadata.
/// `produced` is the cost of the compiler process that wrote `obj_path`, sealed with the `.o`.
#[allow(clippy::too_many_arguments)]
pub(in crate::direct_macos) fn record_swift_perfile_cas_with_meta(
    env: &SwiftPerFileEnv<'_>,
    rel_path: &str,
    file_hash_hex: &str,
    obj_path: &Path,
    const_path: Option<&Path>,
    depfile_d_path: &Path,
    swiftdeps_path: Option<&Path>,
    base_cwd: Option<&Path>,
    produced: PublishMeta,
) -> Result<Option<SwiftRecordedFileMeta>> {
    let Some(PreparedSwiftExtDeps {
        ext_json,
        ext_ref,
        ext_dig,
        ext_dig_hex,
    }) = prepare_swift_depfile_ext_deps(env, obj_path, const_path, depfile_d_path, base_cwd)?
    else {
        return Ok(None);
    };

    let src_diag = cached_diag_sidecar_path(obj_path);
    let commit_pair = |root: &Path, full_key: &str, link_from_key: Option<&str>| -> Result<()> {
        let objs_dir = root.join("objs");
        let dst_obj = objs_dir.join(format!("{full_key}.o"));
        if src_diag.is_file() {
            let dst_diag = cached_diag_sidecar_path(&dst_obj);
            let linked_diag = link_from_key.is_some_and(|src_key| {
                !dst_diag.is_file()
                    && xcloom_core::cas_entry::alias_file(
                        &cached_diag_sidecar_path(&objs_dir.join(format!("{src_key}.o"))),
                        &dst_diag,
                    )
                    .unwrap_or(false)
            });
            if !linked_diag {
                let _ = atomic_commit_file_to_cas(&src_diag, &dst_diag, PublishMeta::default());
            }
        }
        let linked = link_from_key.is_some_and(|src_key| {
            !dst_obj.is_file()
                && xcloom_core::cas_entry::alias_file(
                    &objs_dir.join(format!("{src_key}.o")),
                    &dst_obj,
                )
                .unwrap_or(false)
        });
        if !linked {
            atomic_commit_file_to_cas(obj_path, &dst_obj, produced)?;
        }
        if env.uses_appintents
            && let Some(cp) = const_path
        {
            let dst_const = objs_dir.join(format!("{full_key}.swiftconstvalues"));
            let linked_const = link_from_key.is_some_and(|src_key| {
                !dst_const.is_file()
                    && xcloom_core::cas_entry::alias_file(
                        &objs_dir.join(format!("{src_key}.swiftconstvalues")),
                        &dst_const,
                    )
                    .unwrap_or(false)
            });
            if !linked_const {
                atomic_commit_file_to_cas(cp, &dst_const, PublishMeta::default())?;
            }
        }
        Ok(())
    };

    let local_root = env.cache_dir.join("perfile-swift");
    let global_root = env.global_cache_dir.map(|g| g.join("perfile-swift"));

    env.ensure_ext_deps_blob(&local_root, &ext_ref, &ext_json);
    if let Some(ref g) = global_root {
        env.ensure_ext_deps_blob(g, &ext_ref, &ext_json);
    }

    // Record Tier 1
    let t1_base = env.tier1_base_key(rel_path, file_hash_hex);
    let t1_full = format!("t1-{t1_base}-{ext_dig_hex}");
    let t1_manifest = serde_json::to_vec(&SwiftTier1Manifest {
        version: 1,
        ext_deps: Vec::new(),
        ext_deps_ref: Some(ext_ref.clone()),
    })?;
    let _ = commit_pair(&local_root, &t1_full, None);
    let _ = write_json_atomic(
        &local_root.join("iface").join(format!("{t1_base}.json")),
        &t1_manifest,
    );
    if let Some(ref g) = global_root {
        let _ = commit_pair(g, &t1_full, None);
        let _ = write_json_atomic(
            &g.join("iface").join(format!("{t1_base}.json")),
            &t1_manifest,
        );
    }

    // Parse `.swiftdeps` once for both Tier 2 CAS and snapshot dependency indexing.
    let parsed_sd = swiftdeps_path
        .filter(|p| p.is_file())
        .and_then(|p| fs::read(p).ok())
        .and_then(|b| parse_swiftdeps_bitcode(&b));

    // Record Tier 2 if `.swiftdeps` + `ABIRoot` are available
    if let (Some(t2_base), Some(abi), Some(swift_deps)) = (
        env.tier2_base_key(rel_path, file_hash_hex),
        env.parsed_abi,
        parsed_sd.as_ref(),
    ) {
        let sym_dig = compute_swift_dep_symbols_digest(swift_deps, abi);
        let t2_full = format!(
            "t2-{t2_base}-{}-{}",
            hex::encode(&ext_dig[..12]),
            hex::encode(&sym_dig[..12])
        );
        let t2_manifest = serde_json::to_vec(&SwiftTier2Manifest {
            version: 1,
            ext_deps: Vec::new(),
            ext_deps_ref: Some(ext_ref.clone()),
            swift_deps: swift_deps.clone(),
        })?;
        let _ = commit_pair(&local_root, &t2_full, Some(&t1_full));
        let _ = write_json_atomic(
            &local_root.join("manifests").join(format!("{t2_base}.json")),
            &t2_manifest,
        );
        if let Some(ref g) = global_root {
            let _ = commit_pair(g, &t2_full, Some(&t1_full));
            let _ = write_json_atomic(
                &g.join("manifests").join(format!("{t2_base}.json")),
                &t2_manifest,
            );
        }
    }

    Ok(Some(SwiftRecordedFileMeta {
        t1_full_key: t1_full,
        ext_deps_ref: ext_ref,
        ext_deps_digest_hex: ext_dig_hex,
        swift_deps: parsed_sd,
    }))
}

/// Build the canonical set of own Swift paths (both raw and canonicalized) for filtering `.d`
/// depfiles in `SwiftPerFileEnv`.
pub(in crate::direct_macos) fn collect_own_swift_path_set(paths: &[PathBuf]) -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    for p in paths {
        set.insert(p.clone());
        if let Ok(c) = fs::canonicalize(p) {
            set.insert(c);
        }
    }
    set
}

/// Build the canonical set of tracked upstream `.swiftmodule` search directories (both raw and
/// canonicalized) whose ABI digests are already hashed into `SwiftPerFileEnv::target_env_key`.
pub(in crate::direct_macos) fn collect_tracked_swiftmodule_dirs(
    dirs: impl IntoIterator<Item = PathBuf>,
) -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    for d in dirs {
        set.insert(d.clone());
        if let Ok(c) = fs::canonicalize(&d) {
            set.insert(c);
        }
    }
    set
}
