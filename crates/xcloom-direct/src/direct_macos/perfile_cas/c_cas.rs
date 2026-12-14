//! Per-file C/ObjC/C++ `.o` CAS lookup and recording backed by normalized `clang -MD` depfiles.

use super::super::keys::{
    atomic_commit_file_to_cas, cas_hit_file, hash_modulemap_normalized, replicate_file_to_cas,
    CasCounters,
};
use super::super::toolchain::{cached_diag_sidecar_path, read_cached_sidecar_diagnostics};
use super::dep_paths::DepPathNormalizer;
use super::{hash_normalized_dep_tokens, perfile_cas_enabled, write_json_atomic};
use crate::depcache::parse_make_depfile;
use crate::pbxproj_build::{display_rel, normalize_cache_key_arg_with_roots};
use crate::spm_graph::StatHashCache;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use xcloom_core::cas_entry::PublishMeta;

// --- Per-File C/ObjC `.o` CAS (backed by `clang -MD -MF` depfiles) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CPerFileDepsManifest {
    version: u32,
    deps: Vec<String>,
}

/// Compute a header-directory-independent base key for one C/ObjC/C++ translation unit.
/// Actual included headers are tracked precisely via `clang -MD -MF` in `<base>.deps.json`.
#[allow(clippy::too_many_arguments)]
pub(in crate::direct_macos) fn compute_c_perfile_base_key(
    src: &Path,
    source_root: &Path,
    repo_root: Option<&Path>,
    normalizer: Option<&DepPathNormalizer>,
    flags: &[String],
    unhashed_flags: &[String],
    tc_domain: &[u8; 32],
    stat_cache: &StatHashCache,
    cocoapods_state_digest: Option<[u8; 32]>,
) -> Result<String> {
    let rel = if normalizer.is_some_and(|n| n.is_under_cache_dir(src)) {
        let fname = src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Generated.m");
        format!("__cas_generated/{fname}")
    } else if !src.starts_with(source_root) {
        if let Some(n) = normalizer {
            n.normalize_search_dir(src)
        } else {
            display_rel(src, source_root)
        }
    } else {
        display_rel(src, source_root)
    };
    let mut h = Sha256::new();
    h.update(b"xcloom-perfile-c-base-v4\0");
    h.update(tc_domain);
    h.update(rel.as_bytes());
    h.update(b"\0");
    let app_ext_api_only = flags.iter().any(|f| f == "-fapplication-extension");
    h.update([u8::from(app_ext_api_only)]);
    for f in flags {
        let norm = normalize_cache_key_arg_with_roots(f, source_root, repo_root);
        h.update(norm.as_bytes());
        h.update(b"\0");
    }
    let norm_dir = |dir_str: &str| -> String {
        if let Some(n) = normalizer {
            n.normalize_search_dir(Path::new(dir_str))
        } else {
            normalize_cache_key_arg_with_roots(dir_str, source_root, repo_root)
        }
    };
    // Include semantic unhashed flags (`-include <pch>`, `-fmodule-map-file=...`, and normalized
    // `-I`/`-isystem`/`-iquote`/`-F`/`-iframework` search-dir order) cross-worktree so adding,
    // removing, or reordering header/framework search paths invalidates against shadowing!
    let mut i = 0usize;
    while i < unhashed_flags.len() {
        let uf = unhashed_flags[i].as_str();
        if uf == "-include" {
            if let Some(pch_str) = unhashed_flags.get(i + 1) {
                let norm = norm_dir(pch_str);
                h.update(b"PCH\0");
                h.update(norm.as_bytes());
                h.update(b"\0");
                if let Ok((len, d)) = stat_cache.hash_file(Path::new(pch_str)) {
                    h.update(len.to_le_bytes());
                    h.update(d);
                }
            }
            i += 2;
            continue;
        }
        if matches!(uf, "-I" | "-isystem" | "-iquote" | "-F" | "-iframework") {
            if let Some(dir_str) = unhashed_flags.get(i + 1) {
                h.update(b"SD\0");
                h.update(uf.as_bytes());
                h.update(b"\0");
                h.update(norm_dir(dir_str).as_bytes());
                h.update(b"\0");
            }
            i += 2;
            continue;
        }
        if let Some(dir_str) = uf.strip_prefix("-I").filter(|s| !s.is_empty()) {
            h.update(b"SD\0-I\0");
            h.update(norm_dir(dir_str).as_bytes());
            h.update(b"\0");
            i += 1;
            continue;
        }
        if let Some(dir_str) = uf.strip_prefix("-F").filter(|s| !s.is_empty()) {
            h.update(b"SD\0-F\0");
            h.update(norm_dir(dir_str).as_bytes());
            h.update(b"\0");
            i += 1;
            continue;
        }
        if let Some(mm_str) = uf.strip_prefix("-fmodule-map-file=") {
            h.update(b"MM\0");
            if let Some(d) = hash_modulemap_normalized(Path::new(mm_str), stat_cache) {
                h.update(d);
            } else {
                let norm = normalize_cache_key_arg_with_roots(mm_str, source_root, repo_root);
                h.update(norm.as_bytes());
                h.update(b"\0");
            }
        }
        i += 1;
    }
    let (len, d) = stat_cache.hash_file(src)?;
    h.update(len.to_le_bytes());
    h.update(d);
    if let Some(cp_digest) = cocoapods_state_digest {
        h.update(b"CP\0");
        h.update(cp_digest);
    }
    Ok(hex::encode(h.finalize()))
}

pub(in crate::direct_macos) fn lookup_c_perfile_cas(
    base_key: &str,
    normalizer: &DepPathNormalizer,
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    stat_cache: &StatHashCache,
    counters: &CasCounters,
) -> Option<PathBuf> {
    if !perfile_cas_enabled() {
        return None;
    }
    let local_root = cache_dir.join("perfile-c");
    let manifest_candidates: Vec<(PathBuf, bool)> = [
        Some((
            local_root
                .join("manifests")
                .join(format!("{base_key}.json")),
            false,
        )),
        global_cache_dir.map(|g| {
            (
                g.join("perfile-c")
                    .join("manifests")
                    .join(format!("{base_key}.json")),
                true,
            )
        }),
    ]
    .into_iter()
    .flatten()
    .collect();

    for (mpath, _from_global) in manifest_candidates {
        let Ok(raw) = fs::read_to_string(&mpath) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<CPerFileDepsManifest>(&raw) else {
            continue;
        };
        if manifest.version != 1 {
            continue;
        }
        let Some(dep_dig) = hash_normalized_dep_tokens(&manifest.deps, normalizer, stat_cache)
        else {
            continue;
        };
        let full_key = format!("{base_key}-{}", hex::encode(&dep_dig[..16]));
        let local_obj = local_root.join("objs").join(format!("{full_key}.o"));
        if cas_hit_file(&local_obj) {
            counters.perfile_o_hits.fetch_add(1, Ordering::Relaxed);
            let diags = read_cached_sidecar_diagnostics(&local_obj);
            counters.record_diagnostics(&diags);
            return Some(local_obj);
        }
        if let Some(gdir) = global_cache_dir {
            let g_obj = gdir
                .join("perfile-c")
                .join("objs")
                .join(format!("{full_key}.o"));
            if g_obj.is_file() {
                let g_diag = cached_diag_sidecar_path(&g_obj);
                if g_diag.is_file() {
                    let _ = atomic_commit_file_to_cas(
                        &g_diag,
                        &cached_diag_sidecar_path(&local_obj),
                        PublishMeta::default(),
                    );
                }
                let _ = replicate_file_to_cas(&g_obj, &local_obj);
                let chosen = if cas_hit_file(&local_obj) {
                    local_obj
                } else if cas_hit_file(&g_obj) {
                    g_obj
                } else {
                    continue;
                };
                counters.perfile_o_hits.fetch_add(1, Ordering::Relaxed);
                counters.record_global_use("perfile-c/objs", &format!("{full_key}.o"));
                let diags = read_cached_sidecar_diagnostics(&chosen);
                counters.record_diagnostics(&diags);
                return Some(chosen);
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(in crate::direct_macos) fn record_c_perfile_cas(
    base_key: &str,
    depfile_path: &Path,
    compiled_obj: &Path,
    base_cwd: Option<&Path>,
    normalizer: &DepPathNormalizer,
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    stat_cache: &StatHashCache,
    produced: PublishMeta,
) -> Result<Option<PathBuf>> {
    if !perfile_cas_enabled() || !depfile_path.is_file() || !compiled_obj.is_file() {
        return Ok(None);
    }
    let raw = match fs::read_to_string(depfile_path) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    let parsed = parse_make_depfile(&raw);
    if parsed.is_empty() {
        return Ok(None);
    }
    let mut norm_set: BTreeSet<String> = BTreeSet::new();
    for dep in parsed {
        if let Some(tok) = normalizer.normalize(&dep, base_cwd) {
            norm_set.insert(tok);
        }
    }
    let deps: Vec<String> = norm_set.into_iter().collect();
    let Some(dep_dig) = hash_normalized_dep_tokens(&deps, normalizer, stat_cache) else {
        return Ok(None);
    };
    let full_key = format!("{base_key}-{}", hex::encode(&dep_dig[..16]));
    let local_root = cache_dir.join("perfile-c");
    let local_obj = local_root.join("objs").join(format!("{full_key}.o"));
    let src_diag = cached_diag_sidecar_path(compiled_obj);
    if src_diag.is_file() {
        let _ = atomic_commit_file_to_cas(
            &src_diag,
            &cached_diag_sidecar_path(&local_obj),
            PublishMeta::default(),
        );
    }
    atomic_commit_file_to_cas(compiled_obj, &local_obj, produced)?;

    let manifest = CPerFileDepsManifest { version: 1, deps };
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let _ = write_json_atomic(
        &local_root
            .join("manifests")
            .join(format!("{base_key}.json")),
        &manifest_bytes,
    );

    if let Some(gdir) = global_cache_dir {
        let g_root = gdir.join("perfile-c");
        let g_obj = g_root.join("objs").join(format!("{full_key}.o"));
        if src_diag.is_file() {
            let _ = atomic_commit_file_to_cas(
                &src_diag,
                &cached_diag_sidecar_path(&g_obj),
                PublishMeta::default(),
            );
        }
        let _ = atomic_commit_file_to_cas(compiled_obj, &g_obj, produced);
        let _ = write_json_atomic(
            &g_root.join("manifests").join(format!("{base_key}.json")),
            &manifest_bytes,
        );
    }
    Ok(Some(local_obj))
}
