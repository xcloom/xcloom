//! Cross-worktree sound per-file `.o` CAS for C/ObjC/C++ and Swift.
//!
//! Splits path normalization (`dep_paths`), LLVM bitcode `.swiftdeps` parsing (`swiftdeps`),
//! C-family CAS (`c_cas`), and Swift Tier-1/Tier-2/snapshot CAS (`swift_cas`).

mod c_cas;
mod dep_paths;
mod swift_cas;
mod swiftdeps;

pub(in crate::direct_macos) use c_cas::{
    compute_c_perfile_base_key, lookup_c_perfile_cas, record_c_perfile_cas,
};
pub(in crate::direct_macos) use dep_paths::DepPathNormalizer;
pub(in crate::direct_macos) use swift_cas::{
    collect_own_swift_path_set, collect_tracked_swiftmodule_dirs, has_swift_perfile_artifact_key,
    load_swift_target_snapshot, lookup_swift_perfile_cas, record_swift_fastpath_artifact,
    record_swift_perfile_cas, record_swift_perfile_cas_with_meta, remove_swift_target_snapshot,
    restore_swift_objc_header_cas, restore_swift_perfile_by_key, save_swift_target_snapshot,
    store_swift_objc_header_cas, verify_swift_ext_deps_ref, SwiftPerFileEnv, SwiftPerFileMemo,
    SwiftRecordedFileMeta, SwiftSnapshotVariant, SwiftTargetSnapshot, SwiftTargetSnapshotFile,
};
#[cfg(test)]
use swift_cas::{restore_swift_perfile_artifacts, SwiftTier2Manifest};
#[cfg(test)]
use swiftdeps::{compute_swift_dep_symbols_digest, parse_swiftdeps_bitcode, SwiftFileDeps};

use super::toolchain::NEXT_STAGE_SEQ;
use crate::spm_graph::StatHashCache;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;

/// Returns true unless `XCLOOM_DIRECT_PERFILE_CAS` is explicitly disabled (`0`/`false`/`no`/`off`).
pub(in crate::direct_macos) fn perfile_cas_enabled() -> bool {
    match env::var("XCLOOM_DIRECT_PERFILE_CAS") {
        Ok(val) => !matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

/// Returns true if `perfile-swift` has previously recorded entries for this exact target
/// environment key. Since `target_env_key` is hashed into both Tier-1 and Tier-2 base keys,
/// `false` guarantees zero per-file CAS hits are possible and cold Stage-1/Stage-2 overlap is safe.
pub(in crate::direct_macos) fn perfile_swift_env_seen(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    target_env_key: &[u8; 32],
) -> bool {
    let fname = hex::encode(&target_env_key[..16]);
    if cache_dir
        .join("perfile-swift/env-seen")
        .join(&fname)
        .is_file()
    {
        return true;
    }
    global_cache_dir.is_some_and(|g| g.join("perfile-swift/env-seen").join(&fname).is_file())
}

/// Record that `target_env_key` has populated `perfile-swift` so subsequent incremental builds run
/// Stage 1 first and restore unchanged `.o` artifacts from per-file CAS.
pub(in crate::direct_macos) fn mark_perfile_swift_env_seen(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    target_env_key: &[u8; 32],
) {
    let fname = hex::encode(&target_env_key[..16]);
    let _ = write_json_atomic(&cache_dir.join("perfile-swift/env-seen").join(&fname), b"1");
    if let Some(g) = global_cache_dir {
        let _ = write_json_atomic(&g.join("perfile-swift/env-seen").join(&fname), b"1");
    }
}

/// Hash a sorted list of normalized dependency tokens by resolving each to its concrete file in the
/// active worktree and hashing via `stat_cache`. Returns `None` if ANY dependency cannot be
/// resolved or does not exist on disk (fail-closed!).
pub(super) fn hash_normalized_dep_tokens(
    tokens: &[String],
    normalizer: &DepPathNormalizer,
    stat_cache: &StatHashCache,
) -> Option<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"xcloom-perfile-deps-v1\0");
    h.update((tokens.len() as u64).to_le_bytes());
    for tok in tokens {
        let Some(concrete) = normalizer.denormalize(tok) else {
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
        let (len, dig) = stat_cache.hash_file(&concrete).ok()?;
        h.update(tok.as_bytes());
        h.update(b"\0");
        h.update(len.to_le_bytes());
        h.update(dig);
    }
    Some(h.finalize().into())
}

pub(super) fn write_json_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

#[cfg(test)]
#[path = "../perfile_cas_tests.rs"]
mod tests;
