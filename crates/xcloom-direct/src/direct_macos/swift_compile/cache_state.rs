//! Per-target Swift cache state, whole-target CAS probe/restore, diagnostics merging,
//! `LocalObjStamp` table, atomic `state.json`, `deferred_bg_cas` commit, and `.wt` symlink hygiene.

use super::{
    abi_pruning_enabled, atomic_commit_dir_to_cas_excluding, clone_or_copy_entry,
    dedup_compiler_diagnostics, diagnostic_matches_source_rel, drop_stale_search_args,
    ensure_symlink, extract_swift_file_cst_summary, fingerprint_header_dirs_memoized, fs,
    hash_modulemap_normalized, hash_swiftmodule_dir, mark_perfile_swift_env_seen,
    raw_swiftmodule_digest, read_cached_sidecar_diagnostics, record_swift_perfile_cas_with_meta,
    save_swift_target_snapshot, short_rel_path_hash8, store_swift_objc_header_cas, BTreeMap,
    BTreeSet, CasCounters, CompiledSwiftTargetOut, DepPathNormalizer, Instant, Ordering,
    ParsedSwiftAbiDescriptor, Path, PathBuf, PreparedSwiftInputs, PreparedSwiftWorkdir,
    PublishMeta, Sha256, Stage1Signal, StatHashCache, SwiftCompileContext, SwiftCompileExecution,
    SwiftFileCstSummary, SwiftPerFileEnv, SwiftPerFileMemo, SwiftRecordedFileMeta,
    SwiftSourceReader, SwiftStage1Interface, SwiftTargetSnapshot, SwiftTargetSnapshotFile,
    NEXT_STAGE_SEQ, SWIFT_2PASS_BUCKET, SWIFT_2PASS_COMMIT_EXCLUDES,
};
use crate::local_stamp::LocalStamp;
use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::Digest;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::direct_macos) struct LocalObjStamp {
    pub(in crate::direct_macos) file_hash: String,
    pub(in crate::direct_macos) obj_key: String,
    pub(in crate::direct_macos) stamp: LocalStamp,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(in crate::direct_macos) struct SwiftIncState {
    pub(in crate::direct_macos) last_key: String,
    pub(in crate::direct_macos) file_hashes: BTreeMap<String, String>,
    pub(in crate::direct_macos) dep_hashes: BTreeMap<String, String>,
    pub(in crate::direct_macos) object_rel_paths: Vec<String>,
    #[serde(default)]
    pub(in crate::direct_macos) const_values_rel_paths: Vec<String>,
    #[serde(default)]
    pub(in crate::direct_macos) swift_shadow_rel_paths: Vec<String>,
    pub(in crate::direct_macos) swiftmodule_rel: Option<String>,
    #[serde(default)]
    pub(in crate::direct_macos) abi_digest: Option<[u8; 32]>,
    #[serde(default)]
    pub(in crate::direct_macos) abi_pruned: bool,
    pub(in crate::direct_macos) objc_header_rel: Option<String>,
    #[serde(default)]
    pub(in crate::direct_macos) dep_search_args: Vec<String>,
    #[serde(default)]
    pub(in crate::direct_macos) header_and_bridge_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::direct_macos) diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
    /// Digest of `(target_env_key, dep_hashes, header_dirs_digest, bridging_header_hash,
    /// intra_module_iface_digest)` from the last 2-pass `swift-frontend` build in this worktree,
    /// used by `cst_fast_path` to skip redundant `unlink + clonefile(2)` when unchanged `.o` files
    /// are already on disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::direct_macos) frontend_2pass_env_hex: Option<String>,
    /// Map of `obj_rel -> LocalObjStamp` (including exact per-file CAS `obj_key` and inode) for
    /// `.o` files written or restored by the previous 2-pass `swift-frontend` build.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(in crate::direct_macos) obj_stamps: BTreeMap<String, LocalObjStamp>,
    /// 3D [`BuildVariantId`] recorded when this incremental state was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::direct_macos) variant_id: Option<String>,
}

pub(super) fn whole_target_cas_entry(cache_dir: &Path, bucket: &str, whole_key: &str) -> PathBuf {
    cache_dir.join(bucket).join(whole_key)
}

pub(super) fn prune_unlisted_rel_files(
    inc_dir: &Path,
    subdir: &str,
    keep_rel_paths: &BTreeSet<String>,
) {
    let dir = inc_dir.join(subdir);
    let Ok(rd) = fs::read_dir(&dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let rel = format!("{subdir}/{fname}");
        let keep = keep_rel_paths.contains(&rel)
            || rel
                .strip_suffix(".diag.json")
                .is_some_and(|base| keep_rel_paths.contains(base));
        if !keep {
            let _ = fs::remove_file(&p);
        }
    }
}

fn swift_state_needs_wt_symlink(st: &SwiftIncState) -> bool {
    st.objc_header_rel.is_some()
        || st
            .header_and_bridge_args
            .iter()
            .any(|a| a.contains("../.wt"))
}

fn strip_framework_args(args: &[String], strip_underlying: bool) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let cur = args[i].as_str();
        if strip_underlying && cur == "-import-underlying-module" {
            i += 1;
            continue;
        }
        if cur == "-F" && i + 1 < args.len() {
            i += 2;
            continue;
        }
        if cur == "-Xcc" && i + 1 < args.len() && args[i + 1].starts_with("-F") {
            i += 2;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

pub(in crate::direct_macos) fn finalize_2pass_local_env_hex(
    base_hex: &str,
    intra_iface_hex: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-2pass-local-env-final-v1\0");
    h.update(base_hex.as_bytes());
    h.update(b"\0");
    h.update(intra_iface_hex.as_bytes());
    hex::encode(h.finalize())
}

pub(in crate::direct_macos) fn local_obj_stamp_matches(
    prev_state: &SwiftIncState,
    current_env_hex: Option<&str>,
    obj_rel: &str,
    obj_abs: &Path,
    expected_file_hash: &str,
    expected_obj_key: &str,
) -> bool {
    let Some(cur_env) = current_env_hex else {
        return false;
    };
    if prev_state.frontend_2pass_env_hex.as_deref() != Some(cur_env) {
        return false;
    }
    let Some(stored) = prev_state.obj_stamps.get(obj_rel) else {
        return false;
    };
    stored.file_hash == expected_file_hash
        && stored.obj_key == expected_obj_key
        && stored.stamp.reusable()
        && LocalStamp::file(obj_abs) == Some(stored.stamp)
}

pub(super) fn write_state_json_atomic(path: &Path, json: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state.json");
    let tmp = path.with_file_name(format!(".{fname}.tmp.{}.{seq}", std::process::id()));
    if let Err(err) = fs::write(&tmp, json.as_bytes()) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("writing {}", tmp.display()));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("committing {}", path.display()));
    }
    Ok(())
}

/// The state `inc_dir` may claim while a whole-target miss rewrites it: no `last_key`, so the
/// worktree entry stops satisfying a whole-target lookup, and `file_hashes` only for sources whose
/// hash this compile leaves unchanged, since their shadow copies under `.src` stay as they are.
/// `current_hashes` maps each source rel path to the hash this compile syncs into `.src`.
pub(in crate::direct_macos) fn in_flight_swift_state(
    prev: &SwiftIncState,
    current_hashes: &BTreeMap<&str, String>,
) -> SwiftIncState {
    let mut st = prev.clone();
    st.last_key.clear();
    st.file_hashes
        .retain(|rel, h| current_hashes.get(rel.as_str()) == Some(h));
    st
}

/// Persist [`in_flight_swift_state`] before a miss touches `inc_dir`. Without it, a compile that
/// fails or is killed leaves the previous `state.json` in place while `.src` and `objs/` already
/// hold the new inputs: the next build with the old sources hits the worktree entry on the old
/// key, and a later miss skips re-syncing shadows whose recorded hash equals the restored source,
/// so `swiftc` compiles stale contents and per-file and whole-target CAS entries record outputs
/// under keys of sources they were not built from.
pub(super) fn mark_swift_state_in_flight(
    state_path: &Path,
    prev: &SwiftIncState,
    current_hashes: &BTreeMap<&str, String>,
) -> Result<()> {
    let st = in_flight_swift_state(prev, current_hashes);
    if st.last_key == prev.last_key && st.file_hashes == prev.file_hashes {
        return Ok(());
    }
    write_state_json_atomic(state_path, &serde_json::to_string(&st)?)
}

pub(super) fn update_bg_state_obj_stamps(
    inc_dir: &Path,
    env_hex: Option<String>,
    obj_rels: &[String],
    obj_abs: &[PathBuf],
    hashes: &[String],
    metas: &[Option<SwiftRecordedFileMeta>],
) {
    let Some(env_hex) = env_hex else {
        return;
    };
    if obj_rels.len() != obj_abs.len()
        || obj_rels.len() != hashes.len()
        || obj_rels.len() != metas.len()
    {
        return;
    }
    let mut stamps = BTreeMap::new();
    for i in 0..obj_rels.len() {
        let Some(ref m) = metas[i] else {
            return;
        };
        let Some(stamp) = LocalStamp::file(&obj_abs[i]) else {
            return;
        };
        stamps.insert(
            obj_rels[i].clone(),
            LocalObjStamp {
                file_hash: hashes[i].clone(),
                obj_key: m.t1_full_key.clone(),
                stamp,
            },
        );
    }
    let st_path = inc_dir.join("state.json");
    if let Ok(raw) = fs::read_to_string(&st_path)
        && let Ok(mut st) = serde_json::from_str::<SwiftIncState>(&raw)
    {
        st.frontend_2pass_env_hex = Some(env_hex);
        st.obj_stamps = stamps;
        if let Ok(updated) = serde_json::to_string(&st) {
            let _ = write_state_json_atomic(&st_path, &updated);
        }
    }
}

/// Build and persist a `SwiftTargetSnapshot` for a leaf / non-`emit_module` Swift target so
/// subsequent incremental edits can skip Stage-1 `-emit-module` via the fail-closed CST fast path.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_and_save_swift_target_snapshot(
    cache_dir: &Path,
    global_cache_dir: Option<&Path>,
    target_env_key: &[u8; 32],
    uses_appintents: bool,
    objc_header_rel: Option<&str>,
    objc_hdr_abs: Option<&Path>,
    intra_module_iface_digest: &[u8; 32],
    rels: &[String],
    hashes: &[String],
    swift_abs_paths: &[PathBuf],
    recorded_metas: &[Option<SwiftRecordedFileMeta>],
) {
    let n = rels.len();
    if n < 2 || recorded_metas.len() != n || recorded_metas.iter().any(Option::is_none) {
        return;
    }
    let objc_header_cas_key = match (objc_header_rel, objc_hdr_abs) {
        (Some(_), Some(p)) if p.is_file() => {
            let Some(k) = store_swift_objc_header_cas(cache_dir, global_cache_dir, p) else {
                return;
            };
            Some(k)
        }
        (Some(_), _) => return,
        (None, _) => None,
    };
    let csts: Vec<Option<SwiftFileCstSummary>> = swift_abs_paths
        .par_iter()
        .map(|p| {
            SwiftSourceReader::read_utf8(p)
                .ok()
                .and_then(|s| extract_swift_file_cst_summary(&s))
        })
        .collect();
    let mut swiftdeps_complete = true;
    let mut all_referenced_names: BTreeSet<String> = BTreeSet::new();
    let mut files: BTreeMap<String, SwiftTargetSnapshotFile> = BTreeMap::new();
    let mut parsed_csts = 0usize;
    for i in 0..n {
        let Some(meta) = recorded_metas[i].as_ref() else {
            return;
        };
        if let Some(ref cst) = csts[i] {
            parsed_csts += 1;
            for d in &cst.top_level_decls {
                if !d.name.is_empty() {
                    all_referenced_names.insert(d.name.clone());
                }
            }
        }
        if let Some(ref sd) = meta.swift_deps {
            all_referenced_names.extend(sd.depends_top_level.iter().cloned());
            all_referenced_names.extend(sd.provides_top_level.iter().cloned());
            all_referenced_names.extend(sd.depends_dynamic.iter().cloned());
        } else {
            swiftdeps_complete = false;
        }
        files.insert(
            rels[i].clone(),
            SwiftTargetSnapshotFile {
                content_sha256: hashes[i].clone(),
                cst: csts[i].clone(),
                t1_obj_key: meta.t1_full_key.clone(),
                ext_deps_ref: meta.ext_deps_ref.clone(),
                ext_deps_digest_hex: meta.ext_deps_digest_hex.clone(),
                variant_artifacts: BTreeMap::new(),
            },
        );
    }
    let snap = SwiftTargetSnapshot {
        version: 3,
        target_env_key_hex: hex::encode(target_env_key),
        uses_appintents,
        objc_header_rel: objc_header_rel.map(str::to_string),
        objc_header_cas_key,
        intra_module_iface_digest_hex: hex::encode(intra_module_iface_digest),
        swiftdeps_complete,
        all_referenced_names,
        files,
    };
    save_swift_target_snapshot(cache_dir, global_cache_dir, target_env_key, &snap);
    if crate::direct_profile_enabled() {
        eprintln!(
            "[direct-profile] swift_snapshot saved=true files={n} parsed_csts={parsed_csts} swiftdeps_complete={swiftdeps_complete}"
        );
    }
}

/// Cache-key salt for unit-test targets, whose objects embed absolute source paths.
pub(in crate::direct_macos) fn unit_test_key_tag(base: &[u8], source_root: &Path) -> Vec<u8> {
    let mut tag = base.to_vec();
    tag.extend_from_slice(b"abs-src\0");
    tag.extend_from_slice(source_root.as_os_str().as_encoded_bytes());
    tag.push(0);
    tag
}

/// A cached Swift target state is reusable only when it holds every output this compile requests.
/// `whole_key` covers compile inputs but not requested outputs, so a state written by a plain
/// `xcloom build` (no `.swiftmodule`) must not satisfy a test host-app build that needs one for
/// `@testable import`.
pub(in crate::direct_macos) fn swift_state_covers_request(
    st: &SwiftIncState,
    uses_appintents: bool,
    emit_module: bool,
) -> bool {
    (!uses_appintents || !st.const_values_rel_paths.is_empty())
        && (!emit_module || st.swiftmodule_rel.is_some())
}

pub(in crate::direct_macos) fn verify_swift_state_outputs(
    inc_dir: &Path,
    st: &SwiftIncState,
) -> bool {
    if st.object_rel_paths.is_empty() {
        return false;
    }
    if !st
        .object_rel_paths
        .iter()
        .all(|r| inc_dir.join(r).is_file())
    {
        return false;
    }
    if !st
        .const_values_rel_paths
        .iter()
        .all(|r| inc_dir.join(r).is_file())
    {
        return false;
    }
    if !st.const_values_rel_paths.is_empty()
        && (st.swift_shadow_rel_paths.is_empty()
            || !st
                .swift_shadow_rel_paths
                .iter()
                .all(|r| inc_dir.join(r).is_file()))
    {
        return false;
    }
    if let Some(ref sm) = st.swiftmodule_rel
        && !inc_dir.join(sm).is_file()
    {
        return false;
    }
    if let Some(ref hdr) = st.objc_header_rel
        && !inc_dir.join(hdr).is_file()
    {
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(in crate::direct_macos) fn outputs_from_swift_state(
    inc_dir: &Path,
    st: &SwiftIncState,
    module_name: &str,
    base_flags: Vec<String>,
    swift_source_files: Vec<PathBuf>,
    underlying_framework_dir: Option<&Path>,
    dep_framework_dirs: &[PathBuf],
    recompiled_this_build: bool,
) -> CompiledSwiftTargetOut {
    let resolved_swift_sources = if !st.swift_shadow_rel_paths.is_empty() {
        st.swift_shadow_rel_paths
            .iter()
            .map(|r| inc_dir.join(r))
            .collect()
    } else {
        swift_source_files
    };
    let mut dep_search_args = strip_framework_args(&st.dep_search_args, false);
    let mut sorted_fw_dirs: Vec<&PathBuf> = dep_framework_dirs.iter().collect();
    sorted_fw_dirs.sort();
    sorted_fw_dirs.dedup();
    for fw_dir in sorted_fw_dirs {
        let fw_str = fw_dir.display().to_string();
        dep_search_args.push("-F".into());
        dep_search_args.push(fw_str.clone());
        dep_search_args.push("-Xcc".into());
        dep_search_args.push(format!("-F{fw_str}"));
    }
    let mut header_and_bridge_args = Vec::new();
    if let Some(fw_parent) = underlying_framework_dir {
        let fw_str = fw_parent.display().to_string();
        header_and_bridge_args.push("-import-underlying-module".into());
        header_and_bridge_args.push("-F".into());
        header_and_bridge_args.push(fw_str.clone());
        header_and_bridge_args.push("-Xcc".into());
        header_and_bridge_args.push(format!("-F{fw_str}"));
    }
    header_and_bridge_args.extend(strip_framework_args(&st.header_and_bridge_args, true));

    let swiftmodule_dir = st
        .swiftmodule_rel
        .as_ref()
        .map(|_| inc_dir.join("swiftmod"));
    let (swiftmodule_abi_digest, swiftmodule_abi_pruned) =
        if !abi_pruning_enabled() && st.abi_pruned {
            (
                swiftmodule_dir
                    .as_deref()
                    .map(|sm| raw_swiftmodule_digest(module_name, sm)),
                false,
            )
        } else {
            (st.abi_digest, st.abi_pruned)
        };

    CompiledSwiftTargetOut {
        object_files: st
            .object_rel_paths
            .iter()
            .map(|r| inc_dir.join(r))
            .collect(),
        const_values_files: st
            .const_values_rel_paths
            .iter()
            .map(|r| inc_dir.join(r))
            .collect(),
        swift_source_files: resolved_swift_sources,
        compile_cwd: inc_dir.join(".src"),
        swiftmodule_dir,
        swiftmodule_abi_digest,
        swiftmodule_abi_pruned,
        recompiled_this_build,
        generated_header_dir: st.objc_header_rel.as_ref().map(|_| inc_dir.join("gen")),
        base_flags,
        inc_dir: inc_dir.to_path_buf(),
        dep_search_args,
        header_and_bridge_args,
    }
}

/// Probe the workdir and whole-target CAS buckets (`swift-inc-local`, `swift-2pass`, `swift-wmo`).
/// On hit, clones the entry into `inc_dir` if needed, re-attaches `.wt` if required, drops stale
/// cross-machine search args, fires `stage1_signal` once, and returns the restored target output.
pub(super) fn try_restore_whole_target_cas<F>(
    cctx: &SwiftCompileContext<'_>,
    inputs: &PreparedSwiftInputs,
    stage1_signal: &Stage1Signal<F>,
) -> Result<Option<CompiledSwiftTargetOut>>
where
    F: FnOnce(SwiftStage1Interface) + Send,
{
    let spec = cctx.spec;
    let counters = cctx.ctx.counters;
    let inc_dir = &inputs.inc_dir;

    for dir in &inputs.lookup_dirs {
        let Some(st) = fs::read_to_string(dir.join("state.json"))
            .ok()
            .and_then(|raw| serde_json::from_str::<SwiftIncState>(&raw).ok())
            .filter(|st| {
                st.last_key == inputs.whole_key
                    && swift_state_covers_request(st, inputs.uses_appintents, spec.emit_module)
                    && verify_swift_state_outputs(dir, st)
            })
        else {
            continue;
        };
        if dir != inc_dir {
            // A shared whole-target entry: check its seal and count the producer's recorded
            // compile time toward `cas_saved_recompute_ms`. The worktree's own `inc_dir` is not
            // a CAS entry and saves no recompute when it is simply still current.
            if !xcloom_core::cas_entry::record_hit(dir) {
                continue;
            }
            clone_or_copy_entry(dir, inc_dir)?;
        }
        if swift_state_needs_wt_symlink(&st) {
            ensure_symlink(spec.source_root, &inc_dir.join(".wt"))?;
        }
        counters.hit();
        counters.cached_swift.fetch_add(1, Ordering::Relaxed);
        counters.record_target_completed(Some(&spec.target.name));
        counters.record_diagnostics(&st.diagnostics);
        if spec.has_recompiled_abi_pruned_dep {
            counters.abi_pruned_targets.fetch_add(1, Ordering::Relaxed);
        }
        let mut out = outputs_from_swift_state(
            inc_dir,
            &st,
            &spec.target.module_name,
            inputs.base_flags.clone(),
            inputs.swift_abs_paths.clone(),
            spec.underlying_framework_dir,
            spec.dep_framework_dirs,
            false,
        );
        // Checked on every hit: a later build in this worktree re-reads the restored state.json.
        drop_stale_search_args(
            &mut out.base_flags,
            &mut out.dep_search_args,
            &mut out.header_and_bridge_args,
        );
        stage1_signal.fire(SwiftStage1Interface {
            swiftmodule_dir: out.swiftmodule_dir.clone(),
            swiftmodule_abi_digest: out.swiftmodule_abi_digest,
            swiftmodule_abi_pruned: out.swiftmodule_abi_pruned,
            generated_header_dir: out.generated_header_dir.clone(),
            recompiled_this_build: false,
        });
        return Ok(Some(out));
    }
    Ok(None)
}

/// Merge diagnostics, assemble `LocalObjStamp`s, atomically commit `state.json`, archive the
/// whole-target CAS entry (chaining after `deferred_bg_cas` when present), re-attach `.wt` if
/// required, and ensure `stage1_signal` fires if not already triggered earlier in the compile.
pub(super) fn finalize_and_commit_swift_compile<F>(
    cctx: &SwiftCompileContext<'_>,
    inputs: PreparedSwiftInputs,
    workdir: PreparedSwiftWorkdir,
    execution: SwiftCompileExecution,
    t_target_miss: Instant,
    stage1_signal: &Stage1Signal<F>,
) -> Result<CompiledSwiftTargetOut>
where
    F: FnOnce(SwiftStage1Interface) + Send,
{
    let spec = cctx.spec;
    let ctx = cctx.ctx;
    let inc_dir = &inputs.inc_dir;
    let is_clean_initial_compile =
        workdir.prev_state.file_hashes.is_empty() && workdir.priors_mtime.is_none();

    let (
        used_frontend_2pass,
        object_rel_paths,
        const_values_rel_paths,
        swiftmodule_abi_digest,
        swiftmodule_abi_pruned,
        final_2pass_env_hex,
        recorded_2pass_obj_keys,
        deferred_bg_cas,
        target_diagnostics,
    ) = match execution {
        SwiftCompileExecution::TwoPass(tp) => {
            let mut d = tp.s1_captured_warns;
            for obj_rel in &tp.object_rel_paths {
                d.extend(read_cached_sidecar_diagnostics(&inc_dir.join(obj_rel)));
            }
            dedup_compiler_diagnostics(&mut d);
            (
                true,
                tp.object_rel_paths,
                tp.const_values_rel_paths,
                tp.swiftmodule_abi_digest,
                tp.swiftmodule_abi_pruned,
                tp.final_2pass_env_hex,
                tp.recorded_2pass_obj_keys,
                tp.deferred_bg_cas,
                d,
            )
        }
        SwiftCompileExecution::SwiftcFallback {
            swiftc_captured_warns,
        } => {
            let mut d = merge_swiftc_fallback_diagnostics(
                swiftc_captured_warns,
                inputs.use_incremental,
                is_clean_initial_compile,
                workdir.all_mm_unchanged,
                &workdir.new_file_hashes,
                &workdir.prev_state,
                ctx.counters,
            );
            dedup_compiler_diagnostics(&mut d);
            (
                false,
                workdir.object_rel_paths,
                workdir.const_values_rel_paths,
                None,
                false,
                None,
                None,
                None,
                d,
            )
        }
    };

    let swift_shadow_rel_paths: Vec<String> = workdir
        .rel_swift_inputs
        .iter()
        .map(|(_, _, s)| s.clone())
        .collect();
    let (frontend_2pass_env_hex, obj_stamps) = build_local_obj_stamps(
        inc_dir,
        used_frontend_2pass,
        final_2pass_env_hex,
        recorded_2pass_obj_keys,
        &object_rel_paths,
        &workdir.rel_swift_inputs,
        &workdir.new_file_hashes,
    );

    let cas_entry = whole_target_cas_entry(
        ctx.cache_dir,
        match (inputs.use_incremental, used_frontend_2pass) {
            (false, _) => "swift-wmo",
            (true, true) => SWIFT_2PASS_BUCKET,
            (true, false) => "swift-inc-local",
        },
        &inputs.whole_key,
    );
    let new_state = SwiftIncState {
        last_key: inputs.whole_key,
        file_hashes: workdir.new_file_hashes,
        dep_hashes: workdir.new_dep_hashes,
        object_rel_paths,
        const_values_rel_paths,
        swift_shadow_rel_paths,
        swiftmodule_rel: workdir.swiftmodule_rel,
        abi_digest: swiftmodule_abi_digest,
        abi_pruned: swiftmodule_abi_pruned,
        objc_header_rel: workdir.objc_header_rel,
        dep_search_args: workdir.dep_search_args,
        header_and_bridge_args: workdir.header_and_bridge_args,
        diagnostics: target_diagnostics,
        frontend_2pass_env_hex,
        obj_stamps,
        variant_id: Some(ctx.variant().id().to_string()),
    };
    write_state_json_atomic(&inputs.state_path, &serde_json::to_string(&new_state)?)?;

    // Remove transient `.wt` symlink before committing `inc_dir` (or skip `.wt` in the background
    // commit when per-file CAS recording was offloaded).
    // Commit clean compilations (`!use_incremental` WMO, two-pass `swift-frontend` builds, or
    // initial clean `swift-inc-local`), never dirty `swiftc -incremental` mutations, and
    // `swift-inc-local` is never pushed to `--remote-cas`.
    let should_commit_cas =
        !inputs.use_incremental || is_clean_initial_compile || used_frontend_2pass;
    let commit_excludes: &'static [&'static str] = if inputs.use_incremental && used_frontend_2pass
    {
        SWIFT_2PASS_COMMIT_EXCLUDES
    } else {
        &[".wt"]
    };
    if inputs.use_incremental && !used_frontend_2pass {
        ctx.counters
            .record_local_only_swift_target(&spec.target.name);
    }
    let target_produced = PublishMeta::measured(t_target_miss.elapsed().as_millis() as u64, 1);
    if let Some(bg_job) = deferred_bg_cas {
        if swift_state_needs_wt_symlink(&new_state) {
            ensure_symlink(spec.source_root, &workdir.wt_link)?;
        } else {
            let _ = fs::remove_file(&workdir.wt_link);
        }
        let bg_inc = inc_dir.clone();
        let bg_cas_entry = cas_entry;
        let bg_excludes = commit_excludes;
        ctx.counters.spawn_bg_cas(move || {
            bg_job();
            if should_commit_cas {
                let _ = atomic_commit_dir_to_cas_excluding(
                    &bg_inc,
                    &bg_cas_entry,
                    bg_excludes,
                    target_produced,
                );
            }
        });
    } else {
        let _ = fs::remove_file(&workdir.wt_link);
        if should_commit_cas {
            let _ = atomic_commit_dir_to_cas_excluding(
                inc_dir,
                &cas_entry,
                commit_excludes,
                target_produced,
            );
        }
        // Re-attach `.wt -> source_root` in the active worktree's `inc_dir` whenever a generated
        // `<Module>-Swift.h` or `header_and_bridge_args` may reference `../.wt/<rel>` so downstream
        // clang compilations and hot-reload resolve relative includes cleanly while keeping the CAS
        // entry itself 100% symlink-free and worktree-relocatable.
        if swift_state_needs_wt_symlink(&new_state) {
            ensure_symlink(spec.source_root, &workdir.wt_link)?;
        }
    }

    let out = outputs_from_swift_state(
        inc_dir,
        &new_state,
        &spec.target.module_name,
        inputs.base_flags,
        inputs.swift_abs_paths,
        spec.underlying_framework_dir,
        spec.dep_framework_dirs,
        true,
    );
    stage1_signal.fire(SwiftStage1Interface {
        swiftmodule_dir: out.swiftmodule_dir.clone(),
        swiftmodule_abi_digest: out.swiftmodule_abi_digest,
        swiftmodule_abi_pruned: out.swiftmodule_abi_pruned,
        generated_header_dir: out.generated_header_dir.clone(),
        recompiled_this_build: true,
    });
    Ok(out)
}

fn merge_swiftc_fallback_diagnostics(
    mut diags: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
    use_incremental: bool,
    is_clean_initial_compile: bool,
    all_mm_unchanged: bool,
    new_file_hashes: &BTreeMap<String, String>,
    prev_state: &SwiftIncState,
    counters: &CasCounters,
) -> Vec<xcloom_core::diagnostics::CompilerDiagnostic> {
    if use_incremental && !is_clean_initial_compile && all_mm_unchanged {
        let unchanged_rels: Vec<&String> = new_file_hashes
            .iter()
            .filter(|(rel, h)| prev_state.file_hashes.get(*rel) == Some(*h))
            .map(|(rel, _)| rel)
            .collect();
        let changed_rels: Vec<&String> = new_file_hashes
            .iter()
            .filter(|(rel, h)| prev_state.file_hashes.get(*rel) != Some(*h))
            .map(|(rel, _)| rel)
            .collect();
        let mut carried = Vec::new();
        for prev_d in &prev_state.diagnostics {
            let is_changed = changed_rels
                .iter()
                .any(|r| diagnostic_matches_source_rel(prev_d, r));
            let is_unchanged = unchanged_rels
                .iter()
                .any(|r| diagnostic_matches_source_rel(prev_d, r));
            if is_unchanged && !is_changed {
                carried.push(prev_d.clone());
            }
        }
        if !carried.is_empty() {
            counters.record_diagnostics(&carried);
            diags.extend(carried);
        }
    }
    diags
}

fn build_local_obj_stamps(
    inc_dir: &Path,
    used_frontend_2pass: bool,
    final_2pass_env_hex: Option<String>,
    recorded_2pass_obj_keys: Option<Vec<(usize, String)>>,
    object_rel_paths: &[String],
    rel_swift_inputs: &[(String, String, String)],
    new_file_hashes: &BTreeMap<String, String>,
) -> (Option<String>, BTreeMap<String, LocalObjStamp>) {
    let mut obj_stamps = BTreeMap::new();
    if !used_frontend_2pass
        || final_2pass_env_hex.is_none()
        || rel_swift_inputs.len() != object_rel_paths.len()
    {
        return (None, obj_stamps);
    }
    let Some(obj_keys) = recorded_2pass_obj_keys else {
        return (None, obj_stamps);
    };
    for (idx, obj_key) in obj_keys {
        if let (Some(obj_rel), Some((src_rel, _, _))) =
            (object_rel_paths.get(idx), rel_swift_inputs.get(idx))
            && let Some(fhash) = new_file_hashes.get(src_rel)
            && let Some(stamp) = LocalStamp::file(&inc_dir.join(obj_rel))
        {
            obj_stamps.insert(
                obj_rel.clone(),
                LocalObjStamp {
                    file_hash: fhash.clone(),
                    obj_key,
                    stamp,
                },
            );
        }
    }
    if obj_stamps.len() == object_rel_paths.len() {
        (final_2pass_env_hex, obj_stamps)
    } else {
        obj_stamps.clear();
        (None, obj_stamps)
    }
}

/// Compute target-level per-file CAS environment key before Stage-1 so cold-build overlap can
/// check whether this exact target environment has ever recorded per-file `.o` entries.
pub(super) fn compute_target_env_key(
    cctx: &SwiftCompileContext<'_>,
    inputs: &PreparedSwiftInputs,
    normalizer: &DepPathNormalizer,
) -> Result<[u8; 32]> {
    let spec = cctx.spec;
    let ctx = cctx.ctx;
    let tc_domain = ctx.tc_domain()?;
    let mut eh = Sha256::new();
    // v4 (v0.10.2): retires per-file `.o` keys (`t1-`, `t2-`, `fp-`) and target snapshots recorded
    // while a compile read stale `.src` shadow copies left by an earlier failed compile; those keys
    // hash the on-disk source, not the shadow the compiler read. Snapshots name their `t1-` object
    // keys directly, so bumping only the per-file tags would still serve the old objects.
    eh.update(b"xcloom-pbx-pf-env-v4\0");
    eh.update(tc_domain);
    if cctx.is_unit_test {
        eh.update(unit_test_key_tag(b"", spec.source_root));
    }
    eh.update(spec.target.module_name.as_bytes());
    eh.update(b"\0");
    eh.update([
        u8::from(cctx.app_ext_api_only),
        u8::from(cctx.enable_testing),
        u8::from(spec.emit_debug_info),
        u8::from(spec.is_debug),
        u8::from(inputs.uses_appintents),
    ]);
    if cctx.llvm_lto.is_enabled() {
        eh.update(b"LTO\0");
        eh.update(cctx.llvm_lto.as_str().as_bytes());
        eh.update(b"\0");
    }
    if let Some(hn) = spec.objc_header_name {
        eh.update(hn.as_bytes());
    }
    eh.update(b"\0");
    for f in normalizer.normalize_flag_argv(&inputs.base_flags) {
        eh.update(f.as_bytes());
        eh.update(b"\0");
    }
    for md in &inputs.macro_digests {
        eh.update(md.as_bytes());
        eh.update(b"\0");
    }
    if let Some(bh) = cctx.effective_bridging_header {
        eh.update(b"BH\0");
        eh.update(normalizer.normalize_search_dir(bh).as_bytes());
        eh.update(b"\0");
    }
    let mut norm_hdr_dirs: Vec<String> = spec
        .effective_header_dirs
        .iter()
        .map(|hd| normalizer.normalize_search_dir(hd))
        .collect();
    norm_hdr_dirs.sort();
    norm_hdr_dirs.dedup();
    for nhd in norm_hdr_dirs {
        eh.update(b"HD\0");
        eh.update(nhd.as_bytes());
        eh.update(b"\0");
    }
    let mut sorted_smods: Vec<&(String, PathBuf, Option<[u8; 32]>)> =
        spec.dep_swiftmodules.iter().collect();
    sorted_smods.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    sorted_smods.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    for (mname, smod_dir, opt_dig) in sorted_smods {
        eh.update(mname.as_bytes());
        eh.update(b"\0");
        if let Some(d) = opt_dig {
            eh.update(d);
        } else {
            hash_swiftmodule_dir(&mut eh, mname, smod_dir);
        }
    }
    let mut mm_digs: Vec<[u8; 32]> = spec
        .dep_modulemaps
        .iter()
        .filter_map(|mm| hash_modulemap_normalized(mm, ctx.stat_cache))
        .collect();
    mm_digs.sort();
    mm_digs.dedup();
    for d in mm_digs {
        eh.update(d);
    }
    if let Some(ud) = inputs.underlying_module_digest {
        eh.update(b"UM\0");
        eh.update(ud);
    }
    if let Some(fd) = inputs.dep_frameworks_digest {
        eh.update(b"FW\0");
        eh.update(fd);
    }
    for xd in &inputs.xcframework_digests {
        eh.update(xd);
    }
    if let Some(cp) = ctx.cocoapods_state_digest {
        eh.update(b"CP\0");
        eh.update(cp);
    }
    Ok(eh.finalize().into())
}

pub(super) fn compute_base_2pass_env_hex(
    cctx: &SwiftCompileContext<'_>,
    workdir: &PreparedSwiftWorkdir,
    target_env_key: &[u8; 32],
) -> String {
    let spec = cctx.spec;
    let ctx = cctx.ctx;
    let mut env2_h = Sha256::new();
    env2_h.update(b"xcloom-2pass-local-env-v2\0");
    env2_h.update(target_env_key);
    for (dk, dv) in &workdir.new_dep_hashes {
        env2_h.update(dk.as_bytes());
        env2_h.update(b"=");
        env2_h.update(dv.as_bytes());
        env2_h.update(b"\0");
    }
    if let Some(bh) = cctx.effective_bridging_header
        && let Ok((len, d)) = ctx.stat_cache.hash_file(bh)
    {
        env2_h.update(b"BH\0");
        env2_h.update(len.to_le_bytes());
        env2_h.update(d);
    }
    env2_h.update(fingerprint_header_dirs_memoized(
        spec.effective_header_dirs,
        spec.source_root,
        ctx.hdr_dir_cache,
        ctx.stat_cache,
    ));
    hex::encode(env2_h.finalize())
}

pub(super) struct PerFilePaths {
    pub(super) obj_rels: Vec<String>,
    pub(super) obj_args: Vec<String>,
    pub(super) obj_abs: Vec<PathBuf>,
    pub(super) const_rels: Vec<String>,
    pub(super) const_args: Vec<String>,
    pub(super) const_abs: Vec<PathBuf>,
    pub(super) d_args: Vec<String>,
    pub(super) d_abs: Vec<PathBuf>,
    pub(super) sd_rels: Vec<String>,
    pub(super) sd_args: Vec<String>,
    pub(super) sd_abs: Vec<PathBuf>,
    pub(super) rels: Vec<String>,
    pub(super) hashes: Vec<String>,
    pub(super) sizes: Vec<u64>,
}

impl PerFilePaths {
    pub(super) fn build(inputs: &PreparedSwiftInputs, workdir: &PreparedSwiftWorkdir) -> Self {
        let n = workdir.rel_swift_inputs.len();
        let inc_dir = &inputs.inc_dir;
        let uses_appintents = inputs.uses_appintents;
        let mut obj_rels = Vec::with_capacity(n);
        let mut obj_args = Vec::with_capacity(n);
        let mut obj_abs = Vec::with_capacity(n);
        let mut const_rels = Vec::with_capacity(if uses_appintents { n } else { 0 });
        let mut const_args = Vec::with_capacity(if uses_appintents { n } else { 0 });
        let mut const_abs = Vec::with_capacity(if uses_appintents { n } else { 0 });
        let mut d_args = Vec::with_capacity(n);
        let mut d_abs = Vec::with_capacity(n);
        let mut sd_rels = Vec::with_capacity(n);
        let mut sd_args = Vec::with_capacity(n);
        let mut sd_abs = Vec::with_capacity(n);
        let mut rels = Vec::with_capacity(n);
        let mut hashes = Vec::with_capacity(n);
        let mut sizes = Vec::with_capacity(n);

        for (idx, (rel, _, _)) in workdir.rel_swift_inputs.iter().enumerate() {
            let abs = &inputs.swift_abs_paths[idx];
            let stem = abs.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
            let h8 = short_rel_path_hash8(rel);
            let obj_rel = format!("objs/{h8}_{stem}.o");
            obj_args.push(format!("../{obj_rel}"));
            obj_abs.push(inc_dir.join(&obj_rel));
            obj_rels.push(obj_rel);
            if uses_appintents {
                let const_rel = format!("consts/{h8}_{stem}.swiftconstvalues");
                const_args.push(format!("../{const_rel}"));
                const_abs.push(inc_dir.join(&const_rel));
                const_rels.push(const_rel);
            }
            let d_rel = format!("deps/{h8}_{stem}.d");
            d_args.push(format!("../{d_rel}"));
            d_abs.push(inc_dir.join(&d_rel));
            let sd_rel = format!("deps/{h8}_{stem}.swiftdeps");
            sd_args.push(format!("../{sd_rel}"));
            sd_abs.push(inc_dir.join(&sd_rel));
            sd_rels.push(sd_rel);
            rels.push(rel.clone());
            hashes.push(
                workdir
                    .new_file_hashes
                    .get(rel)
                    .cloned()
                    .unwrap_or_default(),
            );
            sizes.push(inputs.swift_file_digests[idx].1);
        }

        Self {
            obj_rels,
            obj_args,
            obj_abs,
            const_rels,
            const_args,
            const_abs,
            d_args,
            d_abs,
            sd_rels,
            sd_args,
            sd_abs,
            rels,
            hashes,
            sizes,
        }
    }
}

/// Owned bundle moved into `deferred_bg_cas` for background per-file CAS recording and snapshot
/// persistence after cold-build Stage-2 completes.
pub(super) struct BgPerFileBundle {
    pub(super) target_env_key: [u8; 32],
    pub(super) abi_includes_internals: bool,
    pub(super) uses_appintents: bool,
    pub(super) cache_dir: PathBuf,
    pub(super) global_cache_dir: Option<PathBuf>,
    pub(super) shadow_src_abs: PathBuf,
    pub(super) inc_dir: PathBuf,
    pub(super) swift_abs_paths: Vec<PathBuf>,
    pub(super) objc_header_rel: Option<String>,
    pub(super) objc_hdr_abs: Option<PathBuf>,
    pub(super) pf: PerFilePaths,
    pub(super) keep_deps: BTreeSet<String>,
    pub(super) own_swift_files: BTreeSet<PathBuf>,
    pub(super) tracked_swiftmodule_dirs: BTreeSet<PathBuf>,
    pub(super) normalizer: DepPathNormalizer,
    pub(super) stat_cache: StatHashCache,
    pub(super) producers: Vec<PublishMeta>,
}

pub(super) fn record_all_perfile_metas(
    pf_env: &SwiftPerFileEnv<'_>,
    pf: &PerFilePaths,
    shadow_src_abs: &Path,
    producers: &[PublishMeta],
    parallel: bool,
) -> Vec<Option<SwiftRecordedFileMeta>> {
    let n = pf.rels.len();
    let record_one = |i: usize| {
        let const_abs = pf_env.uses_appintents.then(|| pf.const_abs[i].as_path());
        record_swift_perfile_cas_with_meta(
            pf_env,
            &pf.rels[i],
            &pf.hashes[i],
            &pf.obj_abs[i],
            const_abs,
            &pf.d_abs[i],
            Some(&pf.sd_abs[i]),
            Some(shadow_src_abs),
            producers.get(i).copied().unwrap_or_default(),
        )
        .ok()
        .flatten()
    };
    if parallel {
        (0..n).into_par_iter().map(record_one).collect()
    } else {
        (0..n).map(record_one).collect()
    }
}

pub(super) fn collect_local_obj_keys(
    recorded_metas: &[Option<SwiftRecordedFileMeta>],
    base_2pass_env_hex: &str,
    intra_iface: &[u8; 32],
) -> (Option<Vec<(usize, String)>>, Option<String>) {
    let keys: Vec<(usize, String)> = recorded_metas
        .iter()
        .enumerate()
        .filter_map(|(i, m)| m.as_ref().map(|x| (i, x.t1_full_key.clone())))
        .collect();
    if keys.len() == recorded_metas.len() {
        (
            Some(keys),
            Some(finalize_2pass_local_env_hex(
                base_2pass_env_hex,
                &hex::encode(intra_iface),
            )),
        )
    } else {
        (None, None)
    }
}

pub(super) fn run_bg_perfile_record_bundle(
    bundle: &BgPerFileBundle,
    intra_iface: [u8; 32],
    parsed_abi: Option<&ParsedSwiftAbiDescriptor>,
    supplement_digest: Option<[u8; 32]>,
    save_snapshot_and_stamps: bool,
    bg_final_env: String,
) {
    let bg_env = SwiftPerFileEnv {
        target_env_key: bundle.target_env_key,
        intra_module_iface_digest: intra_iface,
        parsed_abi,
        supplement_digest,
        enable_testing: bundle.abi_includes_internals,
        uses_appintents: bundle.uses_appintents,
        normalizer: &bundle.normalizer,
        own_swift_files: bundle.own_swift_files.clone(),
        tracked_swiftmodule_dirs: bundle.tracked_swiftmodule_dirs.clone(),
        cache_dir: &bundle.cache_dir,
        global_cache_dir: bundle.global_cache_dir.as_deref(),
        stat_cache: &bundle.stat_cache,
        memo: SwiftPerFileMemo::default(),
    };
    bg_env.ensure_storage_dirs();
    let recorded_metas = record_all_perfile_metas(
        &bg_env,
        &bundle.pf,
        &bundle.shadow_src_abs,
        &bundle.producers,
        true,
    );
    if save_snapshot_and_stamps {
        build_and_save_swift_target_snapshot(
            &bundle.cache_dir,
            bundle.global_cache_dir.as_deref(),
            &bundle.target_env_key,
            bundle.uses_appintents,
            bundle.objc_header_rel.as_deref(),
            bundle.objc_hdr_abs.as_deref(),
            &intra_iface,
            &bundle.pf.rels,
            &bundle.pf.hashes,
            &bundle.swift_abs_paths,
            &recorded_metas,
        );
        update_bg_state_obj_stamps(
            &bundle.inc_dir,
            Some(bg_final_env),
            &bundle.pf.obj_rels,
            &bundle.pf.obj_abs,
            &bundle.pf.hashes,
            &recorded_metas,
        );
    }
    mark_perfile_swift_env_seen(
        &bundle.cache_dir,
        bundle.global_cache_dir.as_deref(),
        &bundle.target_env_key,
    );
}
