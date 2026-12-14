//! Two-pass direct `swift-frontend` state machine for Debug `-Onone` targets:
//! two-pass setup & PCH -> fail-closed CST incremental fast-path -> cold-build overlap /
//! background leaf Stage-1 -> warm Stage-2 per-file CAS lookup & snapshot persistence.

use super::{
    abi_pruning_enabled, append_vfsoverlay_args, bridging_pch_enabled,
    build_and_save_swift_target_snapshot, build_swift_frontend_emit_module_args_pure,
    collect_local_obj_keys, collect_own_swift_path_set, collect_tracked_swiftmodule_dirs,
    compute_base_2pass_env_hex, compute_swift_module_abi_digest, compute_target_env_key,
    dedup_compiler_diagnostics, diff_swift_file_cst, ensure_appintents_protocols_file,
    extract_swift_file_cst_summary, finalize_2pass_local_env_hex, fs,
    has_swift_perfile_artifact_key, load_swift_target_snapshot, local_obj_stamp_matches,
    lookup_swift_perfile_cas, mark_perfile_swift_env_seen, parse_direct_compiler_warnings,
    perf_core_jobs, perfile_cas_enabled, perfile_swift_env_seen,
    plan_dynamic_swift_argv_for_prepared, prune_unlisted_rel_files, raw_swiftmodule_digest,
    read_cached_sidecar_diagnostics, record_all_perfile_metas, record_swift_fastpath_artifact,
    remove_swift_target_snapshot, restore_swift_objc_header_cas, restore_swift_perfile_by_key,
    rewrite_import_objc_header_arg, run_bg_perfile_record_bundle, run_direct_tool_ctx_capture,
    run_direct_tool_with_sandbox_capture, run_swift_frontend_lpt_batches,
    save_swift_target_snapshot, try_precompile_bridging_header_pch, verify_swift_ext_deps_ref,
    write_state_json_atomic, BTreeSet, BgPerFileBundle, DepPathNormalizer, Instant, Ordering,
    ParsedSwiftAbiDescriptor, Path, PathBuf, PerFilePaths, PreparedSwiftInputs,
    PreparedSwiftWorkdir, PublishMeta, Stage1Signal, SwiftCompileContext, SwiftEmitModuleArgSpec,
    SwiftFileCstDiff, SwiftFrontendBatchSpec, SwiftIncState, SwiftPerFileEnv, SwiftPerFileMemo,
    SwiftSnapshotVariant, SwiftSourceReader, SwiftStage1Interface, ToolKind, TwoPassSuccess,
};
use anyhow::Result;
use rayon::prelude::*;

struct TwoPassSetup<'a> {
    cctx: &'a SwiftCompileContext<'a>,
    inputs: &'a PreparedSwiftInputs,
    workdir: &'a PreparedSwiftWorkdir,
    sf_bin: &'a Path,
    fe_common: Vec<String>,
    s1_args: Vec<String>,
    target_env_key: [u8; 32],
    base_2pass_env_hex: String,
    abi_includes_internals: bool,
    emit_perfile_deps: bool,
    abi_stage_dir: PathBuf,
    mod_dst: PathBuf,
    objc_hdr_abs: Option<PathBuf>,
}

struct Stage2Runner<'a> {
    setup: &'a TwoPassSetup<'a>,
    tool_label: String,
    pf: &'a PerFilePaths,
    producers: std::sync::Mutex<Vec<PublishMeta>>,
}

impl<'a> Stage2Runner<'a> {
    fn new(setup: &'a TwoPassSetup<'a>, pf: &'a PerFilePaths) -> Self {
        let n = setup.workdir.clean_swift_input_strs.len();
        Self {
            setup,
            tool_label: format!("swift-frontend -c ({})", setup.cctx.spec.target.module_name),
            pf,
            producers: std::sync::Mutex::new(vec![PublishMeta::default(); n]),
        }
    }

    fn run(
        &self,
        miss_indices: &[usize],
        pf_env_opt: Option<&SwiftPerFileEnv<'_>>,
        s1_throttle: Option<(&(std::sync::Mutex<bool>, std::sync::Condvar), usize)>,
    ) -> bool {
        let setup = self.setup;
        let res = run_swift_frontend_lpt_batches(
            &SwiftFrontendBatchSpec {
                sf_bin: setup.sf_bin,
                tool_label: &self.tool_label,
                source_root: setup.cctx.spec.source_root,
                compile_cwd: &setup.workdir.shadow_src_abs,
                all_inputs: &setup.workdir.clean_swift_input_strs,
                miss_indices,
                file_sizes: &self.pf.sizes,
                obj_args: &self.pf.obj_args,
                obj_abs_paths: &self.pf.obj_abs,
                rel_paths: &self.pf.rels,
                file_hashes: &self.pf.hashes,
                d_args: &self.pf.d_args,
                d_abs_paths: &self.pf.d_abs,
                sd_args: &self.pf.sd_args,
                sd_abs_paths: &self.pf.sd_abs,
                appintents_protocols_arg: setup
                    .inputs
                    .uses_appintents
                    .then_some("../appintents-protocols.json"),
                const_args: &self.pf.const_args,
                const_abs_paths: &self.pf.const_abs,
                fe_common_args: &setup.fe_common,
                max_workers: setup.workdir.max_j,
                default_tier: setup.cctx.spec.budget_tier,
                boost_large_singletons: false,
                emit_perfile_deps: setup.emit_perfile_deps,
                pf_env: pf_env_opt,
                count_perfile_misses: setup.emit_perfile_deps,
                s1_throttle,
            },
            setup.cctx.ctx,
        );
        if let Ok(mut all) = self.producers.lock() {
            for (slot, p) in all.iter_mut().zip(res.producers) {
                if p.producer_wall_ms.is_some() {
                    *slot = p;
                }
            }
        }
        res.ok
    }

    fn producer_snapshot(&self) -> Vec<PublishMeta> {
        self.producers.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

/// Attempt two-pass direct `swift-frontend` compilation (Stage-1 `-emit-module` + Stage-2
/// LPT `-c -primary-file` with cross-worktree per-file CAS and CST incremental fast-path).
///
/// Returns `Ok(Some(TwoPassSuccess))` when two-pass completed cleanly, or `Ok(None)` when the
/// caller should fall back cleanly to `swiftc -c`.
pub(super) fn try_compile_swift_two_pass<F>(
    cctx: &SwiftCompileContext<'_>,
    inputs: &PreparedSwiftInputs,
    workdir: &PreparedSwiftWorkdir,
    normalizer: DepPathNormalizer,
    stage1_signal: &Stage1Signal<F>,
) -> Result<Option<TwoPassSuccess>>
where
    F: FnOnce(SwiftStage1Interface) + Send,
{
    let spec = cctx.spec;
    let ctx = cctx.ctx;
    let Some(ref sf_bin) = ctx.tc.swift_frontend_bin else {
        return Ok(None);
    };
    let inc_dir = &inputs.inc_dir;
    let n = workdir.rel_swift_inputs.len();
    if n == 0 {
        return Ok(None);
    }

    if inputs.uses_appintents {
        let protocols_path = inc_dir.join("appintents-protocols.json");
        ensure_appintents_protocols_file(&ctx.tc.toolchain_usr_dir, &protocols_path)?;
    }

    let abi_stage_dir = if spec.emit_module {
        inc_dir.join("swiftmod")
    } else {
        let d = inc_dir.join("abi-stage");
        fs::create_dir_all(&d)?;
        d
    };
    let mod_dst = abi_stage_dir.join(format!("{}.swiftmodule", spec.target.module_name));
    let abi_dst = abi_stage_dir.join(format!("{}.abi.json", spec.target.module_name));

    let mut fe_common = if let Some(ref prep) = workdir.prepared_explicit {
        plan_dynamic_swift_argv_for_prepared(
            ToolKind::SwiftFrontend,
            workdir.base_fe_common.clone(),
            prep,
        )
    } else {
        workdir.base_fe_common.clone()
    };

    // Precompile `-import-objc-header` into a single `.pch` once per target (outside `inc_dir` so
    // CAS entries stay lean and `SwiftIncState` keeps the raw header path) when implicit modules
    // are active and the target has enough files to amortize `-emit-pch` across Stage-1/Stage-2.
    if workdir.prepared_explicit.is_none()
        && cctx.effective_bridging_header.is_some()
        && n >= 4
        && bridging_pch_enabled()
    {
        let pch_path = spec.target_work_dir.join("bridging.pch");
        if let Some(pch) = try_precompile_bridging_header_pch(
            sf_bin,
            &fe_common,
            &pch_path,
            &workdir.shadow_src_abs,
            &spec.target.module_name,
            ctx,
        ) {
            rewrite_import_objc_header_arg(&mut fe_common, &pch);
        }
    }

    // Rule 3: attach `-vfsoverlay <path>` ONLY to the executor invocation (`fe_common`), never
    // into `inputs.base_flags` (which feed BSP / `sourcekit-lsp`) or `target_env_key`.
    append_vfsoverlay_args(&mut fe_common, workdir.vfs_overlay_path.as_deref());

    let abi_includes_internals = cctx.enable_testing || !spec.emit_module;
    let s1_args = build_stage1_args(cctx, workdir, &mod_dst, &abi_dst, &fe_common);
    let objc_hdr_abs = workdir.objc_header_rel.as_ref().map(|r| inc_dir.join(r));
    let pf = PerFilePaths::build(inputs, workdir);
    let emit_perfile_deps = perfile_cas_enabled();
    let target_env_key = compute_target_env_key(cctx, inputs, &normalizer)?;
    let base_2pass_env_hex = compute_base_2pass_env_hex(cctx, workdir, &target_env_key);

    let setup = TwoPassSetup {
        cctx,
        inputs,
        workdir,
        sf_bin,
        fe_common,
        s1_args,
        target_env_key,
        base_2pass_env_hex,
        abi_includes_internals,
        emit_perfile_deps,
        abi_stage_dir,
        mod_dst,
        objc_hdr_abs,
    };

    // Phase 1: Fail-closed CST incremental fast-path for non-exporting Swift targets.
    if !spec.emit_module && emit_perfile_deps && n >= 2 && abi_pruning_enabled() {
        let stage2 = Stage2Runner::new(&setup, &pf);
        if let Some(fast_out) =
            setup.try_cst_incremental_fast_path(&normalizer, &pf, &stage2, stage1_signal)
        {
            return Ok(Some(fast_out));
        }
    }

    // Phase 2: Full two-pass execution (cold bg-leaf overlap, cold overlap, or warm Stage-2).
    let cold_env = !emit_perfile_deps
        || !perfile_swift_env_seen(ctx.cache_dir, ctx.global_cache_dir, &setup.target_env_key);
    let is_leaf_swift = !spec.emit_module && spec.objc_header_name.is_none();
    let bg_leaf_ovl = cold_env && is_leaf_swift && emit_perfile_deps && n >= 8;
    let overlap_cold = n >= 8 && cold_env && !bg_leaf_ovl;

    if bg_leaf_ovl {
        return Ok(setup.run_bg_leaf(pf, normalizer));
    }

    setup.run_standard(pf, normalizer, cold_env, overlap_cold, stage1_signal)
}

fn build_stage1_args(
    cctx: &SwiftCompileContext<'_>,
    workdir: &PreparedSwiftWorkdir,
    mod_dst: &Path,
    abi_dst: &Path,
    fe_common: &[String],
) -> Vec<String> {
    let objc_header_arg = workdir
        .objc_header_rel
        .as_ref()
        .map(|hdr_rel| format!("../{hdr_rel}"));
    let input_args: Vec<String> = workdir
        .rel_swift_inputs
        .iter()
        .map(|(_, clean_in, _)| clean_in.clone())
        .collect();
    build_swift_frontend_emit_module_args_pure(&SwiftEmitModuleArgSpec {
        mod_dst,
        abi_dst: Some(abi_dst),
        objc_header_arg: objc_header_arg.as_deref(),
        // Throwaway `abi-stage` probe only (never imported by downstream targets and never alters
        // Stage-2 `.o` codegen): include `internal` declarations in `ABIRoot` so leaf app targets
        // with `ENABLE_TESTABILITY=NO` still get Tier-1 & Tier-2 `.o` CAS.
        force_enable_testing: !cctx.spec.emit_module && !cctx.enable_testing,
        objc_header_before_skip_bodies: false,
        fe_common,
        input_args: &input_args,
    })
}

fn prune_two_pass_outputs(
    inc_dir: &Path,
    obj_rels: &[String],
    const_rels: &[String],
    sd_rels_to_prune: Option<&[String]>,
    uses_appintents: bool,
) {
    let keep_objs: BTreeSet<String> = obj_rels.iter().cloned().collect();
    prune_unlisted_rel_files(inc_dir, "objs", &keep_objs);
    if let Some(sd_rels) = sd_rels_to_prune {
        let keep_deps: BTreeSet<String> = sd_rels.iter().cloned().collect();
        prune_unlisted_rel_files(inc_dir, "deps", &keep_deps);
    }
    if uses_appintents {
        let keep_consts: BTreeSet<String> = const_rels.iter().cloned().collect();
        prune_unlisted_rel_files(inc_dir, "consts", &keep_consts);
    }
}

impl<'a> TwoPassSetup<'a> {
    fn collect_own_and_tracked_paths(&self) -> (BTreeSet<PathBuf>, BTreeSet<PathBuf>) {
        let mut own_paths: Vec<PathBuf> = self.inputs.swift_abs_paths.clone();
        for eff in &self.inputs.swift_effective_paths {
            if !own_paths.contains(eff) {
                own_paths.push(eff.clone());
            }
        }
        for (_, clean_in, _) in &self.workdir.rel_swift_inputs {
            own_paths.push(self.workdir.shadow_src_abs.join(clean_in));
        }
        let own_swift_files = collect_own_swift_path_set(&own_paths);
        let tracked_swiftmodule_dirs = collect_tracked_swiftmodule_dirs(
            self.cctx
                .spec
                .dep_swiftmodules
                .iter()
                .map(|(_, d, _)| d.clone())
                .chain(self.workdir.staged_inc_deps_dir.clone()),
        );
        (own_swift_files, tracked_swiftmodule_dirs)
    }

    fn build_perfile_env<'b>(
        &'b self,
        intra_iface: [u8; 32],
        parsed_abi: Option<&'b ParsedSwiftAbiDescriptor>,
        supplement_digest: Option<[u8; 32]>,
        normalizer: &'b DepPathNormalizer,
        own_swift_files: BTreeSet<PathBuf>,
        tracked_swiftmodule_dirs: BTreeSet<PathBuf>,
    ) -> SwiftPerFileEnv<'b> {
        SwiftPerFileEnv {
            target_env_key: self.target_env_key,
            intra_module_iface_digest: intra_iface,
            parsed_abi,
            supplement_digest,
            enable_testing: self.abi_includes_internals,
            uses_appintents: self.inputs.uses_appintents,
            normalizer,
            own_swift_files,
            tracked_swiftmodule_dirs,
            cache_dir: self.cctx.ctx.cache_dir,
            global_cache_dir: self.cctx.ctx.global_cache_dir,
            stat_cache: self.cctx.ctx.stat_cache,
            memo: SwiftPerFileMemo::default(),
        }
    }

    fn try_cst_incremental_fast_path<F>(
        &self,
        normalizer: &DepPathNormalizer,
        pf: &PerFilePaths,
        stage2: &Stage2Runner<'_>,
        stage1_signal: &Stage1Signal<F>,
    ) -> Option<TwoPassSuccess>
    where
        F: FnOnce(SwiftStage1Interface) + Send,
    {
        let spec = self.cctx.spec;
        let ctx = self.cctx.ctx;
        let cache_dir = ctx.cache_dir;
        let inc_dir = &self.inputs.inc_dir;
        let uses_appintents = self.inputs.uses_appintents;
        let n = pf.rels.len();

        let mut snap =
            load_swift_target_snapshot(cache_dir, ctx.global_cache_dir, &self.target_env_key)?;
        let same_file_set = snap.uses_appintents == uses_appintents
            && snap.objc_header_rel == self.workdir.objc_header_rel
            && snap.files.len() == n
            && pf.rels.iter().all(|r| snap.files.contains_key(r));
        if !same_file_set {
            return None;
        }

        let changed_indices: Vec<usize> = (0..n)
            .filter(|&i| {
                snap.files
                    .get(&pf.rels[i])
                    .is_none_or(|f| f.content_sha256 != pf.hashes[i])
            })
            .collect();
        let max_fast_changed = (n / 20).max(8);
        if changed_indices.is_empty() || changed_indices.len() > max_fast_changed {
            return None;
        }

        let t_fp = Instant::now();
        let mut all_body_only = true;
        let mut fast_ok = true;
        let mut bail_reason = "";
        let mut batch_added_names: BTreeSet<String> = BTreeSet::new();
        for &ci in &changed_indices {
            let Some(old_entry) = snap.files.get(&pf.rels[ci]) else {
                fast_ok = false;
                bail_reason = "missing-snap-entry";
                break;
            };
            let Some(ref old_cst) = old_entry.cst else {
                fast_ok = false;
                bail_reason = "old-cst-unavailable";
                break;
            };
            let Ok(src_str) = SwiftSourceReader::read_utf8(&self.inputs.swift_effective_paths[ci])
            else {
                fast_ok = false;
                bail_reason = "read-src-failed";
                break;
            };
            let Some(new_cst) = extract_swift_file_cst_summary(&src_str) else {
                fast_ok = false;
                bail_reason = "new-cst-unavailable";
                break;
            };
            match diff_swift_file_cst(old_cst, &new_cst) {
                SwiftFileCstDiff::BodyOnly => {}
                SwiftFileCstDiff::IsolatedAdditive { added_names } => {
                    all_body_only = false;
                    if !snap.swiftdeps_complete || changed_indices.len() > 1 {
                        fast_ok = false;
                        bail_reason = "isolated-additive-precond";
                        break;
                    }
                    let disjoint = added_names.iter().all(|name| {
                        !snap.all_referenced_names.contains(name)
                            && batch_added_names.insert(name.clone())
                    });
                    if !disjoint {
                        fast_ok = false;
                        bail_reason = "added-name-referenced";
                        break;
                    }
                }
                SwiftFileCstDiff::UnsafeOrInterfaceChanged => {
                    fast_ok = false;
                    bail_reason = "cst-interface-changed";
                    break;
                }
            }
        }
        if !fast_ok {
            if crate::direct_profile_enabled() {
                eprintln!(
                    "[direct-profile] swift_target={} cst_fast_path=false reason={} edited={}",
                    spec.target.module_name,
                    bail_reason,
                    changed_indices.len()
                );
            }
            return None;
        }

        let (own_swift_files, tracked_swiftmodule_dirs) = self.collect_own_and_tracked_paths();
        let mut intra_iface = [0u8; 32];
        if let Ok(raw_hex) = hex::decode(&snap.intra_module_iface_digest_hex)
            && raw_hex.len() == 32
        {
            intra_iface.copy_from_slice(&raw_hex);
        }
        let fp_env = self.build_perfile_env(
            intra_iface,
            None,
            None,
            normalizer,
            own_swift_files,
            tracked_swiftmodule_dirs,
        );
        let changed_set: BTreeSet<usize> = changed_indices.iter().copied().collect();
        let unchanged_indices: Vec<usize> = (0..n).filter(|i| !changed_set.contains(i)).collect();

        // Check whether any changed file already matches a cached variant recorded from an earlier
        // CST fast-path compile against the same immutable Stage-1 baseline.
        let mut restore_jobs: Vec<(usize, String)> = Vec::with_capacity(n);
        let mut to_compile_indices: Vec<usize> = Vec::new();
        for &ci in &changed_indices {
            let var_hit = snap
                .files
                .get(&pf.rels[ci])
                .and_then(|se| se.variant_artifacts.get(&pf.hashes[ci]))
                .filter(|var| {
                    verify_swift_ext_deps_ref(&fp_env, &var.ext_deps_ref, &var.ext_deps_digest_hex)
                        && has_swift_perfile_artifact_key(
                            cache_dir,
                            ctx.global_cache_dir,
                            &var.obj_key,
                            uses_appintents,
                        )
                })
                .map(|var| var.obj_key.clone());
            if let Some(vk) = var_hit {
                restore_jobs.push((ci, vk));
            } else {
                to_compile_indices.push(ci);
            }
        }

        // Verify external deps + CAS presence for every unchanged file, plus `<Module>-Swift.h`.
        let hdr_ok = match (&self.workdir.objc_header_rel, &snap.objc_header_cas_key) {
            (None, _) => true,
            (Some(hdr_rel), Some(cas_key)) => restore_swift_objc_header_cas(
                cache_dir,
                ctx.global_cache_dir,
                cas_key,
                &inc_dir.join(hdr_rel),
            ),
            (Some(_), None) => false,
        };
        let unchanged_ready = hdr_ok
            && unchanged_indices.par_iter().all(|&ui| {
                let Some(se) = snap.files.get(&pf.rels[ui]) else {
                    return false;
                };
                verify_swift_ext_deps_ref(&fp_env, &se.ext_deps_ref, &se.ext_deps_digest_hex)
                    && has_swift_perfile_artifact_key(
                        cache_dir,
                        ctx.global_cache_dir,
                        &se.t1_obj_key,
                        uses_appintents,
                    )
            });
        if !unchanged_ready {
            if crate::direct_profile_enabled() {
                eprintln!(
                    "[direct-profile] swift_target={} cst_fast_path=false reason=unchanged-not-ready hdr_ok={}",
                    spec.target.module_name, hdr_ok
                );
            }
            return None;
        }

        for &ui in &unchanged_indices {
            restore_jobs.push((ui, snap.files[&pf.rels[ui]].t1_obj_key.clone()));
        }
        stage1_signal.fire(SwiftStage1Interface {
            swiftmodule_dir: None,
            swiftmodule_abi_digest: None,
            swiftmodule_abi_pruned: false,
            generated_header_dir: self
                .workdir
                .objc_header_rel
                .as_ref()
                .map(|_| inc_dir.join("gen")),
            recompiled_this_build: false,
        });

        let t_restore = Instant::now();
        let cst_env_hex = finalize_2pass_local_env_hex(
            &self.base_2pass_env_hex,
            &snap.intra_module_iface_digest_hex,
        );
        let restored_all = restore_jobs
            .par_iter()
            .try_for_each(|(ri, obj_key)| -> Result<()> {
                let reuse_local = (!uses_appintents || pf.const_abs[*ri].is_file())
                    && local_obj_stamp_matches(
                        &self.workdir.prev_state,
                        Some(&cst_env_hex),
                        &pf.obj_rels[*ri],
                        &pf.obj_abs[*ri],
                        &pf.hashes[*ri],
                        obj_key,
                    );
                if reuse_local {
                    if ctx.global_cache_dir.is_some()
                        && !cache_dir
                            .join("perfile-swift/objs")
                            .join(format!("{obj_key}.o"))
                            .is_file()
                    {
                        ctx.counters
                            .record_global_use("perfile-swift/objs", &format!("{obj_key}.o"));
                    }
                    ctx.counters.perfile_o_hits.fetch_add(1, Ordering::Relaxed);
                    ctx.counters
                        .record_diagnostics(&read_cached_sidecar_diagnostics(&pf.obj_abs[*ri]));
                    return Ok(());
                }
                let const_dst = uses_appintents.then(|| pf.const_abs[*ri].as_path());
                if !restore_swift_perfile_by_key(
                    cache_dir,
                    ctx.global_cache_dir,
                    obj_key,
                    uses_appintents,
                    &pf.obj_abs[*ri],
                    const_dst,
                    ctx.counters,
                )? {
                    anyhow::bail!("missing perfile CAS obj");
                }
                Ok(())
            })
            .is_ok();
        let restore_ms = t_restore.elapsed().as_millis();
        if !restored_all {
            return None;
        }

        let t_comp = Instant::now();
        let s2_ok = if to_compile_indices.is_empty() {
            true
        } else {
            stage2.run(&to_compile_indices, None, None)
        };
        let comp_ms = t_comp.elapsed().as_millis();
        if !s2_ok {
            return None;
        }

        let mut snap_dirty = false;
        let producers = stage2.producer_snapshot();
        let mut cst_obj_keys: Vec<(usize, String)> = restore_jobs;
        for &ci in &to_compile_indices {
            let const_abs = uses_appintents.then(|| pf.const_abs[ci].as_path());
            if let Ok(Some((fk, eref, edig))) = record_swift_fastpath_artifact(
                &fp_env,
                &pf.rels[ci],
                &pf.hashes[ci],
                &pf.obj_abs[ci],
                const_abs,
                &pf.d_abs[ci],
                Some(&self.workdir.shadow_src_abs),
                all_body_only,
                producers.get(ci).copied().unwrap_or_default(),
            ) {
                cst_obj_keys.push((ci, fk.clone()));
                if let Some(se) = snap.files.get_mut(&pf.rels[ci]) {
                    if se.variant_artifacts.len() >= 16
                        && let Some(first_k) = se.variant_artifacts.keys().next().cloned()
                    {
                        se.variant_artifacts.remove(&first_k);
                    }
                    se.variant_artifacts.insert(
                        pf.hashes[ci].clone(),
                        SwiftSnapshotVariant {
                            obj_key: fk,
                            ext_deps_ref: eref,
                            ext_deps_digest_hex: edig,
                        },
                    );
                    snap_dirty = true;
                }
            }
        }
        let (recorded_2pass_obj_keys, final_2pass_env_hex) = if cst_obj_keys.len() == n {
            (Some(cst_obj_keys), Some(cst_env_hex))
        } else {
            (None, None)
        };
        if snap_dirty {
            save_swift_target_snapshot(
                cache_dir,
                ctx.global_cache_dir,
                &self.target_env_key,
                &snap,
            );
        }
        if crate::direct_profile_enabled() {
            eprintln!(
                "[direct-profile] swift_target={} files={} cst_fast_path=true mode={} edited={} compiled={} restore_ms={} compile_ms={} total_ms={}",
                spec.target.module_name,
                n,
                if all_body_only {
                    "body-only"
                } else {
                    "isolated-additive"
                },
                changed_indices.len(),
                to_compile_indices.len(),
                restore_ms,
                comp_ms,
                t_fp.elapsed().as_millis()
            );
        }

        let _ = fs::remove_dir_all(&self.abi_stage_dir);
        prune_two_pass_outputs(inc_dir, &pf.obj_rels, &pf.const_rels, None, uses_appintents);
        Some(TwoPassSuccess {
            object_rel_paths: pf.obj_rels.clone(),
            const_values_rel_paths: pf.const_rels.clone(),
            swiftmodule_abi_digest: None,
            swiftmodule_abi_pruned: false,
            final_2pass_env_hex,
            recorded_2pass_obj_keys,
            s1_captured_warns: Vec::new(),
            deferred_bg_cas: None,
        })
    }

    /// Cold leaf target (`!emit_module && objc_header_name.is_none() && n >= 8`): launch Stage-1
    /// `-emit-module` on a background thread at `t=0` concurrently with Stage-2 `-c`, return
    /// immediately for linking/signing, and join Stage-1 + record CAS inside `deferred_bg_cas`.
    fn run_bg_leaf(
        self,
        pf: PerFilePaths,
        normalizer: DepPathNormalizer,
    ) -> Option<TwoPassSuccess> {
        let spec = self.cctx.spec;
        let ctx = self.cctx.ctx;
        let inc_dir = &self.inputs.inc_dir;
        let n = pf.rels.len();
        let t_fe_start = Instant::now();

        let all_idx: Vec<usize> = (0..n).collect();
        let bg_sf_bin = self.sf_bin.to_path_buf();
        let bg_s1_args = self.s1_args.clone();
        let bg_source_root = spec.source_root.to_path_buf();
        let bg_shadow_src = self.workdir.shadow_src_abs.clone();
        let bg_tc = ctx.tc.clone();
        let bg_sandbox = ctx.sandbox.cloned();
        let bg_mod_name = spec.target.module_name.clone();
        let s1_done_gate =
            std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let s1_gate_bg = std::sync::Arc::clone(&s1_done_gate);
        let s1_handle = std::thread::spawn(move || {
            let s1_diags = match run_direct_tool_with_sandbox_capture(
                &bg_sf_bin,
                &bg_s1_args,
                Some(&bg_shadow_src),
                &bg_tc,
                bg_sandbox.as_ref(),
                &format!("swift-frontend -emit-module ({bg_mod_name})"),
            ) {
                Ok(out) => {
                    parse_direct_compiler_warnings(&out, &bg_source_root, Some(&bg_shadow_src))
                }
                Err(_) => Vec::new(),
            };
            let mut done = s1_gate_bg.0.lock().unwrap();
            *done = true;
            s1_gate_bg.1.notify_all();
            s1_diags
        });

        // Reserve P-core headroom for background `-emit-module` on large leaf apps so `s1_handle`
        // finishes before Stage-2/linking ends and `join_bg_cas()` waits 0 ms.
        let bg_s1_throttle = if n >= 100 {
            let p_cores = perf_core_jobs();
            let cap = if !spec.target_macro_plugins.is_empty() {
                (p_cores / 2).clamp(4, 10)
            } else {
                p_cores.saturating_sub(2).max(1)
            };
            Some((&*s1_done_gate, cap))
        } else {
            None
        };

        let stage2 = Stage2Runner::new(&self, &pf);
        let s2_ok = stage2.run(&all_idx, None, bg_s1_throttle);
        let s1_or_ovl_ms = t_fe_start.elapsed().as_millis() as u64;
        if !s2_ok {
            let _ = s1_handle.join();
            let _ = fs::remove_dir_all(&self.abi_stage_dir);
            return None;
        }

        let bg_producers = stage2.producer_snapshot();
        drop(stage2);
        let (own_swift_files, tracked_swiftmodule_dirs) = self.collect_own_and_tracked_paths();
        let object_rel_paths = pf.obj_rels.clone();
        let const_values_rel_paths = pf.const_rels.clone();
        let keep_deps: BTreeSet<String> = pf.sd_rels.iter().cloned().collect();
        let is_debug_onone = self.cctx.is_debug_onone;
        let bg_mod_name = spec.target.module_name.clone();
        let bg_diags_sink = std::sync::Arc::clone(&ctx.counters.diagnostics);
        let abi_stage_dir = self.abi_stage_dir;
        let mod_dst = self.mod_dst;
        let base_2pass_env_hex = self.base_2pass_env_hex;
        let bundle = BgPerFileBundle {
            target_env_key: self.target_env_key,
            abi_includes_internals: self.abi_includes_internals,
            uses_appintents: self.inputs.uses_appintents,
            cache_dir: ctx.cache_dir.to_path_buf(),
            global_cache_dir: ctx.global_cache_dir.map(Path::to_path_buf),
            shadow_src_abs: self.workdir.shadow_src_abs.clone(),
            inc_dir: inc_dir.clone(),
            swift_abs_paths: self.inputs.swift_effective_paths.clone(),
            objc_header_rel: None,
            objc_hdr_abs: None,
            pf,
            keep_deps,
            own_swift_files,
            tracked_swiftmodule_dirs,
            normalizer,
            stat_cache: ctx.stat_cache.snapshot_in_memory(),
            producers: bg_producers,
        };

        let deferred_bg_cas: Box<dyn FnOnce() + Send> = Box::new(move || {
            let t_bg = Instant::now();
            let bg_s1_diags = s1_handle.join().unwrap_or_default();
            if !bg_s1_diags.is_empty() {
                if let Ok(mut guard) = bg_diags_sink.lock() {
                    guard.extend(bg_s1_diags.iter().cloned());
                }
                let st_path = bundle.inc_dir.join("state.json");
                if let Ok(raw) = fs::read_to_string(&st_path)
                    && let Ok(mut st) = serde_json::from_str::<SwiftIncState>(&raw)
                {
                    st.diagnostics.extend(bg_s1_diags);
                    dedup_compiler_diagnostics(&mut st.diagnostics);
                    if let Ok(updated) = serde_json::to_string(&st) {
                        let _ = write_state_json_atomic(&st_path, &updated);
                    }
                }
            }
            let s1_join_ms = t_bg.elapsed().as_millis();
            if mod_dst.is_file() {
                let (abi_res, parsed_abi, supp) = compute_swift_module_abi_digest(
                    &bg_mod_name,
                    &abi_stage_dir,
                    &bundle.swift_abs_paths,
                    is_debug_onone,
                    bundle.abi_includes_internals,
                    None,
                );
                let intra_iface = if abi_res.is_abi_pruned && bundle.abi_includes_internals {
                    abi_res.digest
                } else {
                    raw_swiftmodule_digest(&bg_mod_name, &abi_stage_dir)
                };
                let bg_final_env =
                    finalize_2pass_local_env_hex(&base_2pass_env_hex, &hex::encode(intra_iface));
                run_bg_perfile_record_bundle(
                    &bundle,
                    intra_iface,
                    parsed_abi.as_ref(),
                    supp,
                    true,
                    bg_final_env,
                );
                if crate::direct_profile_enabled() {
                    eprintln!(
                        "[direct-profile] bg_leaf_ovl target={bg_mod_name} s1_join_ms={s1_join_ms} total_bg_ms={}",
                        t_bg.elapsed().as_millis()
                    );
                }
            }
            let _ = fs::remove_dir_all(&abi_stage_dir);
            prune_unlisted_rel_files(&bundle.inc_dir, "deps", &bundle.keep_deps);
        });

        if crate::direct_profile_enabled() {
            eprintln!(
                "[direct-profile] swift_target={} files={} bg_leaf=true ovl=true bg_cas=true h1_ms=0 s1_or_ovl_ms={} abi_ms=0 post_s1_ms=0",
                spec.target.module_name, n, s1_or_ovl_ms
            );
        }
        prune_two_pass_outputs(
            inc_dir,
            &object_rel_paths,
            &const_values_rel_paths,
            None,
            self.inputs.uses_appintents,
        );
        Some(TwoPassSuccess {
            object_rel_paths,
            const_values_rel_paths,
            swiftmodule_abi_digest: None,
            swiftmodule_abi_pruned: false,
            final_2pass_env_hex: None,
            recorded_2pass_obj_keys: None,
            s1_captured_warns: Vec::new(),
            deferred_bg_cas: Some(deferred_bg_cas),
        })
    }

    fn run_standard<F>(
        self,
        pf: PerFilePaths,
        normalizer: DepPathNormalizer,
        cold_env: bool,
        overlap_cold: bool,
        stage1_signal: &Stage1Signal<F>,
    ) -> Result<Option<TwoPassSuccess>>
    where
        F: FnOnce(SwiftStage1Interface) + Send,
    {
        let spec = self.cctx.spec;
        let ctx = self.cctx.ctx;
        let inc_dir = &self.inputs.inc_dir;
        let n = pf.rels.len();
        let stage2 = Stage2Runner::new(&self, &pf);

        let t_fe_start = Instant::now();
        let mut precomputed_abi = None;
        let mut h1_elapsed_ms: u64 = 0;

        let (s1_res, cold_stage2_ok) = if overlap_cold {
            let all_idx: Vec<usize> = (0..n).collect();
            let mut s1_out: Option<Result<Vec<xcloom_core::diagnostics::CompilerDiagnostic>>> =
                None;
            let mut s2_out = false;
            let mod_name_ref = &spec.target.module_name;
            let abi_stage_ref = &self.abi_stage_dir;
            let swift_abs_ref = &self.inputs.swift_effective_paths;
            let objc_hdr_ref = self.objc_hdr_abs.as_deref();
            let mod_dst_ref = &self.mod_dst;
            let shadow_src_ref = self.workdir.shadow_src_abs.as_path();
            let swiftmod_dir_opt = spec.emit_module.then(|| inc_dir.join("swiftmod"));
            let gen_hdr_dir_opt = self
                .workdir
                .objc_header_rel
                .as_ref()
                .map(|_| inc_dir.join("gen"));
            let throttle_s2_for_s1 =
                (spec.emit_module || spec.objc_header_name.is_some()) && n >= 40;
            let s1_done_gate = (std::sync::Mutex::new(false), std::sync::Condvar::new());
            let s1_cap = (perf_core_jobs() / 2).clamp(3, 6);
            let s1_gate_ref = &s1_done_gate;
            let s1_args_ref = &self.s1_args;
            let sf_bin = self.sf_bin;
            let is_debug_onone = self.cctx.is_debug_onone;
            let abi_includes_internals = self.abi_includes_internals;
            let stage2_ref = &stage2;

            std::thread::scope(|s| {
                let h1 = s.spawn(move || {
                    let t_h1 = Instant::now();
                    let _s1_permit = ctx.budget.map(|b| b.acquire_high(1));
                    let r = run_direct_tool_ctx_capture(
                        sf_bin,
                        s1_args_ref,
                        Some(shadow_src_ref),
                        ctx,
                        &format!("swift-frontend -emit-module ({mod_name_ref})"),
                    )
                    .map(|out| {
                        let d = parse_direct_compiler_warnings(
                            &out,
                            spec.source_root,
                            Some(shadow_src_ref),
                        );
                        ctx.counters.record_diagnostics(&d);
                        d
                    });
                    drop(_s1_permit);
                    let h1_ms = t_h1.elapsed().as_millis() as u64;
                    let mut abi_pack = None;
                    if r.is_ok() && mod_dst_ref.is_file() && objc_hdr_ref.is_none_or(Path::is_file)
                    {
                        let t_abi = Instant::now();
                        let (abi_res, parsed_abi, supp) = compute_swift_module_abi_digest(
                            mod_name_ref,
                            abi_stage_ref,
                            swift_abs_ref,
                            is_debug_onone,
                            abi_includes_internals,
                            objc_hdr_ref,
                        );
                        let abi_ms = t_abi.elapsed().as_millis() as u64;
                        stage1_signal.fire(SwiftStage1Interface {
                            swiftmodule_dir: swiftmod_dir_opt,
                            swiftmodule_abi_digest: spec.emit_module.then_some(abi_res.digest),
                            swiftmodule_abi_pruned: spec.emit_module && abi_res.is_abi_pruned,
                            generated_header_dir: gen_hdr_dir_opt,
                            recompiled_this_build: true,
                        });
                        abi_pack = Some((abi_res, parsed_abi, supp, abi_ms));
                    }
                    {
                        let mut done = s1_gate_ref.0.lock().unwrap();
                        *done = true;
                        s1_gate_ref.1.notify_all();
                    }
                    (r, abi_pack, h1_ms)
                });
                s2_out = stage2_ref.run(
                    &all_idx,
                    None,
                    throttle_s2_for_s1.then_some((s1_gate_ref, s1_cap)),
                );
                let (r, abi_pack, h1_ms) = h1.join().unwrap_or_else(|_| {
                    (
                        Err(anyhow::anyhow!(
                            "swift-frontend -emit-module worker panicked"
                        )),
                        None,
                        0,
                    )
                });
                s1_out = Some(r);
                precomputed_abi = abi_pack;
                h1_elapsed_ms = h1_ms;
            });
            (
                s1_out.unwrap_or_else(|| Err(anyhow::anyhow!("Stage-1 thread produced no output"))),
                Some(s2_out),
            )
        } else {
            let t_h1 = Instant::now();
            let s1_permit = ctx.budget.map(|b| b.acquire_high(1));
            let r = run_direct_tool_ctx_capture(
                self.sf_bin,
                &self.s1_args,
                Some(&self.workdir.shadow_src_abs),
                ctx,
                &format!("swift-frontend -emit-module ({})", spec.target.module_name),
            )
            .map(|out| {
                let d = parse_direct_compiler_warnings(
                    &out,
                    spec.source_root,
                    Some(&self.workdir.shadow_src_abs),
                );
                ctx.counters.record_diagnostics(&d);
                d
            });
            drop(s1_permit);
            h1_elapsed_ms = t_h1.elapsed().as_millis() as u64;
            (r, None)
        };

        let s1_captured_warns = match &s1_res {
            Ok(d) => d.clone(),
            Err(_) => Vec::new(),
        };
        let s1_or_ovl_ms = t_fe_start.elapsed().as_millis() as u64;
        let s1_ok = s1_res.is_ok()
            && self.mod_dst.is_file()
            && self.objc_hdr_abs.as_deref().is_none_or(Path::is_file);
        if !s1_ok {
            if !spec.emit_module {
                let _ = fs::remove_dir_all(&self.abi_stage_dir);
            }
            return Ok(None);
        }

        let (abi_res, parsed_abi, supp, abi_ms) = if let Some(pack) = precomputed_abi {
            pack
        } else {
            let t_abi = Instant::now();
            let (a, p, s) = compute_swift_module_abi_digest(
                &spec.target.module_name,
                &self.abi_stage_dir,
                &self.inputs.swift_effective_paths,
                self.cctx.is_debug_onone,
                self.abi_includes_internals,
                self.objc_hdr_abs.as_deref(),
            );
            let ms = t_abi.elapsed().as_millis() as u64;
            stage1_signal.fire(SwiftStage1Interface {
                swiftmodule_dir: spec.emit_module.then(|| inc_dir.join("swiftmod")),
                swiftmodule_abi_digest: spec.emit_module.then_some(a.digest),
                swiftmodule_abi_pruned: spec.emit_module && a.is_abi_pruned,
                generated_header_dir: self
                    .workdir
                    .objc_header_rel
                    .as_ref()
                    .map(|_| inc_dir.join("gen")),
                recompiled_this_build: true,
            });
            (a, p, s, ms)
        };
        let (swiftmodule_abi_digest, swiftmodule_abi_pruned) = if spec.emit_module {
            (Some(abi_res.digest), abi_res.is_abi_pruned)
        } else {
            (None, false)
        };

        let (own_swift_files, tracked_swiftmodule_dirs) = self.collect_own_and_tracked_paths();
        let intra_iface = if abi_res.is_abi_pruned && self.abi_includes_internals {
            abi_res.digest
        } else {
            raw_swiftmodule_digest(&spec.target.module_name, &self.abi_stage_dir)
        };

        let t_pf_stage2 = Instant::now();
        let effective_cold_stage2_ok = if let Some(ok) = cold_stage2_ok {
            Some(ok)
        } else if cold_env && n >= 8 {
            let all_idx: Vec<usize> = (0..n).collect();
            Some(stage2.run(&all_idx, None, None))
        } else {
            None
        };

        let mut bg_perfile_offloaded = false;
        let mut deferred_bg_cas: Option<Box<dyn FnOnce() + Send>> = None;
        let mut final_2pass_env_hex: Option<String> = None;
        let mut recorded_2pass_obj_keys: Option<Vec<(usize, String)>> = None;
        let object_rel_paths = pf.obj_rels.clone();
        let const_values_rel_paths = pf.const_rels.clone();
        let sd_rels_for_prune = pf.sd_rels.clone();
        let emit_perfile_deps = self.emit_perfile_deps;

        let record_and_snapshot = |pf_env: &SwiftPerFileEnv<'_>,
                                   producers: &[PublishMeta],
                                   save_snapshot: bool|
         -> (Option<Vec<(usize, String)>>, Option<String>) {
            let recorded_metas = record_all_perfile_metas(
                pf_env,
                &pf,
                &self.workdir.shadow_src_abs,
                producers,
                false,
            );
            if save_snapshot {
                build_and_save_swift_target_snapshot(
                    ctx.cache_dir,
                    ctx.global_cache_dir,
                    &self.target_env_key,
                    self.inputs.uses_appintents,
                    self.workdir.objc_header_rel.as_deref(),
                    self.objc_hdr_abs.as_deref(),
                    &intra_iface,
                    &pf.rels,
                    &pf.hashes,
                    &self.inputs.swift_effective_paths,
                    &recorded_metas,
                );
                collect_local_obj_keys(&recorded_metas, &self.base_2pass_env_hex, &intra_iface)
            } else {
                (None, None)
            }
        };

        let stage2_ok = if let Some(ok) = effective_cold_stage2_ok {
            if ok && emit_perfile_deps && n >= 16 {
                let bg_producers = stage2.producer_snapshot();
                let keep_deps: BTreeSet<String> = pf.sd_rels.iter().cloned().collect();
                let bg_final_env = finalize_2pass_local_env_hex(
                    &self.base_2pass_env_hex,
                    &hex::encode(intra_iface),
                );
                let save_snapshot_and_stamps = !spec.emit_module;
                drop(stage2);
                let bundle = BgPerFileBundle {
                    target_env_key: self.target_env_key,
                    abi_includes_internals: self.abi_includes_internals,
                    uses_appintents: self.inputs.uses_appintents,
                    cache_dir: ctx.cache_dir.to_path_buf(),
                    global_cache_dir: ctx.global_cache_dir.map(Path::to_path_buf),
                    shadow_src_abs: self.workdir.shadow_src_abs.clone(),
                    inc_dir: inc_dir.clone(),
                    swift_abs_paths: self.inputs.swift_effective_paths.clone(),
                    objc_header_rel: self.workdir.objc_header_rel.clone(),
                    objc_hdr_abs: self.objc_hdr_abs.clone(),
                    pf,
                    keep_deps,
                    own_swift_files,
                    tracked_swiftmodule_dirs,
                    normalizer,
                    stat_cache: ctx.stat_cache.snapshot_in_memory(),
                    producers: bg_producers,
                };
                deferred_bg_cas = Some(Box::new(move || {
                    run_bg_perfile_record_bundle(
                        &bundle,
                        intra_iface,
                        parsed_abi.as_ref(),
                        supp,
                        save_snapshot_and_stamps,
                        bg_final_env,
                    );
                    prune_unlisted_rel_files(&bundle.inc_dir, "deps", &bundle.keep_deps);
                }));
                bg_perfile_offloaded = true;
            } else if ok && emit_perfile_deps {
                let pf_env = self.build_perfile_env(
                    intra_iface,
                    parsed_abi.as_ref(),
                    supp,
                    &normalizer,
                    own_swift_files,
                    tracked_swiftmodule_dirs,
                );
                pf_env.ensure_storage_dirs();
                let producers = stage2.producer_snapshot();
                (recorded_2pass_obj_keys, final_2pass_env_hex) =
                    record_and_snapshot(&pf_env, &producers, !spec.emit_module);
            }
            ok
        } else {
            let pf_env = self.build_perfile_env(
                intra_iface,
                parsed_abi.as_ref(),
                supp,
                &normalizer,
                own_swift_files,
                tracked_swiftmodule_dirs,
            );
            if emit_perfile_deps {
                pf_env.ensure_storage_dirs();
            }
            let miss_indices: Vec<usize> = if emit_perfile_deps {
                let probe_one = |i: usize| -> Result<Option<usize>> {
                    let const_dst = self
                        .inputs
                        .uses_appintents
                        .then(|| pf.const_abs[i].as_path());
                    let hit = lookup_swift_perfile_cas(
                        &pf_env,
                        &pf.rels[i],
                        &pf.hashes[i],
                        &pf.obj_abs[i],
                        const_dst,
                        ctx.counters,
                    )?;
                    Ok((!hit).then_some(i))
                };
                let raw_misses: Vec<Option<usize>> = if n >= 16 {
                    (0..n)
                        .into_par_iter()
                        .map(probe_one)
                        .collect::<Result<Vec<_>>>()?
                } else {
                    (0..n).map(probe_one).collect::<Result<Vec<_>>>()?
                };
                raw_misses.into_iter().flatten().collect()
            } else {
                (0..n).collect()
            };
            let ok = stage2.run(&miss_indices, Some(&pf_env), None);
            if ok && !spec.emit_module && emit_perfile_deps {
                if miss_indices.len() == n {
                    let producers = stage2.producer_snapshot();
                    (recorded_2pass_obj_keys, final_2pass_env_hex) =
                        record_and_snapshot(&pf_env, &producers, true);
                } else {
                    // Interface-changing fallback invalidated the prior snapshot.
                    remove_swift_target_snapshot(
                        ctx.cache_dir,
                        ctx.global_cache_dir,
                        &self.target_env_key,
                    );
                }
            }
            ok
        };

        if crate::direct_profile_enabled() {
            eprintln!(
                "[direct-profile] swift_target={} files={} bg_leaf=false ovl={} bg_cas={} h1_ms={} s1_or_ovl_ms={} abi_ms={} post_s1_ms={}",
                spec.target.module_name,
                n,
                overlap_cold,
                bg_perfile_offloaded,
                h1_elapsed_ms,
                s1_or_ovl_ms,
                abi_ms,
                t_pf_stage2.elapsed().as_millis()
            );
        }
        if stage2_ok && emit_perfile_deps && !bg_perfile_offloaded {
            mark_perfile_swift_env_seen(ctx.cache_dir, ctx.global_cache_dir, &self.target_env_key);
        }
        if !spec.emit_module {
            let _ = fs::remove_dir_all(&self.abi_stage_dir);
        }
        if !stage2_ok {
            return Ok(None);
        }

        prune_two_pass_outputs(
            inc_dir,
            &object_rel_paths,
            &const_values_rel_paths,
            (!bg_perfile_offloaded).then_some(sd_rels_for_prune.as_slice()),
            self.inputs.uses_appintents,
        );
        Ok(Some(TwoPassSuccess {
            object_rel_paths,
            const_values_rel_paths,
            swiftmodule_abi_digest,
            swiftmodule_abi_pruned,
            final_2pass_env_hex,
            recorded_2pass_obj_keys,
            s1_captured_warns,
            deferred_bg_cas,
        }))
    }
}
