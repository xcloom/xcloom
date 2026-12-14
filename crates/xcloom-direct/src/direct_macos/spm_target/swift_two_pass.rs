//! Two-pass incremental `swift-frontend` compilation and per-file `.o` CAS for SwiftPM targets.

use super::{
    append_vfsoverlay_args, build_swift_frontend_emit_module_args_pure, collect_own_swift_path_set,
    collect_tracked_swiftmodule_dirs, compute_swift_module_abi_digest, display_rel, effective_jobs,
    fingerprint_xcframework_slice, fs, hash_modulemap_normalized, hash_swiftmodule_dir,
    lookup_swift_perfile_cas, mark_perfile_swift_env_seen, parse_direct_compiler_warnings,
    perf_core_jobs, perfile_cas_enabled, perfile_swift_env_seen,
    plan_dynamic_swift_argv_for_prepared, raw_swiftmodule_digest, read_cached_sidecar_diagnostics,
    record_swift_perfile_cas, run_direct_tool_ctx_capture, run_swift_frontend_lpt_batches,
    wait_pcm_ready, write_swift_spm_objc_modulemap, CompiledHostMacroPlugin, Condvar,
    DepPathNormalizer, Instant, Mutex, Ordering, ParsedSwiftAbiDescriptor, PathBuf, PublishMeta,
    ResolvedSpmTarget, ResolvedXcFrameworkSlice, Sha256, SpmBuildTuning, SpmInterfaceInfo,
    SpmSingleTargetSpec, SpmSwiftCompileResult, SpmSwiftStageCtx, SpmTargetProfile, StatHashCache,
    SwiftAbiDigestResult, SwiftEmitModuleArgSpec, SwiftFrontendBatchSpec, SwiftPerFileEnv,
    SwiftPerFileMemo, ToolKind,
};
use anyhow::Result;
use rayon::prelude::*;
use sha2::Digest;

pub(in crate::direct_macos) struct SpmPerFileEnvKeyInputs<'a> {
    pub(in crate::direct_macos) tc_domain: &'a [u8; 32],
    pub(in crate::direct_macos) spec: &'a ResolvedSpmTarget,
    pub(in crate::direct_macos) package_c99: &'a str,
    pub(in crate::direct_macos) is_debug: bool,
    pub(in crate::direct_macos) enable_spm_testing: bool,
    pub(in crate::direct_macos) enable_spm_hot_ready: bool,
    pub(in crate::direct_macos) uses_testing_frameworks: bool,
    pub(in crate::direct_macos) is_executable_with_main_swift: bool,
    pub(in crate::direct_macos) has_resource_bundle: bool,
    pub(in crate::direct_macos) tuning: &'a SpmBuildTuning,
    pub(in crate::direct_macos) hdr_dirs: &'a [PathBuf],
    pub(in crate::direct_macos) swift_xcc_flags: &'a [String],
    pub(in crate::direct_macos) target_macros: &'a [CompiledHostMacroPlugin],
    pub(in crate::direct_macos) target_xcframeworks: &'a [ResolvedXcFrameworkSlice],
    pub(in crate::direct_macos) dep_arts: &'a [SpmInterfaceInfo],
    pub(in crate::direct_macos) cocoapods_state_digest: Option<[u8; 32]>,
    pub(in crate::direct_macos) normalizer: &'a DepPathNormalizer,
    pub(in crate::direct_macos) stat_cache: &'a StatHashCache,
}

/// Compute the cross-worktree target environment key for SwiftPM per-file `.o` CAS entries.
pub(in crate::direct_macos) fn compute_spm_perfile_target_env_key(
    inp: &SpmPerFileEnvKeyInputs<'_>,
) -> Result<[u8; 32]> {
    let mut eh = Sha256::new();
    eh.update(b"xcloom-spm-pf-env-v5\0");
    eh.update(inp.tc_domain);
    eh.update(inp.spec.package_name.as_bytes());
    eh.update(b"\0");
    eh.update(inp.package_c99.as_bytes());
    eh.update(b"\0");
    eh.update(inp.spec.module_name.as_bytes());
    eh.update(b"\0");
    eh.update(inp.spec.swift_language_mode.as_bytes());
    eh.update(b"\0");
    eh.update([
        u8::from(inp.is_debug),
        u8::from(inp.enable_spm_testing),
        u8::from(inp.enable_spm_hot_ready),
        u8::from(inp.uses_testing_frameworks),
        u8::from(inp.is_executable_with_main_swift),
        u8::from(inp.spec.package_access),
        u8::from(inp.has_resource_bundle),
    ]);
    eh.update(inp.tuning.swift_opt_flag.as_bytes());
    eh.update(b"\0");
    if inp.tuning.swift_lto.is_enabled() {
        eh.update(b"LTO\0");
        eh.update(inp.tuning.swift_lto.as_str().as_bytes());
        eh.update(b"\0");
    }
    for f in inp.normalizer.normalize_flag_argv(&inp.spec.swift_flags) {
        eh.update(f.as_bytes());
        eh.update(b"\0");
    }
    eh.update(b"XCC\0");
    for f in inp.normalizer.normalize_flag_argv(inp.swift_xcc_flags) {
        eh.update(f.as_bytes());
        eh.update(b"\0");
    }
    eh.update(b"HDR\0");
    for hd in inp.hdr_dirs {
        let norm_hd = inp.normalizer.normalize_search_dir(hd);
        eh.update(norm_hd.as_bytes());
        eh.update(b"\0");
    }
    for mp in inp.target_macros {
        eh.update(mp.sha256_hex.as_bytes());
        eh.update(b"\0");
    }
    for xcf in inp.target_xcframeworks {
        eh.update(fingerprint_xcframework_slice(xcf, inp.stat_cache)?);
    }
    for da in inp.dep_arts {
        if let Some(d) = da.swiftmodule_digest {
            eh.update(da.module_name.as_bytes());
            eh.update(b"\0");
            eh.update(d);
        } else if let Some(ref sm) = da.swiftmodule_dir {
            hash_swiftmodule_dir(&mut eh, &da.module_name, sm);
        }
        if let Some(ref mm) = da.modulemap_path
            && let Some(d) = hash_modulemap_normalized(mm, inp.stat_cache)
        {
            eh.update(d);
        }
    }
    if let Some(cp) = inp.cocoapods_state_digest {
        eh.update(b"CP\0");
        eh.update(cp);
    }
    Ok(eh.finalize().into())
}

pub(super) fn compile_spm_swift_two_pass<F>(
    stage: SpmSwiftStageCtx<'_>,
    prof: &mut SpmTargetProfile,
    publish_opt: &mut Option<F>,
) -> Result<SpmSwiftCompileResult>
where
    F: FnOnce(SpmInterfaceInfo) + Send,
{
    let SpmSwiftStageCtx {
        req,
        ctx,
        tc_domain,
        budget,
        out_dir,
        mod_stage,
        objc_dir,
        mod_dst,
        abi_dst,
        objc_hdr_dst,
        package_c99,
        enable_spm_testing,
        enable_spm_hot_ready,
        uses_testing_frameworks,
        is_executable_with_main_swift,
        has_resource_bundle,
        has_cxx,
        is_debug_onone,
        hdr_dirs,
        swift_xcc_flags,
        target_macros,
        target_xcframeworks,
        published_macros,
        published_xcframeworks,
        linker_frameworks,
        linker_libraries,
        swift_paths,
        swift_shadow_map,
        vfs_overlay_path,
        common_args,
        base_fe_common_args,
        prepared_explicit,
        appintents_protocols_path: _,
    } = stage;
    let SpmSingleTargetSpec {
        spec,
        dep_arts,
        source_root,
        work_root,
        is_debug,
        tuning,
        is_spm_leaf,
        is_external_pkg,
        priority_boost,
        ..
    } = *req;
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let global_cache_dir = ctx.global_cache_dir;
    let shared_module_cache = ctx.shared_module_cache;
    let pcm_gate = ctx.pcm_gate;
    let stat_cache = ctx.stat_cache;
    let counters = ctx.counters;
    let parse_spm_warns =
        |raw: &str| parse_direct_compiler_warnings(raw, source_root, Some(&spec.package_root));
    let mut obj_files: Vec<PathBuf> = Vec::new();
    let has_swiftmodule;
    let swiftmodule_digest;
    let swiftmodule_abi_pruned;
    let mut swift_objc_modulemap_rel: Option<String> = None;
    let mut target_diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic> = Vec::new();

    let objs_dir = out_dir.join("objs");
    let deps_dir = out_dir.join("deps");
    fs::create_dir_all(&objs_dir)?;
    fs::create_dir_all(&deps_dir)?;
    let mut swift_objs = Vec::with_capacity(swift_paths.len());
    let mut swift_rels = Vec::with_capacity(swift_paths.len());
    let mut swift_d_paths = Vec::with_capacity(swift_paths.len());
    let mut swift_sd_paths = Vec::with_capacity(swift_paths.len());
    for (idx, sp) in swift_paths.iter().enumerate() {
        let stem = sp.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
        let rel = if sp.starts_with(out_dir) || !sp.starts_with(&spec.package_root) {
            format!("__generated/{idx}_{stem}.swift")
        } else {
            display_rel(sp, &spec.package_root)
        };
        let h8 = hex::encode(&Sha256::digest(rel.as_bytes())[..4]);
        swift_objs.push(objs_dir.join(format!("{h8}_{stem}.o")));
        swift_d_paths.push(deps_dir.join(format!("{h8}_{stem}.d")));
        swift_sd_paths.push(deps_dir.join(format!("{h8}_{stem}.swiftdeps")));
        swift_rels.push(rel);
    }

    let mut fe_common_args = if let Some(prep) = prepared_explicit {
        plan_dynamic_swift_argv_for_prepared(
            ToolKind::SwiftFrontend,
            base_fe_common_args.to_vec(),
            prep,
        )
    } else {
        base_fe_common_args.to_vec()
    };
    append_vfsoverlay_args(&mut fe_common_args, vfs_overlay_path);

    let effective_swift_paths: Vec<PathBuf> = swift_paths
        .iter()
        .map(|p| {
            swift_shadow_map
                .get(p)
                .cloned()
                .unwrap_or_else(|| p.clone())
        })
        .collect();

    let normalizer = DepPathNormalizer::new(
        &spec.package_root,
        Some(source_root),
        Some(work_root),
        cache_dir,
        tc,
        shared_module_cache,
    )
    .with_global_cache_dir(global_cache_dir)
    .with_source_packages_dirs(ctx.source_packages_dirs);

    // Compute cross-worktree target environment key for per-file `.o` CAS.
    let target_env_key = compute_spm_perfile_target_env_key(&SpmPerFileEnvKeyInputs {
        tc_domain,
        spec,
        package_c99,
        is_debug,
        enable_spm_testing,
        enable_spm_hot_ready,
        uses_testing_frameworks,
        is_executable_with_main_swift,
        has_resource_bundle,
        tuning,
        hdr_dirs,
        swift_xcc_flags,
        target_macros,
        target_xcframeworks,
        dep_arts,
        cocoapods_state_digest: ctx.cocoapods_state_digest,
        normalizer: &normalizer,
        stat_cache,
    })?;

    type Stage1Meta = (
        bool,
        u64,
        u64,
        SwiftAbiDigestResult,
        Option<ParsedSwiftAbiDescriptor>,
        Option<[u8; 32]>,
        Option<PathBuf>,
        Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
    );
    let run_stage1 = || -> Result<Stage1Meta> {
        let tw = Instant::now();
        let _permit = budget.acquire_high(1);
        let ew_ms = tw.elapsed().as_millis() as u64;
        let te = Instant::now();
        let mut used_fe = false;
        let direct_fe_res = if let Some(ref sf_bin) = tc.swift_frontend_bin {
            let objc_hdr_str = objc_hdr_dst.display().to_string();
            let input_args: Vec<String> = swift_paths
                .iter()
                .map(|sp| sp.display().to_string())
                .collect();
            let mut fe_args = build_swift_frontend_emit_module_args_pure(&SwiftEmitModuleArgSpec {
                mod_dst,
                abi_dst: Some(abi_dst),
                objc_header_arg: Some(&objc_hdr_str),
                force_enable_testing: false,
                objc_header_before_skip_bodies: true,
                fe_common: &fe_common_args,
                input_args: &input_args,
            });
            if req.emit_module_doc_and_source_info {
                let m = &spec.module_name;
                fe_args.extend([
                    "-emit-module-doc-path".to_string(),
                    mod_stage
                        .join(format!("{m}.swiftdoc"))
                        .display()
                        .to_string(),
                    "-emit-module-source-info-path".to_string(),
                    mod_stage
                        .join(format!("{m}.swiftsourceinfo"))
                        .display()
                        .to_string(),
                ]);
            }
            run_direct_tool_ctx_capture(
                sf_bin,
                &fe_args,
                Some(source_root),
                ctx,
                &format!("swift-frontend -emit-module (spm {})", spec.module_name),
            )
        } else {
            Err(anyhow::anyhow!("swift-frontend unavailable"))
        };
        let res = match direct_fe_res {
            Ok(out_txt) if mod_dst.is_file() => {
                used_fe = true;
                Ok(out_txt)
            }
            _ => {
                wait_pcm_ready(pcm_gate);
                let mut emit_args = vec![
                    "-emit-module".to_string(),
                    "-whole-module-optimization".to_string(),
                    "-emit-module-path".to_string(),
                    mod_dst.display().to_string(),
                    "-emit-objc-header".to_string(),
                    "-emit-objc-header-path".to_string(),
                    objc_hdr_dst.display().to_string(),
                    "-Xfrontend".to_string(),
                    "-experimental-skip-non-inlinable-function-bodies-without-types".to_string(),
                ];
                if req.emit_module_doc_and_source_info {
                    let m = &spec.module_name;
                    emit_args.extend([
                        "-Xfrontend".to_string(),
                        "-emit-module-doc-path".to_string(),
                        "-Xfrontend".to_string(),
                        mod_stage
                            .join(format!("{m}.swiftdoc"))
                            .display()
                            .to_string(),
                        "-Xfrontend".to_string(),
                        "-emit-module-source-info-path".to_string(),
                        "-Xfrontend".to_string(),
                        mod_stage
                            .join(format!("{m}.swiftsourceinfo"))
                            .display()
                            .to_string(),
                        "-Xfrontend".to_string(),
                        "-emit-abi-descriptor-path".to_string(),
                        "-Xfrontend".to_string(),
                        abi_dst.display().to_string(),
                    ]);
                }
                if is_debug {
                    emit_args.push("-Xfrontend".into());
                    emit_args.push("-dwarf-version=5".into());
                }
                emit_args.extend(common_args.iter().cloned());
                append_vfsoverlay_args(&mut emit_args, vfs_overlay_path);
                for sp in swift_paths {
                    emit_args.push(sp.display().to_string());
                }
                let r = run_direct_tool_ctx_capture(
                    &tc.swiftc_bin,
                    &emit_args,
                    Some(source_root),
                    ctx,
                    &format!("swiftc -emit-module (spm {})", spec.module_name),
                );
                if r.is_err() {
                    let mut retry_args = Vec::with_capacity(emit_args.len());
                    let mut i = 0usize;
                    while i < emit_args.len() {
                        if emit_args[i] == "-Xfrontend"
                                && emit_args.get(i + 1).map(String::as_str)
                                    == Some("-experimental-skip-non-inlinable-function-bodies-without-types")
                            {
                                i += 2;
                                continue;
                            }
                        retry_args.push(emit_args[i].clone());
                        i += 1;
                    }
                    run_direct_tool_ctx_capture(
                        &tc.swiftc_bin,
                        &retry_args,
                        Some(source_root),
                        ctx,
                        &format!("swiftc -emit-module (spm {})", spec.module_name),
                    )
                } else {
                    r
                }
            }
        };
        let em_ms = te.elapsed().as_millis() as u64;
        let s1_out_txt = res?;
        let s1_diags = parse_spm_warns(&s1_out_txt);
        counters.record_diagnostics(&s1_diags);
        let swift_objc_mm =
            write_swift_spm_objc_modulemap(&spec.module_name, &objc_dir, objc_hdr_dst)?;
        let (abi_res, parsed_abi, supp) = compute_swift_module_abi_digest(
            &spec.module_name,
            &mod_stage,
            &effective_swift_paths,
            is_debug_onone,
            enable_spm_testing,
            objc_hdr_dst.is_file().then_some(objc_hdr_dst),
        );
        Ok((
            used_fe,
            ew_ms,
            em_ms,
            abi_res,
            parsed_abi,
            supp,
            swift_objc_mm,
            s1_diags,
        ))
    };

    let run_stage2_lpt = |pf_env: Option<&SwiftPerFileEnv<'_>>,
                          probe_existing_cas: bool,
                          s1_throttle: Option<(&(Mutex<bool>, Condvar), usize)>|
     -> Result<(
        u64,
        u64,
        usize,
        &'static str,
        Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
    )> {
        let tcg = Instant::now();
        let n = swift_paths.len();
        let file_hashes: Vec<String> = effective_swift_paths
            .iter()
            .map(|p| -> Result<String> {
                let (_, d) = stat_cache.hash_file(p)?;
                Ok(hex::encode(d))
            })
            .collect::<Result<Vec<_>>>()?;

        let mut miss_indices: Vec<usize> = Vec::with_capacity(n);
        if let Some(env) = pf_env.filter(|_| probe_existing_cas) {
            let probe_one = |i: usize| -> Result<Option<usize>> {
                let hit = lookup_swift_perfile_cas(
                    env,
                    &swift_rels[i],
                    &file_hashes[i],
                    &swift_objs[i],
                    None,
                    counters,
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
            miss_indices.extend(raw_misses.into_iter().flatten());
        } else {
            miss_indices.extend(0..n);
        }

        if miss_indices.is_empty() {
            return Ok((
                0,
                tcg.elapsed().as_millis() as u64,
                0,
                "perfile-hit",
                Vec::new(),
            ));
        }

        let tier: usize = if priority_boost {
            0
        } else if n >= 150 && is_spm_leaf {
            1
        } else {
            2
        };
        let file_sizes_by_idx: Vec<u64> = effective_swift_paths
            .iter()
            .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
            .collect();

        if let Some(ref sf_bin) = tc.swift_frontend_bin {
            let all_strs: Vec<String> = swift_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            let obj_args: Vec<String> =
                swift_objs.iter().map(|p| p.display().to_string()).collect();
            let d_args: Vec<String> = swift_d_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            let sd_args: Vec<String> = swift_sd_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            let label = format!("swift-frontend -c (spm {})", spec.module_name);
            let res = run_swift_frontend_lpt_batches(
                &SwiftFrontendBatchSpec {
                    sf_bin,
                    tool_label: &label,
                    source_root,
                    compile_cwd: source_root,
                    all_inputs: &all_strs,
                    miss_indices: &miss_indices,
                    file_sizes: &file_sizes_by_idx,
                    obj_args: &obj_args,
                    obj_abs_paths: &swift_objs,
                    rel_paths: &swift_rels,
                    file_hashes: &file_hashes,
                    d_args: &d_args,
                    d_abs_paths: &swift_d_paths,
                    sd_args: &sd_args,
                    sd_abs_paths: &swift_sd_paths,
                    appintents_protocols_arg: None,
                    const_args: &[],
                    const_abs_paths: &[],
                    fe_common_args: &fe_common_args,
                    max_workers: perf_core_jobs(),
                    default_tier: tier,
                    boost_large_singletons: true,
                    emit_perfile_deps: perfile_cas_enabled(),
                    pf_env,
                    count_perfile_misses: pf_env.is_some(),
                    s1_throttle,
                },
                ctx,
            );
            if res.ok {
                let cg_ms = tcg.elapsed().as_millis() as u64;
                let mode_lbl = if miss_indices.len() < n {
                    "pf-lpt-fe"
                } else {
                    "lpt-fe"
                };
                return Ok((
                    res.avg_wait_ms,
                    cg_ms,
                    res.worker_n,
                    mode_lbl,
                    res.diagnostics,
                ));
            }
        } else if pf_env.is_some() {
            counters
                .perfile_o_misses
                .fetch_add(miss_indices.len(), Ordering::Relaxed);
        }

        // Fallback: `swiftc -c -enable-batch-mode -driver-batch-size-limit 4`
        let mut ofm = serde_json::Map::new();
        for (sp, obj_p) in swift_paths.iter().zip(swift_objs.iter()) {
            let mut entry = serde_json::Map::new();
            entry.insert(
                "object".into(),
                serde_json::Value::String(obj_p.display().to_string()),
            );
            if tuning.swift_lto.is_enabled() {
                entry.insert(
                    "llvm-bc".into(),
                    serde_json::Value::String(obj_p.display().to_string()),
                );
            }
            ofm.insert(sp.display().to_string(), serde_json::Value::Object(entry));
        }
        let ofm_path = out_dir.join("ofm.json");
        fs::write(
            &ofm_path,
            serde_json::to_string(&serde_json::Value::Object(ofm))?,
        )?;
        let total_cores = effective_jobs();
        let (min_slots, max_slots) = if n >= 60 {
            ((total_cores / 3).clamp(6, 16), total_cores)
        } else if n >= 15 {
            (4usize.min(total_cores), (total_cores / 2).clamp(6, 20))
        } else {
            (2usize.min(total_cores), 6usize.min(total_cores))
        };
        let tw2 = Instant::now();
        let permit = if n >= 15 {
            budget.acquire_medium_up_to(min_slots, max_slots)
        } else {
            budget.acquire_low_up_to(min_slots, max_slots)
        };
        let wait_ms = tw2.elapsed().as_millis() as u64;
        let slots_taken = permit.slots;
        let mut comp_args = vec![
            "-c".to_string(),
            "-enable-batch-mode".to_string(),
            "-driver-batch-size-limit".to_string(),
            "4".to_string(),
            "-j".to_string(),
            permit.slots.to_string(),
            "-output-file-map".to_string(),
            ofm_path.display().to_string(),
        ];
        if is_debug {
            comp_args.push("-Xfrontend".into());
            comp_args.push("-dwarf-version=5".into());
        }
        comp_args.extend(common_args.iter().cloned());
        append_vfsoverlay_args(&mut comp_args, vfs_overlay_path);
        if let Some(isp) = ctx.index_store_path
            && !comp_args.iter().any(|a| a == "-index-store-path")
        {
            comp_args.push("-index-store-path".into());
            comp_args.push(isp.display().to_string());
        }
        for sp in swift_paths {
            comp_args.push(sp.display().to_string());
        }
        let comp_res = run_direct_tool_ctx_capture(
            &tc.swiftc_bin,
            &comp_args,
            Some(source_root),
            ctx,
            &format!("swiftc -c (spm {})", spec.module_name),
        );
        drop(permit);
        let comp_out = comp_res?;
        let fb_diags = parse_spm_warns(&comp_out);
        counters.record_diagnostics(&fb_diags);
        Ok((
            wait_ms,
            tcg.elapsed().as_millis() as u64,
            slots_taken,
            "drv-fb",
            fb_diags,
        ))
    };

    let pf_global_dir = if is_external_pkg {
        global_cache_dir
    } else {
        None
    };
    let has_warm_perfile =
        perfile_cas_enabled() && perfile_swift_env_seen(cache_dir, pf_global_dir, &target_env_key);
    let mut own_paths: Vec<PathBuf> =
        Vec::with_capacity(swift_paths.len() + swift_shadow_map.len());
    own_paths.extend(swift_paths.iter().cloned());
    own_paths.extend(swift_shadow_map.values().cloned());
    let own_swift_set = collect_own_swift_path_set(&own_paths);
    let tracked_smod_dirs = collect_tracked_swiftmodule_dirs(
        dep_arts.iter().filter_map(|da| da.swiftmodule_dir.clone()),
    );

    let make_iface_info =
        |abi_digest: [u8; 32], abi_pruned: bool, swift_objc_mm: Option<PathBuf>| SpmInterfaceInfo {
            module_name: spec.module_name.clone(),
            swiftmodule_dir: Some(mod_stage.clone()),
            swiftmodule_digest: Some(abi_digest),
            abi_pruned,
            recompiled_this_build: true,
            public_headers_dir: spec.public_headers_dir.clone(),
            modulemap_path: swift_objc_mm,
            macro_plugins: published_macros.to_vec(),
            xcframeworks: published_xcframeworks.to_vec(),
            linker_frameworks: linker_frameworks.to_vec(),
            linker_libraries: linker_libraries.to_vec(),
            has_cxx,
            compile_framework_dir: None,
        };
    let make_pf_env =
        |abi_digest: [u8; 32], abi_pruned: bool, parsed_abi, supp: Option<[u8; 32]>| {
            let intra_iface = if abi_pruned && enable_spm_testing {
                abi_digest
            } else {
                raw_swiftmodule_digest(&spec.module_name, &mod_stage)
            };
            SwiftPerFileEnv {
                target_env_key,
                intra_module_iface_digest: intra_iface,
                parsed_abi,
                supplement_digest: supp,
                enable_testing: enable_spm_testing,
                uses_appintents: false,
                normalizer: &normalizer,
                own_swift_files: own_swift_set.clone(),
                tracked_swiftmodule_dirs: tracked_smod_dirs.clone(),
                cache_dir,
                global_cache_dir: pf_global_dir,
                stat_cache,
                memo: SwiftPerFileMemo::default(),
            }
        };

    // Cold local SwiftPM targets (`>= 24` files): overlap Tier-0 `-emit-module` with
    // LPT Stage-2 `-c` so `.swiftmodule` publishes immediately to unlock downstream
    // targets while Stage-2 makes concurrent progress (throttled on large non-leaf
    // targets so Stage-1 never starves for P-cores).
    if swift_paths.len() >= 24 && !has_warm_perfile {
        type Stage2Out = (
            u64,
            u64,
            usize,
            &'static str,
            Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
        );
        let mut s1_res: Option<Result<Stage1Meta>> = None;
        let mut s2_res: Option<Result<Stage2Out>> = None;
        let pub_slot = Mutex::new(publish_opt.take());
        let s1_done_gate = (Mutex::new(false), Condvar::new());
        let throttle_s2 = !is_spm_leaf && swift_paths.len() >= 40;
        let s1_cap = (perf_core_jobs() / 2).clamp(4, 8);
        std::thread::scope(|s| {
            let h1 = s.spawn(|| {
                let r = run_stage1();
                if let Ok((_, _, _, abi_res, _, _, swift_objc_mm, _)) = &r
                    && let Some(f) = pub_slot.lock().unwrap().take()
                {
                    f(make_iface_info(
                        abi_res.digest,
                        abi_res.is_abi_pruned,
                        swift_objc_mm.clone(),
                    ));
                }
                {
                    let mut done = s1_done_gate.0.lock().unwrap();
                    *done = true;
                    s1_done_gate.1.notify_all();
                }
                r
            });
            s2_res = Some(run_stage2_lpt(
                None,
                false,
                throttle_s2.then_some((&s1_done_gate, s1_cap)),
            ));
            s1_res = Some(h1.join().unwrap());
        });
        let (_used_fe, ew_ms, em_ms, abi_res, parsed_abi, supp, swift_objc_mm, s1_diags) =
            s1_res.unwrap()?;
        if swift_objc_mm.is_some() {
            swift_objc_modulemap_rel = Some("objc/module.modulemap".to_string());
        }
        let (cgw_ms, cg_ms, slots_used, cg_mode, s2_diags) = s2_res.unwrap()?;
        target_diagnostics.extend(s1_diags);
        target_diagnostics.extend(s2_diags);
        for obj in &swift_objs {
            target_diagnostics.extend(read_cached_sidecar_diagnostics(obj));
        }
        if perfile_cas_enabled() {
            let pf_env = make_pf_env(
                abi_res.digest,
                abi_res.is_abi_pruned,
                parsed_abi.as_ref(),
                supp,
            );
            pf_env.ensure_storage_dirs();
            let record_one = |i: usize| {
                if let Ok((_, d)) = stat_cache.hash_file(&effective_swift_paths[i]) {
                    let fhex = hex::encode(d);
                    let _ = record_swift_perfile_cas(
                        &pf_env,
                        &swift_rels[i],
                        &fhex,
                        &swift_objs[i],
                        None,
                        &swift_d_paths[i],
                        Some(&swift_sd_paths[i]),
                        Some(source_root),
                        PublishMeta::default(),
                    );
                }
            };
            if swift_paths.len() >= 16 {
                (0..swift_paths.len()).into_par_iter().for_each(record_one);
            } else {
                (0..swift_paths.len()).for_each(record_one);
            }
            mark_perfile_swift_env_seen(cache_dir, pf_global_dir, &target_env_key);
        }
        prof.emit_wait_ms = ew_ms;
        prof.emit_ms = em_ms;
        prof.codegen_wait_ms = cgw_ms;
        prof.codegen_ms = cg_ms;
        prof.slots = slots_used;
        prof.mode = if cg_mode == "lpt-fe" {
            "ovl-lpt-fe"
        } else {
            "ovl-drv"
        };
        has_swiftmodule = true;
        swiftmodule_digest = Some(abi_res.digest);
        swiftmodule_abi_pruned = abi_res.is_abi_pruned;
        obj_files.extend(swift_objs);
    } else {
        let (used_fe, ew_ms, em_ms, abi_res, parsed_abi, supp, swift_objc_mm, s1_diags) =
            run_stage1()?;
        target_diagnostics.extend(s1_diags);
        if swift_objc_mm.is_some() {
            swift_objc_modulemap_rel = Some("objc/module.modulemap".to_string());
        }
        prof.emit_wait_ms = ew_ms;
        prof.emit_ms = em_ms;
        has_swiftmodule = true;
        swiftmodule_digest = Some(abi_res.digest);
        swiftmodule_abi_pruned = abi_res.is_abi_pruned;
        if let Some(f) = publish_opt.take() {
            f(make_iface_info(
                abi_res.digest,
                abi_res.is_abi_pruned,
                swift_objc_mm,
            ));
        }
        let pf_env = perfile_cas_enabled().then(|| {
            make_pf_env(
                abi_res.digest,
                abi_res.is_abi_pruned,
                parsed_abi.as_ref(),
                supp,
            )
        });
        if let Some(ref env) = pf_env {
            env.ensure_storage_dirs();
        }
        let (cgw_ms, cg_ms, slots_used, cg_mode, s2_diags) =
            run_stage2_lpt(pf_env.as_ref(), has_warm_perfile, None)?;
        target_diagnostics.extend(s2_diags);
        for obj in &swift_objs {
            target_diagnostics.extend(read_cached_sidecar_diagnostics(obj));
        }
        if pf_env.is_some() {
            mark_perfile_swift_env_seen(cache_dir, pf_global_dir, &target_env_key);
        }
        prof.codegen_wait_ms = cgw_ms;
        prof.codegen_ms = cg_ms;
        prof.slots = slots_used;
        prof.mode = if used_fe && cg_mode == "lpt-fe" {
            "2pass-lpt-fe"
        } else {
            cg_mode
        };
        obj_files.extend(swift_objs);
    }
    let _ = fs::remove_dir_all(&deps_dir);

    Ok(SpmSwiftCompileResult {
        obj_files,
        const_values_files: Vec::new(),
        compiled_swift_sources: Vec::new(),
        has_swiftmodule,
        swiftmodule_digest,
        swiftmodule_abi_pruned,
        swift_objc_modulemap_rel,
        diagnostics: target_diagnostics,
    })
}
