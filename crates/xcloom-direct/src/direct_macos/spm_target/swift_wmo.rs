//! SwiftPM Swift response-file, arg preparation, and WMO/single-frontend compilation helpers.

use super::{
    append_vfsoverlay_args, build_spm_swift_common_args_pure,
    build_swift_frontend_emit_module_args_pure, compute_swift_module_abi_digest,
    emit_stable_vfsoverlay, explicit_modules_enabled, fs, hash_swiftmodule_dir,
    lower_swiftc_to_frontend_common, parse_direct_compiler_warnings, perf_core_jobs,
    plan_dynamic_swift_argv_for_prepared, prepare_explicit_modules,
    record_explicit_module_fallback, render_swift6_sendable_bundle_module_accessor,
    run_direct_tool_ctx_capture, run_swift_frontend_lpt_batches, spm_resource_bundle_stem,
    swiftc_load_plugin_executable_args, testing_swift_flags, wait_pcm_ready,
    write_swift_spm_objc_modulemap, BTreeMap, CompiledHostMacroPlugin, Condvar, DirectBuildCtx,
    ExplicitModulesRequest, Instant, Mutex, Path, PathBuf, PbxSourceFile, PreparedExplicitModules,
    ResolvedTargetSwiftSources, ResolvedXcFrameworkSlice, Sha256, SourceLanguage,
    SpmDepSearchInput, SpmInterfaceInfo, SpmSingleTargetSpec, SpmSwiftCommonFlagsSpec,
    SpmSwiftCompileResult, SpmSwiftStageCtx, SpmTargetProfile, SwiftEmitModuleArgSpec,
    SwiftFrontendBatchResult, SwiftFrontendBatchSpec, ToolKind, VfsOverlayMapping,
};
use anyhow::Result;
use sha2::Digest;

pub(super) fn single_fe_wmo_enabled() -> bool {
    !std::env::var("XCLOOM_DIRECT_SINGLE_FE_WMO")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off"
            )
        })
}

pub(in crate::direct_macos) fn write_swift_rsp_file(path: &Path, args: &[String]) -> Result<()> {
    let mut buf = String::with_capacity(args.len() * 48);
    for a in args {
        if a.bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'"' || b == b'\\' || b == b'\'')
        {
            buf.push('"');
            for ch in a.chars() {
                if ch == '"' || ch == '\\' {
                    buf.push('\\');
                }
                buf.push(ch);
            }
            buf.push('"');
        } else {
            buf.push_str(a);
        }
        buf.push('\n');
    }
    fs::write(path, buf)?;
    Ok(())
}

pub(super) struct SpmSwiftTargetInputs<'a> {
    pub(super) req: &'a SpmSingleTargetSpec<'a>,
    pub(super) ctx: &'a DirectBuildCtx<'a>,
    pub(super) out_dir: &'a Path,
    pub(super) safe_dir_name: &'a str,
    pub(super) package_c99: &'a str,
    pub(super) enable_spm_testing: bool,
    pub(super) enable_spm_hot_ready: bool,
    pub(super) uses_testing_frameworks: bool,
    pub(super) is_executable_with_main_swift: bool,
    pub(super) use_single_fe_wmo: bool,
    pub(super) has_resource_bundle: bool,
    pub(super) swift_xcc_flags: &'a [String],
    pub(super) target_macros: &'a [CompiledHostMacroPlugin],
    pub(super) target_xcframeworks: &'a [ResolvedXcFrameworkSlice],
    pub(super) hdr_dirs: &'a [PathBuf],
    pub(super) sorted_sources: &'a [(String, &'a PbxSourceFile)],
    pub(super) plugin_generated_swift: &'a [PathBuf],
    pub(super) local_swift_resolved: Option<&'a ResolvedTargetSwiftSources>,
    pub(super) swift_shadow_map: &'a BTreeMap<PathBuf, PathBuf>,
}

pub(super) struct SpmSwiftPrepared {
    pub(super) mod_stage: PathBuf,
    pub(super) objc_dir: PathBuf,
    pub(super) mod_dst: PathBuf,
    pub(super) abi_dst: PathBuf,
    pub(super) objc_hdr_dst: PathBuf,
    pub(super) is_debug_onone: bool,
    pub(super) use_frontend_2pass: bool,
    pub(super) swift_paths: Vec<PathBuf>,
    pub(super) vfs_overlay_path: Option<PathBuf>,
    pub(super) common_args: Vec<String>,
    pub(super) base_fe_common_args: Vec<String>,
    pub(super) prepared_explicit: Option<PreparedExplicitModules>,
}

pub(super) fn prepare_spm_swift_stage(
    inputs: &SpmSwiftTargetInputs<'_>,
    prof: &mut SpmTargetProfile,
) -> Result<Option<SpmSwiftPrepared>> {
    let SpmSwiftTargetInputs {
        req,
        ctx,
        out_dir,
        safe_dir_name,
        package_c99,
        enable_spm_testing,
        enable_spm_hot_ready,
        uses_testing_frameworks,
        is_executable_with_main_swift,
        use_single_fe_wmo,
        has_resource_bundle,
        swift_xcc_flags,
        target_macros,
        target_xcframeworks,
        hdr_dirs,
        sorted_sources,
        plugin_generated_swift,
        local_swift_resolved,
        swift_shadow_map,
    } = *inputs;
    let SpmSingleTargetSpec {
        spec,
        dep_arts,
        source_root,
        work_root,
        triple,
        is_debug,
        tuning,
        host_plugin_flags,
        ..
    } = *req;
    let tc = ctx.tc;
    let shared_module_cache = ctx.shared_module_cache;
    let pcm_gate = ctx.pcm_gate;
    let counters = ctx.counters;

    let mut swift_paths: Vec<PathBuf> = sorted_sources
        .iter()
        .filter(|(_, s)| s.language == SourceLanguage::Swift)
        .map(|(_, s)| s.path.clone())
        .collect();
    swift_paths.extend(plugin_generated_swift.iter().cloned());

    if has_resource_bundle && !swift_paths.is_empty() {
        let accessor = out_dir.join("resource_bundle_accessor.swift");
        let bname = spm_resource_bundle_stem(spec);
        fs::write(
            &accessor,
            render_swift6_sendable_bundle_module_accessor(&bname),
        )?;
        swift_paths.push(accessor);
    }

    prof.swift_files = swift_paths.len();
    if swift_paths.is_empty() {
        prof.mode = "c-only";
        return Ok(None);
    }

    let mod_stage = out_dir.join("swiftmod");
    fs::create_dir_all(&mod_stage)?;
    let objc_dir = out_dir.join("objc");
    fs::create_dir_all(&objc_dir)?;
    let mod_dst = mod_stage.join(format!("{}.swiftmodule", spec.module_name));
    let abi_dst = mod_stage.join(format!("{}.abi.json", spec.module_name));
    let objc_hdr_dst = objc_dir.join(format!("{}-Swift.h", spec.module_name));
    let is_debug_onone = is_debug && tuning.swift_opt_flag == "-Onone";

    let xcf_swiftc_flags: Vec<String> = target_xcframeworks
        .iter()
        .flat_map(|xcf| xcf.compiler_flags_swiftc())
        .collect();
    let macro_plugin_flags = swiftc_load_plugin_executable_args(target_macros);
    let testing_flags = if uses_testing_frameworks {
        testing_swift_flags(tc)
    } else {
        Vec::new()
    };
    let dep_search_entries: Vec<SpmDepSearchInput<'_>> = dep_arts
        .iter()
        .map(|da| SpmDepSearchInput {
            swiftmodule_dir: da.swiftmodule_dir.as_deref(),
            modulemap_path: da.modulemap_path.as_deref(),
        })
        .collect();
    let common_args = build_spm_swift_common_args_pure(&SpmSwiftCommonFlagsSpec {
        triple,
        sdk_path: &tc.sdk_path,
        module_name: &spec.module_name,
        swift_language_mode: &spec.swift_language_mode,
        is_executable_with_main_swift,
        swift_opt_flag: &tuning.swift_opt_flag,
        shared_module_cache,
        swift_lto: tuning.swift_lto,
        package_access: spec.package_access,
        package_c99,
        is_debug,
        enable_spm_testing,
        enable_spm_hot_ready,
        has_resource_bundle,
        swift_flags: &spec.swift_flags,
        hdr_dirs,
        swift_xcc_flags,
        xcf_swiftc_flags: &xcf_swiftc_flags,
        host_plugin_flags,
        macro_plugin_flags: &macro_plugin_flags,
        uses_testing_frameworks,
        testing_swift_flags: &testing_flags,
        dep_search_entries: &dep_search_entries,
    });

    let base_fe_common_args = lower_swiftc_to_frontend_common(
        &common_args,
        tc.sdk_target(),
        &tc.sdk_version,
        is_debug,
        ctx.session_file.filter(|p| p.is_file()),
        &tc.frontend_plugin_args,
    );

    let spm_explicit_dir = work_root.join("spm-explicit-mods").join(safe_dir_name);
    let swift_input_strs: Vec<String> = swift_paths
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    let vfs_overlay_path = match local_swift_resolved {
        Some(resolved) if resolved.has_virtual() => {
            let mappings: Vec<VfsOverlayMapping> = resolved
                .inputs
                .iter()
                .filter_map(|inp| {
                    inp.shadow_path().map(|sh| VfsOverlayMapping {
                        virtual_path: inp.real_path.clone(),
                        external_path: sh.to_path_buf(),
                    })
                })
                .collect();
            let spm_scope = format!("spm:{}:{}", spec.package_root.display(), spec.module_name);
            emit_stable_vfsoverlay(ctx.cache_dir, &spm_scope, &resolved.variant, &mappings)?
        }
        _ => None,
    };
    let prepared_explicit: Option<PreparedExplicitModules> =
        if explicit_modules_enabled() && tc.swift_frontend_bin.is_some() {
            match prepare_explicit_modules(
                &ExplicitModulesRequest {
                    module_name: &spec.module_name,
                    source_root: &spec.package_root,
                    repo_root: Some(source_root),
                    work_root: Some(work_root),
                    target_explicit_dir: &spm_explicit_dir,
                    fe_common_args: &base_fe_common_args,
                    swift_inputs: &swift_input_strs,
                    compile_cwd: source_root,
                    virtual_source_map: (!swift_shadow_map.is_empty()).then_some(swift_shadow_map),
                },
                ctx,
            ) {
                Ok(prep) => Some(prep),
                Err(err) => {
                    record_explicit_module_fallback(&spec.name, &err, counters);
                    wait_pcm_ready(pcm_gate);
                    None
                }
            }
        } else {
            wait_pcm_ready(pcm_gate);
            None
        };

    // Single-frontend multi-threaded WMO for immutable external SwiftPM targets (and
    // shared host-macro `swift-syntax` deps): parses AST and imports SDK PCMs ONCE in
    // one `swift-frontend -frontend -c` invocation and emits `.swiftmodule` +
    // `-Swift.h` + `.abi.json` + multi-threaded `.o` files with zero `.d`/`.swiftdeps`
    // and zero per-file CAS overhead.
    let use_frontend_2pass = !tuning.use_wholemodule
        && !use_single_fe_wmo
        && !is_executable_with_main_swift
        && (swift_paths.len() >= 4 || (is_debug_onone && tc.swift_frontend_bin.is_some()));

    Ok(Some(SpmSwiftPrepared {
        mod_stage,
        objc_dir,
        mod_dst,
        abi_dst,
        objc_hdr_dst,
        is_debug_onone,
        use_frontend_2pass,
        swift_paths,
        vfs_overlay_path,
        common_args,
        base_fe_common_args,
        prepared_explicit,
    }))
}

fn build_fe_emit_module_args(
    stage: &SpmSwiftStageCtx<'_>,
    fe_common_args: &[String],
    io_args: &[String],
) -> Result<Vec<String>> {
    let s1_input_args = if stage.swift_paths.len() > 64 {
        let s1_rsp = stage.out_dir.join("fe_s1.rsp");
        write_swift_rsp_file(&s1_rsp, io_args)?;
        vec![format!("@{}", s1_rsp.display())]
    } else {
        io_args.to_vec()
    };
    let objc_hdr_str = stage.objc_hdr_dst.display().to_string();
    let mut args = build_swift_frontend_emit_module_args_pure(&SwiftEmitModuleArgSpec {
        mod_dst: stage.mod_dst,
        abi_dst: Some(stage.abi_dst),
        objc_header_arg: Some(&objc_hdr_str),
        force_enable_testing: false,
        objc_header_before_skip_bodies: true,
        fe_common: fe_common_args,
        input_args: &s1_input_args,
    });
    append_module_doc_args(stage, &mut args, false, false);
    Ok(args)
}

fn append_module_doc_args(
    stage: &SpmSwiftStageCtx<'_>,
    args: &mut Vec<String>,
    via_xfrontend: bool,
    include_abi: bool,
) {
    if !stage.req.emit_module_doc_and_source_info {
        return;
    }
    let m = &stage.req.spec.module_name;
    let mut push_pair = |flag: &str, val: String| {
        if via_xfrontend {
            args.push("-Xfrontend".to_string());
            args.push(flag.to_string());
            args.push("-Xfrontend".to_string());
            args.push(val);
        } else {
            args.push(flag.to_string());
            args.push(val);
        }
    };
    push_pair(
        "-emit-module-doc-path",
        stage
            .mod_stage
            .join(format!("{m}.swiftdoc"))
            .display()
            .to_string(),
    );
    push_pair(
        "-emit-module-source-info-path",
        stage
            .mod_stage
            .join(format!("{m}.swiftsourceinfo"))
            .display()
            .to_string(),
    );
    if include_abi {
        push_pair(
            "-emit-abi-descriptor-path",
            stage.abi_dst.display().to_string(),
        );
    }
}

fn spm_swift_compile_result(
    obj_files: Vec<PathBuf>,
    published: ([u8; 32], bool, Option<String>),
    diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
) -> SpmSwiftCompileResult {
    let (digest, swiftmodule_abi_pruned, swift_objc_modulemap_rel) = published;
    SpmSwiftCompileResult {
        obj_files,
        const_values_files: Vec::new(),
        compiled_swift_sources: Vec::new(),
        has_swiftmodule: true,
        swiftmodule_digest: Some(digest),
        swiftmodule_abi_pruned,
        swift_objc_modulemap_rel,
        diagnostics,
    }
}

fn append_fe_wmo_obj_and_rsp_args(
    stage: &SpmSwiftStageCtx<'_>,
    fe_args: &mut Vec<String>,
    io_args: &mut Vec<String>,
    objs_dir: &Path,
    threads: usize,
) -> Result<Vec<PathBuf>> {
    let mut swift_objs = Vec::new();
    if threads > 1 {
        for (idx, sp) in stage.swift_paths.iter().enumerate() {
            let stem = sp.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
            let obj_p = objs_dir.join(format!("{idx:04}_{stem}.o"));
            io_args.push("-o".to_string());
            io_args.push(obj_p.display().to_string());
            swift_objs.push(obj_p);
        }
    } else {
        let single_obj = objs_dir.join(format!("{}.swift.o", stage.req.spec.module_name));
        io_args.push("-o".to_string());
        io_args.push(single_obj.display().to_string());
        swift_objs.push(single_obj);
    }
    if stage.swift_paths.len() > 64 {
        let rsp_path = stage.out_dir.join("fe_wmo.rsp");
        write_swift_rsp_file(&rsp_path, io_args)?;
        fe_args.push(format!("@{}", rsp_path.display()));
    } else {
        fe_args.extend(std::mem::take(io_args));
    }
    Ok(swift_objs)
}

fn publish_spm_interface_info<F>(
    stage: &SpmSwiftStageCtx<'_>,
    digest: [u8; 32],
    abi_pruned: bool,
    modulemap_path: Option<PathBuf>,
    publish_opt: &mut Option<F>,
) where
    F: FnOnce(SpmInterfaceInfo) + Send,
{
    if let Some(f) = publish_opt.take() {
        f(SpmInterfaceInfo {
            module_name: stage.req.spec.module_name.clone(),
            swiftmodule_dir: Some(stage.mod_stage.clone()),
            swiftmodule_digest: Some(digest),
            abi_pruned,
            recompiled_this_build: true,
            public_headers_dir: stage.req.spec.public_headers_dir.clone(),
            modulemap_path,
            macro_plugins: stage.published_macros.to_vec(),
            xcframeworks: stage.published_xcframeworks.to_vec(),
            linker_frameworks: stage.linker_frameworks.to_vec(),
            linker_libraries: stage.linker_libraries.to_vec(),
            has_cxx: stage.has_cxx,
            compile_framework_dir: None,
        });
    }
}

fn finalize_spm_swiftmodule_and_publish<F>(
    stage: &SpmSwiftStageCtx<'_>,
    use_abi_digest: bool,
    publish_opt: &mut Option<F>,
) -> Result<([u8; 32], bool, Option<String>)>
where
    F: FnOnce(SpmInterfaceInfo) + Send,
{
    let swift_objc_mm = write_swift_spm_objc_modulemap(
        &stage.req.spec.module_name,
        &stage.objc_dir,
        stage.objc_hdr_dst,
    )?;
    let objc_mm_rel = swift_objc_mm
        .is_some()
        .then(|| "objc/module.modulemap".to_string());
    let (digest, abi_pruned) = if use_abi_digest {
        let (abi_res, _, _) = compute_swift_module_abi_digest(
            &stage.req.spec.module_name,
            &stage.mod_stage,
            stage.swift_paths,
            stage.is_debug_onone,
            stage.enable_spm_testing,
            stage.objc_hdr_dst.is_file().then_some(stage.objc_hdr_dst),
        );
        (abi_res.digest, abi_res.is_abi_pruned)
    } else {
        let mut sh = Sha256::new();
        hash_swiftmodule_dir(&mut sh, &stage.req.spec.module_name, &stage.mod_stage);
        (sh.finalize().into(), false)
    };
    publish_spm_interface_info(stage, digest, abi_pruned, swift_objc_mm, publish_opt);
    Ok((digest, abi_pruned, objc_mm_rel))
}

fn record_spm_tool_diags(
    stage: &SpmSwiftStageCtx<'_>,
    raw_out: &str,
    target_diagnostics: &mut Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
) {
    let diags = parse_direct_compiler_warnings(
        raw_out,
        stage.req.source_root,
        Some(&stage.req.spec.package_root),
    );
    stage.ctx.counters.record_diagnostics(&diags);
    target_diagnostics.extend(diags);
}

fn finalize_swiftc_wmo_args(stage: &SpmSwiftStageCtx<'_>, mut args: Vec<String>) -> Vec<String> {
    if stage.req.is_debug {
        args.push("-Xfrontend".into());
        args.push("-dwarf-version=5".into());
    }
    args.extend(stage.common_args.iter().cloned());
    for sp in stage.swift_paths {
        args.push(sp.display().to_string());
    }
    let mut final_args = if let Some(prep) = stage.prepared_explicit {
        plan_dynamic_swift_argv_for_prepared(ToolKind::Swiftc, args, prep)
    } else {
        args
    };
    if let Some(isp) = stage.ctx.index_store_path
        && !final_args.iter().any(|a| a == "-index-store-path")
    {
        final_args.push("-index-store-path".into());
        final_args.push(isp.display().to_string());
    }
    append_vfsoverlay_args(&mut final_args, stage.vfs_overlay_path);
    final_args
}

fn compile_spm_swift_lean_lpt<F>(
    stage: &SpmSwiftStageCtx<'_>,
    objs_dir: &Path,
    fe_common_args: &[String],
    io_args: &[String],
    prof: &mut SpmTargetProfile,
    publish_opt: &mut Option<F>,
) -> Result<SpmSwiftCompileResult>
where
    F: FnOnce(SpmInterfaceInfo) + Send,
{
    let sf_bin = stage
        .ctx
        .tc
        .swift_frontend_bin
        .as_ref()
        .expect("use_single_fe_wmo requires swift-frontend");
    let p_cores = perf_core_jobs();
    let n = stage.swift_paths.len();
    let spec = stage.req.spec;
    let file_sizes_by_idx: Vec<u64> = stage
        .swift_paths
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .collect();
    let mut obj_args: Vec<String> = Vec::with_capacity(n);
    let mut swift_objs: Vec<PathBuf> = Vec::with_capacity(n);
    for (idx, sp) in stage.swift_paths.iter().enumerate() {
        let stem = sp.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
        let obj_p = objs_dir.join(format!("{idx:04}_{stem}.o"));
        obj_args.push(obj_p.display().to_string());
        swift_objs.push(obj_p);
    }
    let all_idx: Vec<usize> = (0..n).collect();
    let s1_args = build_fe_emit_module_args(stage, fe_common_args, io_args)?;
    let s1_done_gate = (Mutex::new(false), Condvar::new());
    let throttle_s2 = !stage.req.is_spm_leaf && n >= 200;
    let s1_cap = (p_cores / 2).clamp(6, 12);
    let pub_slot = Mutex::new(publish_opt.take());
    let cg_tier = if stage.req.priority_boost {
        0usize
    } else if !stage.req.is_spm_leaf {
        1usize
    } else {
        2usize
    };
    let label = format!("swift-frontend -c (spm {})", spec.module_name);
    type LeanStage1Out = (
        u64,
        u64,
        [u8; 32],
        bool,
        Option<String>,
        Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
    );
    let mut s1_out: Option<Result<LeanStage1Out>> = None;
    let mut s2_out: Option<(SwiftFrontendBatchResult, u64)> = None;
    std::thread::scope(|s| {
        let h1 = s.spawn(|| {
            let tw1 = Instant::now();
            let s1_permit = stage.budget.acquire_high(1);
            let ew_ms = tw1.elapsed().as_millis() as u64;
            let te1 = Instant::now();
            let r = run_direct_tool_ctx_capture(
                sf_bin,
                &s1_args,
                Some(stage.req.source_root),
                stage.ctx,
                &format!("swift-frontend -emit-module (spm {})", spec.module_name),
            );
            drop(s1_permit);
            let em_ms = te1.elapsed().as_millis() as u64;
            let res = r.and_then(|out_txt| {
                let mut s1_diags = Vec::new();
                record_spm_tool_diags(stage, &out_txt, &mut s1_diags);
                let mut local_pub = pub_slot.lock().unwrap().take();
                let (digest, abi_pruned, objc_mm_rel) =
                    finalize_spm_swiftmodule_and_publish(stage, true, &mut local_pub)?;
                Ok((ew_ms, em_ms, digest, abi_pruned, objc_mm_rel, s1_diags))
            });
            {
                let mut done = s1_done_gate.0.lock().unwrap();
                *done = true;
                s1_done_gate.1.notify_all();
            }
            res
        });
        let tcg = Instant::now();
        let bres = run_swift_frontend_lpt_batches(
            &SwiftFrontendBatchSpec {
                sf_bin,
                tool_label: &label,
                source_root: stage.req.source_root,
                compile_cwd: stage.req.source_root,
                all_inputs: io_args,
                miss_indices: &all_idx,
                file_sizes: &file_sizes_by_idx,
                obj_args: &obj_args,
                obj_abs_paths: &swift_objs,
                rel_paths: &[],
                file_hashes: &[],
                d_args: &[],
                d_abs_paths: &[],
                sd_args: &[],
                sd_abs_paths: &[],
                appintents_protocols_arg: None,
                const_args: &[],
                const_abs_paths: &[],
                fe_common_args,
                max_workers: p_cores,
                default_tier: cg_tier,
                boost_large_singletons: true,
                emit_perfile_deps: false,
                pf_env: None,
                count_perfile_misses: false,
                s1_throttle: throttle_s2.then_some((&s1_done_gate, s1_cap)),
            },
            stage.ctx,
        );
        s2_out = Some((bres, tcg.elapsed().as_millis() as u64));
        s1_out = Some(h1.join().unwrap_or_else(|_| {
            Err(anyhow::anyhow!(
                "swift-frontend -emit-module worker panicked (spm {})",
                spec.module_name
            ))
        }));
    });
    let (ew_ms, em_ms, digest, abi_pruned, swift_objc_modulemap_rel, mut target_diagnostics) =
        s1_out.unwrap()?;
    let (bres, cg_ms) = s2_out.unwrap();
    if !bres.ok {
        return Err(bres.first_error.unwrap_or_else(|| {
            anyhow::anyhow!("lean LPT swift-frontend -c failed for {}", spec.module_name)
        }));
    }
    target_diagnostics.extend(bres.diagnostics);
    prof.emit_wait_ms = ew_ms;
    prof.emit_ms = em_ms;
    prof.codegen_wait_ms = bres.avg_wait_ms;
    prof.codegen_ms = cg_ms;
    prof.slots = bres.worker_n;
    prof.mode = "lean-lpt-fe";
    Ok(spm_swift_compile_result(
        swift_objs,
        (digest, abi_pruned, swift_objc_modulemap_rel),
        target_diagnostics,
    ))
}

pub(super) fn compile_spm_swift_single_fe_wmo<F>(
    stage: SpmSwiftStageCtx<'_>,
    prof: &mut SpmTargetProfile,
    publish_opt: &mut Option<F>,
) -> Result<SpmSwiftCompileResult>
where
    F: FnOnce(SpmInterfaceInfo) + Send,
{
    let spec = stage.req.spec;
    let sf_bin = stage
        .ctx
        .tc
        .swift_frontend_bin
        .as_ref()
        .expect("use_single_fe_wmo requires swift-frontend");
    let objs_dir = stage.out_dir.join("objs");
    fs::create_dir_all(&objs_dir)?;
    let fe_common_args = if let Some(prep) = stage.prepared_explicit {
        plan_dynamic_swift_argv_for_prepared(
            ToolKind::SwiftFrontend,
            stage.base_fe_common_args.to_vec(),
            prep,
        )
    } else {
        stage.base_fe_common_args.to_vec()
    };
    let n = stage.swift_paths.len();
    let p_cores = perf_core_jobs();
    let total_swift_bytes: u64 = stage
        .swift_paths
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();
    // Weight huge generated-code targets (e.g. `SwiftSyntax`: 71 files, ~6 MiB)
    // alongside high-file-count targets (`JellyfinAPI`, `RevenueCat`, `Lottie`) so
    // they never get trapped at 2–4 `-num-threads` for 20+ seconds while P-cores
    // sit idle.
    let eff_weight = n.max((total_swift_bytes / 12_000) as usize);
    let (min_slots, max_slots) = if eff_weight <= 4 {
        (1usize, 1usize)
    } else if eff_weight <= 16 {
        (1usize, (eff_weight / 3).clamp(2, 4).min(n).min(p_cores))
    } else if eff_weight <= 48 {
        (
            2usize.min(n).min(p_cores),
            (eff_weight / 5).clamp(4, 8).min(n).min(p_cores),
        )
    } else if eff_weight < 120 {
        (
            3usize.min(n).min(p_cores),
            (eff_weight / 7).clamp(6, 12).min(n).min(p_cores),
        )
    } else if stage.req.priority_boost {
        (
            (p_cores / 2).clamp(6, 10).min(n).min(p_cores),
            p_cores.min(n),
        )
    } else {
        (
            (p_cores * 3 / 8).clamp(6, 8).min(n).min(p_cores),
            (p_cores * 3 / 4).clamp(8, 14).min(n).min(p_cores),
        )
    };

    // Large or high-byte external targets (`n >= 60 || total_swift_bytes >= 600 KiB`):
    // run lean multi-process LPT `swift-frontend -c -primary-file` overlapped with Tier-0
    // `-emit-module` to parallelize Sema+SILGen+IRGen across cores.
    let mut io_args: Vec<String> = Vec::with_capacity(n * 3);
    for sp in stage.swift_paths {
        io_args.push(sp.display().to_string());
    }
    if n >= 60 || total_swift_bytes >= 600_000 {
        return compile_spm_swift_lean_lpt(
            &stage,
            &objs_dir,
            &fe_common_args,
            &io_args,
            prof,
            publish_opt,
        );
    }

    let pipeline_stage1 = !stage.req.is_spm_leaf && n >= 12;
    let mut target_diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic> = Vec::new();
    let published = if pipeline_stage1 {
        let tw1 = Instant::now();
        let s1_permit = stage.budget.acquire_high(1);
        prof.emit_wait_ms = tw1.elapsed().as_millis() as u64;
        let te1 = Instant::now();
        let s1_args = build_fe_emit_module_args(&stage, &fe_common_args, &io_args)?;
        let s1_res = run_direct_tool_ctx_capture(
            sf_bin,
            &s1_args,
            Some(stage.req.source_root),
            stage.ctx,
            &format!("swift-frontend -emit-module (spm {})", spec.module_name),
        );
        drop(s1_permit);
        prof.emit_ms = te1.elapsed().as_millis() as u64;
        record_spm_tool_diags(&stage, &s1_res?, &mut target_diagnostics);
        Some(finalize_spm_swiftmodule_and_publish(
            &stage,
            true,
            publish_opt,
        )?)
    } else {
        None
    };

    let cg_tier = if pipeline_stage1 {
        if stage.req.priority_boost {
            0usize
        } else {
            2usize
        }
    } else if stage.req.priority_boost || !stage.req.is_spm_leaf {
        0usize
    } else if n >= 48 {
        1usize
    } else {
        2usize
    };
    let tw = Instant::now();
    let permit = stage
        .budget
        .acquire_tier_up_to(cg_tier, min_slots, max_slots);
    prof.codegen_wait_ms = tw.elapsed().as_millis() as u64;
    let threads = permit.slots.min(n).max(1);
    prof.slots = threads;
    prof.mode = if pipeline_stage1 {
        "fe-wmo-pipe"
    } else if threads > 1 {
        "fe-wmo-mt"
    } else {
        "fe-wmo"
    };

    let mut fe_args = vec!["-frontend".to_string(), "-c".to_string()];
    if !pipeline_stage1 {
        fe_args.extend([
            "-emit-module-path".to_string(),
            stage.mod_dst.display().to_string(),
            "-emit-objc-header-path".to_string(),
            stage.objc_hdr_dst.display().to_string(),
            "-emit-abi-descriptor-path".to_string(),
            stage.abi_dst.display().to_string(),
        ]);
        append_module_doc_args(&stage, &mut fe_args, false, false);
    }
    if threads > 1 {
        fe_args.push("-num-threads".to_string());
        fe_args.push(threads.to_string());
    }
    fe_args.extend(fe_common_args);
    let swift_objs =
        append_fe_wmo_obj_and_rsp_args(&stage, &mut fe_args, &mut io_args, &objs_dir, threads)?;

    let tcg = Instant::now();
    let res = run_direct_tool_ctx_capture(
        sf_bin,
        &fe_args,
        Some(stage.req.source_root),
        stage.ctx,
        &format!("swift-frontend -c (spm {})", spec.module_name),
    );
    drop(permit);
    prof.codegen_ms = tcg.elapsed().as_millis() as u64;
    record_spm_tool_diags(&stage, &res?, &mut target_diagnostics);

    let published = match published {
        Some(p) => p,
        None => finalize_spm_swiftmodule_and_publish(&stage, true, publish_opt)?,
    };

    Ok(spm_swift_compile_result(
        swift_objs,
        published,
        target_diagnostics,
    ))
}

pub(super) fn compile_spm_swift_multi_file_wmo<F>(
    stage: SpmSwiftStageCtx<'_>,
    prof: &mut SpmTargetProfile,
    publish_opt: &mut Option<F>,
) -> Result<SpmSwiftCompileResult>
where
    F: FnOnce(SpmInterfaceInfo) + Send,
{
    let spec = stage.req.spec;
    let objs_dir = stage.out_dir.join("objs");
    fs::create_dir_all(&objs_dir)?;
    let mut swift_objs = Vec::with_capacity(stage.swift_paths.len());
    let mut const_values_files: Vec<PathBuf> = Vec::new();
    let mut ofm = serde_json::Map::new();
    if stage.appintents_protocols_path.is_some() {
        let consts_dir = stage.out_dir.join("consts");
        fs::create_dir_all(&consts_dir)?;
        let cv_path = consts_dir.join(format!("{}-primary.swiftconstvalues", spec.module_name));
        let mut root_entry = serde_json::Map::new();
        root_entry.insert(
            "const-values".into(),
            serde_json::Value::String(cv_path.display().to_string()),
        );
        ofm.insert(String::new(), serde_json::Value::Object(root_entry));
        const_values_files.push(cv_path);
    }
    for (idx, sp) in stage.swift_paths.iter().enumerate() {
        let stem = sp.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
        let obj_p = objs_dir.join(format!("{idx:04}_{stem}.o"));
        let mut entry = serde_json::Map::new();
        entry.insert(
            "object".into(),
            serde_json::Value::String(obj_p.display().to_string()),
        );
        if stage.req.tuning.swift_lto.is_enabled() {
            entry.insert(
                "llvm-bc".into(),
                serde_json::Value::String(obj_p.display().to_string()),
            );
        }
        ofm.insert(sp.display().to_string(), serde_json::Value::Object(entry));
        swift_objs.push(obj_p);
    }
    let ofm_path = stage.out_dir.join("ofm.json");
    fs::write(
        &ofm_path,
        serde_json::to_string(&serde_json::Value::Object(ofm))?,
    )?;
    let n = stage.swift_paths.len();
    let p_cores = perf_core_jobs();
    let (min_slots, max_slots) = if n >= 60 {
        ((p_cores / 2).clamp(4, 12), p_cores.min(n))
    } else if n >= 16 {
        (2usize.min(p_cores), (p_cores / 2).clamp(4, 12).min(n))
    } else {
        (1, 4usize.min(p_cores).min(n))
    };
    let tw = Instant::now();
    let permit = if !stage.req.is_spm_leaf {
        stage.budget.acquire_tier_up_to(0, min_slots, max_slots)
    } else if n >= 60 {
        stage.budget.acquire_medium_up_to(min_slots, max_slots)
    } else {
        stage.budget.acquire_tier_up_to(2, min_slots, max_slots)
    };
    prof.codegen_wait_ms = tw.elapsed().as_millis() as u64;
    prof.slots = permit.slots;
    prof.mode = "mt-wmo";
    let mut wmo_args = vec![
        "-c".to_string(),
        "-whole-module-optimization".to_string(),
        "-num-threads".to_string(),
        permit.slots.max(1).to_string(),
        "-emit-module".to_string(),
        "-emit-module-path".to_string(),
        stage.mod_dst.display().to_string(),
        "-emit-objc-header".to_string(),
        "-emit-objc-header-path".to_string(),
        stage.objc_hdr_dst.display().to_string(),
        "-output-file-map".to_string(),
        ofm_path.display().to_string(),
    ];
    if let Some(ref proto_path) = stage.appintents_protocols_path {
        wmo_args.push("-emit-const-values".to_string());
        wmo_args.push("-Xfrontend".to_string());
        wmo_args.push("-const-gather-protocols-file".to_string());
        wmo_args.push("-Xfrontend".to_string());
        wmo_args.push(proto_path.display().to_string());
    }
    append_module_doc_args(&stage, &mut wmo_args, true, true);
    let final_args = finalize_swiftc_wmo_args(&stage, wmo_args);
    let tcg = Instant::now();
    let res = run_direct_tool_ctx_capture(
        &stage.ctx.tc.swiftc_bin,
        &final_args,
        Some(stage.req.source_root),
        stage.ctx,
        &format!("swiftc -wmo (spm {})", spec.module_name),
    );
    drop(permit);
    prof.codegen_ms = tcg.elapsed().as_millis() as u64;
    let mut target_diagnostics = Vec::new();
    record_spm_tool_diags(&stage, &res?, &mut target_diagnostics);
    let published = finalize_spm_swiftmodule_and_publish(&stage, false, publish_opt)?;

    let compiled_swift_sources = if const_values_files.is_empty() {
        Vec::new()
    } else {
        stage.swift_paths.to_vec()
    };
    Ok(SpmSwiftCompileResult {
        const_values_files,
        compiled_swift_sources,
        ..spm_swift_compile_result(swift_objs, published, target_diagnostics)
    })
}

pub(super) fn compile_spm_swift_single_file_wmo<F>(
    stage: SpmSwiftStageCtx<'_>,
    prof: &mut SpmTargetProfile,
    publish_opt: &mut Option<F>,
) -> Result<SpmSwiftCompileResult>
where
    F: FnOnce(SpmInterfaceInfo) + Send,
{
    debug_assert!(stage.swift_paths.len() <= 1);
    let spec = stage.req.spec;
    prof.mode = "small-wmo";
    prof.slots = 1;
    let swift_obj = stage.out_dir.join(format!("{}.swift.o", spec.module_name));
    let mut base_args = vec![
        "-c".to_string(),
        "-whole-module-optimization".to_string(),
        "-emit-module".to_string(),
        "-emit-module-path".to_string(),
        stage.mod_dst.display().to_string(),
        "-emit-objc-header".to_string(),
        "-emit-objc-header-path".to_string(),
        stage.objc_hdr_dst.display().to_string(),
        "-o".to_string(),
        swift_obj.display().to_string(),
    ];
    append_module_doc_args(&stage, &mut base_args, true, true);
    let final_args = finalize_swiftc_wmo_args(&stage, base_args);
    let tw = Instant::now();
    let permit = stage.budget.acquire_high(1);
    prof.codegen_wait_ms = tw.elapsed().as_millis() as u64;
    let tcg = Instant::now();
    let res = run_direct_tool_ctx_capture(
        &stage.ctx.tc.swiftc_bin,
        &final_args,
        Some(stage.req.source_root),
        stage.ctx,
        &format!("swiftc (spm {})", spec.module_name),
    );
    drop(permit);
    prof.codegen_ms = tcg.elapsed().as_millis() as u64;
    let mut target_diagnostics = Vec::new();
    record_spm_tool_diags(&stage, &res?, &mut target_diagnostics);
    let published = finalize_spm_swiftmodule_and_publish(&stage, false, publish_opt)?;

    Ok(spm_swift_compile_result(
        vec![swift_obj],
        published,
        target_diagnostics,
    ))
}
