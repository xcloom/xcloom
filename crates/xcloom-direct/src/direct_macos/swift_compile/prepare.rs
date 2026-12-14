//! Swift target input preparation, shadow source synchronization, dependency staging,
//! output-file-map assembly, and explicit-module scanning.
//!
//! Pure flag/input assembly runs before whole-target CAS lookup (`prepare_swift_inputs`); on a
//! cache miss, `prepare_swift_workdir` materializes worktree-independent dependency directories,
//! syncs shadow sources via APFS `clonefile(2)`, assembles the incremental OFM, and optionally
//! runs explicit-module dependency scanning.

use super::{
    atomic_commit_dir_to_cas, build_swift_action_breakdown, build_xcode_swift_base_flags_pure,
    clone_or_copy_entry, collect_dir_files_sorted, collect_provided_dep_module_names,
    compute_swift_target_cache_key_fast, display_rel, effective_jobs, env,
    explicit_modules_enabled, filter_duplicate_pod_modulemap_flags, fingerprint_framework_dirs,
    fingerprint_header_dirs_memoized, fingerprint_xcframework_slice, format_tool_ver_from_tc, fs,
    hash_modulemap_normalized, hash_swiftmodule_dir_stat_cached, lower_swiftc_to_frontend_common,
    mark_swift_state_in_flight, normalize_breakdown_arg, prepare_explicit_modules,
    record_explicit_module_fallback, resolve_swift_lto_mode, resolve_swift_opt_flag,
    run_direct_tool_ctx, set_path_mtime, split_shell_words, swiftc_load_plugin_executable_args,
    target_application_extension_api_only, target_effective_paths_use_appintents_cached,
    testing_swift_flags, unit_test_key_tag, validate_compiler_flags,
    validate_direct_flags_with_policy, wait_pcm_ready, whole_target_cas_entry, ActionCacheOutcome,
    ActionKeyBreakdown, ActionKind, BTreeMap, BTreeSet, DepPathNormalizer, DirectBuildCtx,
    Duration, ExplicitModulesRequest, NormalizationRootPaths, NormalizationRoots, Ordering, Path,
    PathBuf, PreparedExplicitModules, PublishMeta, ResolvedTargetSwiftSources, Sha256,
    StatHashCache, SwiftBreakdownSpec, SwiftCompileContext, SwiftIncState, SwiftKeyInputs,
    SwiftTargetCompileSpec, SystemTime, XcodeSwiftBaseFlagsSpec, NEXT_STAGE_SEQ,
    SWIFT_2PASS_BUCKET, UNIX_EPOCH,
};
use crate::direct_macos::swift_settings::{swift_enable_testability, swift_wholemodule_setting};
use anyhow::{Context, Result};
use rayon::prelude::*;
use sha2::Digest;

pub(super) fn bridging_pch_enabled() -> bool {
    match env::var("XCLOOM_DIRECT_BRIDGING_PCH") {
        Ok(val) => !matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

pub(super) fn try_precompile_bridging_header_pch(
    sf_bin: &Path,
    fe_common: &[String],
    pch_out: &Path,
    compile_cwd: &Path,
    module_name: &str,
    ctx: &DirectBuildCtx<'_>,
) -> Option<PathBuf> {
    let mut bh_arg: Option<String> = None;
    let mut pch_args: Vec<String> = Vec::with_capacity(fe_common.len() + 6);
    pch_args.push("-frontend".to_string());
    pch_args.push("-emit-pch".to_string());
    let mut i = 0usize;
    while i < fe_common.len() {
        if fe_common[i] == "-import-objc-header" && i + 1 < fe_common.len() {
            bh_arg = Some(fe_common[i + 1].clone());
            i += 2;
            continue;
        }
        pch_args.push(fe_common[i].clone());
        i += 1;
    }
    let bh = bh_arg?;
    if let Some(parent) = pch_out.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::remove_file(pch_out);
    pch_args.push("-o".to_string());
    pch_args.push(pch_out.display().to_string());
    pch_args.push(bh);
    let _permit = ctx.budget.map(|b| b.acquire_high(1));
    match run_direct_tool_ctx(
        sf_bin,
        &pch_args,
        Some(compile_cwd),
        ctx,
        &format!("swift-frontend -emit-pch ({module_name})"),
    ) {
        Ok(()) if pch_out.is_file() => Some(pch_out.to_path_buf()),
        _ => {
            let _ = fs::remove_file(pch_out);
            None
        }
    }
}

pub(super) fn rewrite_import_objc_header_arg(fe_args: &mut [String], pch_path: &Path) {
    let mut i = 0usize;
    while i + 1 < fe_args.len() {
        if fe_args[i] == "-import-objc-header" {
            fe_args[i + 1] = pch_path.display().to_string();
            return;
        }
        i += 1;
    }
}

pub(super) fn short_rel_path_hash8(rel: &str) -> String {
    let dig = Sha256::digest(rel.as_bytes());
    hex::encode(&dig[..4])
}

/// Append all module source files in their fixed canonical order, marking each index in
/// `primary_indices` with `-primary-file` in place, and return the sorted primary indices in the
/// exact order their `-primary-file` flags were emitted.
///
/// Keeping module file order invariant across every batch matches Apple `swift-driver`:
/// `swift-frontend -c` assigns ownership of implicit inherited protocol conformances
/// (`extension T: SubA` + `extension T: SubB`, where both refine `Base`) to the first file in
/// `ModuleDecl::getFiles()`. Moving `-primary-file` entries to the front changes file order per
/// batch and causes multiple batches to emit duplicate protocol witness table and conformance
/// descriptor symbols.
pub(in crate::direct_macos) fn push_canonical_primary_file_inputs<T, F>(
    args: &mut Vec<String>,
    all_inputs: &[T],
    primary_indices: &[usize],
    path_of: F,
) -> Vec<usize>
where
    F: Fn(&T) -> &str,
{
    let mut ordered: Vec<usize> = primary_indices
        .iter()
        .copied()
        .filter(|&i| i < all_inputs.len())
        .collect();
    ordered.sort_unstable();
    ordered.dedup();
    let mut next_primary = 0usize;
    for (i, input) in all_inputs.iter().enumerate() {
        if ordered.get(next_primary).copied() == Some(i) {
            args.push("-primary-file".to_string());
            next_primary += 1;
        }
        args.push(path_of(input).to_string());
    }
    ordered
}

pub(in crate::direct_macos) fn build_wmo_output_file_map(
    module_name: &str,
    rel_swift_inputs: &[(String, String, String)],
    llvm_lto_enabled: bool,
    uses_appintents: bool,
) -> (
    serde_json::Map<String, serde_json::Value>,
    Vec<String>,
    Vec<String>,
) {
    let mut wmo_ofm = serde_json::Map::new();
    let mut object_rel_paths = Vec::with_capacity(rel_swift_inputs.len());
    let mut const_values_rel_paths = Vec::with_capacity(usize::from(uses_appintents));
    if uses_appintents {
        // In WMO (`-whole-module-optimization`), `swiftc` ignores per-file `"const-values"`
        // entries and emits a single module-level `.swiftconstvalues` file under the top-level
        // `""` output-file-map key (matching Xcode's `<Module>-primary.swiftconstvalues`).
        let cv_rel = format!("consts/{module_name}-primary.swiftconstvalues");
        const_values_rel_paths.push(cv_rel.clone());
        let mut root_entry = serde_json::Map::new();
        root_entry.insert(
            "const-values".into(),
            serde_json::Value::String(format!("../{cv_rel}")),
        );
        wmo_ofm.insert(String::new(), serde_json::Value::Object(root_entry));
    }
    for (rel, clean_in, _) in rel_swift_inputs {
        let stem = Path::new(clean_in)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("file");
        let h8 = short_rel_path_hash8(rel);
        let obj_rel = format!("objs/{h8}_{stem}.o");
        object_rel_paths.push(obj_rel.clone());
        let mut entry = serde_json::Map::new();
        entry.insert(
            "object".into(),
            serde_json::Value::String(format!("../{obj_rel}")),
        );
        if llvm_lto_enabled {
            entry.insert(
                "llvm-bc".into(),
                serde_json::Value::String(format!("../{obj_rel}")),
            );
        }
        wmo_ofm.insert(clean_in.clone(), serde_json::Value::Object(entry));
    }
    (wmo_ofm, object_rel_paths, const_values_rel_paths)
}

fn clone_or_copy_file_deref(src: &Path, dst: &Path) -> Result<()> {
    if fs::symlink_metadata(src).is_ok_and(|m| m.file_type().is_symlink()) {
        if let Ok(target) = fs::canonicalize(src) {
            return clone_or_copy_entry(&target, dst);
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        if dst.symlink_metadata().is_ok() {
            let _ = fs::remove_file(dst);
        }
        fs::copy(src, dst)
            .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
        return Ok(());
    }
    clone_or_copy_entry(src, dst)
}

#[cfg(test)]
pub(in crate::direct_macos) fn sync_shadow_file_if_changed(
    src_path: &Path,
    shadow_path: &Path,
    new_bytes: &[u8],
    new_hash: &str,
    prev_hash: Option<&str>,
    priors_mtime: Option<SystemTime>,
) -> Result<bool> {
    if prev_hash == Some(new_hash) && shadow_path.is_file() {
        return Ok(false);
    }
    let old_mtime = fs::metadata(shadow_path)
        .ok()
        .and_then(|m| m.modified().ok());
    if let Some(parent) = shadow_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(shadow_path, new_bytes)
        .with_context(|| format!("syncing shadow source {}", src_path.display()))?;
    bump_shadow_mtime_above(shadow_path, old_mtime, priors_mtime)?;
    Ok(true)
}

pub(in crate::direct_macos) fn sync_shadow_file_clone_if_changed(
    src_path: &Path,
    shadow_path: &Path,
    new_hash: &str,
    prev_hash: Option<&str>,
    priors_mtime: Option<SystemTime>,
) -> Result<bool> {
    if prev_hash == Some(new_hash) && shadow_path.is_file() {
        return Ok(false);
    }
    let old_mtime = fs::metadata(shadow_path)
        .ok()
        .and_then(|m| m.modified().ok());
    clone_or_copy_file_deref(src_path, shadow_path)
        .with_context(|| format!("cloning shadow source {}", src_path.display()))?;
    bump_shadow_mtime_above(shadow_path, old_mtime, priors_mtime)?;
    Ok(true)
}

fn bump_shadow_mtime_above(
    shadow_path: &Path,
    old_mtime: Option<SystemTime>,
    priors_mtime: Option<SystemTime>,
) -> Result<()> {
    let floor = match (old_mtime, priors_mtime) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    if let Some(min_prev) = floor {
        let cur = fs::metadata(shadow_path)?.modified()?;
        if cur <= min_prev {
            let bumped = min_prev + Duration::from_secs(1);
            set_path_mtime(shadow_path, bumped, true);
        }
    }
    Ok(())
}

pub(in crate::direct_macos) fn ensure_symlink(target: &Path, link: &Path) -> Result<()> {
    if let Ok(existing) = fs::read_link(link)
        && existing == target
    {
        return Ok(());
    }
    if link.symlink_metadata().is_ok() {
        if link.is_dir() && !link.symlink_metadata()?.file_type().is_symlink() {
            fs::remove_dir_all(link)?;
        } else {
            fs::remove_file(link)?;
        }
    }
    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link)?;
    Ok(())
}

/// Pre-CAS inputs and whole-target cache key for a single Swift target compilation.
pub(super) struct PreparedSwiftInputs {
    pub(super) base_flags: Vec<String>,
    pub(super) macro_digests: Vec<String>,
    pub(super) swift_paths_sorted: Vec<(String, PathBuf)>,
    pub(super) swift_abs_paths: Vec<PathBuf>,
    pub(super) resolved_sources: ResolvedTargetSwiftSources,
    pub(super) swift_effective_paths: Vec<PathBuf>,
    pub(super) uses_appintents: bool,
    pub(super) use_incremental: bool,
    /// Also write `.swiftinterface` / `.private.swiftinterface` next to the `.swiftmodule`.
    pub(super) emit_interface: bool,
    pub(super) underlying_module_digest: Option<[u8; 32]>,
    pub(super) dep_frameworks_digest: Option<[u8; 32]>,
    pub(super) xcframework_digests: Vec<[u8; 32]>,
    pub(super) whole_key: String,
    pub(super) swift_file_digests: Vec<([u8; 32], u64)>,
    pub(super) inc_dir: PathBuf,
    pub(super) state_path: PathBuf,
    pub(super) lookup_dirs: Vec<PathBuf>,
}

/// Fully staged on-disk workdir and compiler arguments created after a whole-target CAS miss.
pub(super) struct PreparedSwiftWorkdir {
    pub(super) shadow_src_abs: PathBuf,
    pub(super) wt_link: PathBuf,
    pub(super) prev_state: SwiftIncState,
    pub(super) priors_mtime: Option<SystemTime>,
    pub(super) new_dep_hashes: BTreeMap<String, String>,
    pub(super) dep_search_args: Vec<String>,
    pub(super) staged_inc_deps_dir: Option<PathBuf>,
    pub(super) all_mm_unchanged: bool,
    pub(super) header_and_bridge_args: Vec<String>,
    pub(super) new_file_hashes: BTreeMap<String, String>,
    pub(super) rel_swift_inputs: Vec<(String, String, String)>,
    pub(super) clean_swift_input_strs: Vec<String>,
    pub(super) object_rel_paths: Vec<String>,
    pub(super) const_values_rel_paths: Vec<String>,
    pub(super) active_dep_rels: BTreeSet<String>,
    pub(super) ofm: serde_json::Map<String, serde_json::Value>,
    pub(super) swiftmodule_rel: Option<String>,
    pub(super) objc_header_rel: Option<String>,
    pub(super) max_j: usize,
    pub(super) min_j: usize,
    pub(super) base_fe_common: Vec<String>,
    pub(super) vfs_overlay_path: Option<PathBuf>,
    pub(super) prepared_explicit: Option<PreparedExplicitModules>,
    pub(super) normalizer: Option<DepPathNormalizer>,
}

/// Resolve target flags, validate compiler flag policy, sort inputs, fingerprint dependencies,
/// and compute the whole-target CAS key before probing local/remote caches.
pub(super) fn prepare_swift_inputs<'a>(
    spec: &'a SwiftTargetCompileSpec<'a>,
    ctx: &'a DirectBuildCtx<'a>,
) -> Result<(SwiftCompileContext<'a>, PreparedSwiftInputs)> {
    let target = spec.target;
    let tc = ctx.tc;
    let is_unit_test = target.is_unit_test();
    let is_lib = target.product_type != "com.apple.product-type.application"
        && !target.is_watch_app()
        && !spec.is_appex;
    let has_main_swift = spec
        .swift_files
        .iter()
        .any(|s| s.path.file_name().and_then(|n| n.to_str()) == Some("main.swift"));

    let opt_flag = resolve_swift_opt_flag(&target.build_settings, spec.is_debug);
    let llvm_lto = resolve_swift_lto_mode(&target.build_settings);
    let is_debug_onone = spec.is_debug && opt_flag == "-Onone";
    let enable_testing =
        is_unit_test || swift_enable_testability(&target.build_settings, spec.is_debug);
    let app_ext_api_only = target_application_extension_api_only(target, spec.is_appex);
    let effective_bridging_header = if spec.underlying_framework_dir.is_some() {
        None
    } else {
        target.bridging_header.as_deref()
    };

    let cctx = SwiftCompileContext {
        spec,
        ctx,
        is_unit_test,
        is_debug_onone,
        llvm_lto,
        enable_testing,
        app_ext_api_only,
        effective_bridging_header,
    };

    let base_flags = assemble_base_flags(&cctx, opt_flag, is_lib, has_main_swift)?;
    let macro_digests: Vec<String> = spec
        .target_macro_plugins
        .iter()
        .map(|m| m.sha256_hex.clone())
        .collect();

    let mut swift_paths_sorted: Vec<(String, PathBuf)> = spec
        .swift_files
        .iter()
        .map(|s| (display_rel(&s.path, spec.source_root), s.path.clone()))
        .collect();
    for (g_idx, gp) in spec.extra_generated_swift.iter().enumerate() {
        let fname = gp
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Generated.swift");
        swift_paths_sorted.push((format!("__generated/{g_idx}_{fname}"), gp.clone()));
    }
    swift_paths_sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let swift_abs_paths: Vec<PathBuf> = swift_paths_sorted.iter().map(|(_, p)| p.clone()).collect();
    let canon_repo_root =
        fs::canonicalize(spec.source_root).unwrap_or_else(|_| spec.source_root.to_path_buf());
    let resolved_sources = ResolvedTargetSwiftSources::resolve(
        &swift_paths_sorted,
        &canon_repo_root,
        &ctx.variant(),
        ctx.cache_dir,
        ctx.stat_cache,
    )?;
    if resolved_sources.transformed_count > 0 {
        ctx.counters
            .transformed_swift_files
            .fetch_add(resolved_sources.transformed_count, Ordering::Relaxed);
        ctx.counters
            .source_tagged_sites
            .fetch_add(resolved_sources.tagged_sites, Ordering::Relaxed);
    }
    let swift_effective_paths = resolved_sources.effective_paths();

    let uses_appintents = !is_unit_test
        && target_effective_paths_use_appintents_cached(&swift_effective_paths, ctx.stat_cache);
    if uses_appintents && tc.appintents_processor_bin.is_none() {
        return Err(crate::unsupported::DirectUnsupportedError::prefixed(format!(
            "target '{}' imports AppIntents, but 'appintentsmetadataprocessor' was not found under {}",
            target.name,
            tc.developer_dir.display()
        ))
        .into());
    }

    let use_incremental = match swift_wholemodule_setting(&target.build_settings) {
        Some(true) => false,
        Some(false) => swift_paths_sorted.len() > 1,
        None => spec.is_debug && swift_paths_sorted.len() > 1,
    };
    let base_key_tag: &[u8] = match (use_incremental, spec.is_debug, uses_appintents) {
        (true, _, false) => b"xcloom-direct-swift-inc-v10\0",
        (true, _, true) => b"xcloom-direct-swift-inc-ai-v11\0",
        (false, true, false) => b"xcloom-direct-swift-wmo-dbg-v10\0",
        (false, true, true) => b"xcloom-direct-swift-wmo-dbg-ai-v12\0",
        (false, false, false) => b"xcloom-direct-swift-wmo-rel-v9\0",
        (false, false, true) => b"xcloom-direct-swift-wmo-rel-ai-v11\0",
    };
    // Unit-test bundles compile with absolute source paths so `#filePath` and XCTest failure
    // locations match Xcode. Their objects embed the checkout path, so scope the key to it.
    let emit_interface = spec.emit_module
        && super::super::swift_settings::swift_emit_module_interface(&target.build_settings);
    let mut key_tag_buf: Vec<u8> = if is_unit_test {
        unit_test_key_tag(base_key_tag, spec.source_root)
    } else {
        base_key_tag.to_vec()
    };
    if emit_interface {
        key_tag_buf.extend_from_slice(b"emit-module-interface\0");
    }
    let key_tag: &[u8] = &key_tag_buf;

    let underlying_module_digest = spec.underlying_framework_dir.map(|fw_parent| {
        fingerprint_framework_dirs(
            &[fw_parent.to_path_buf()],
            ctx.hdr_dir_cache,
            ctx.stat_cache,
        )
    });
    let dep_frameworks_digest = (!spec.dep_framework_dirs.is_empty()).then(|| {
        fingerprint_framework_dirs(spec.dep_framework_dirs, ctx.hdr_dir_cache, ctx.stat_cache)
    });
    let xcframework_digests: Vec<[u8; 32]> = spec
        .resolved_xcframeworks
        .iter()
        .map(|xcf| fingerprint_xcframework_slice(xcf, ctx.stat_cache))
        .collect::<Result<Vec<_>>>()?;

    let (whole_key, swift_file_digests) = compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: key_tag,
            source_root: spec.source_root,
            flags: &base_flags,
            application_extension_api_only: app_ext_api_only,
            llvm_lto,
            objc_header_name: spec.objc_header_name,
            macro_digests: &macro_digests,
            bridging_header: effective_bridging_header,
            dep_swiftmodules: spec.dep_swiftmodules,
            dep_modulemaps: spec.dep_modulemaps,
            header_dirs: spec.effective_header_dirs,
            swift_files: &swift_abs_paths,
            underlying_module_digest,
            dep_frameworks_digest,
            xcframework_digests: &xcframework_digests,
        },
        Some(&resolved_sources.inputs),
        ctx,
    )?;

    let inc_dir = spec.target_work_dir.join(if use_incremental {
        "swift-inc"
    } else {
        "swift-wmo"
    });
    let state_path = inc_dir.join("state.json");
    // Whole-target buckets: `swift-wmo` and `swift-2pass` (clean two-pass `swift-frontend`
    // outputs) sync to `--remote-cas`; dirty `swiftc -incremental` state stays in the local-only
    // `swift-inc-local` bucket, which `DirectRemoteCasClient` never uploads.
    let lookup_dirs: Vec<PathBuf> = if use_incremental {
        vec![
            inc_dir.clone(),
            whole_target_cas_entry(ctx.cache_dir, "swift-inc-local", &whole_key),
            whole_target_cas_entry(ctx.cache_dir, SWIFT_2PASS_BUCKET, &whole_key),
        ]
    } else {
        vec![
            inc_dir.clone(),
            whole_target_cas_entry(ctx.cache_dir, "swift-wmo", &whole_key),
        ]
    };

    let inputs = PreparedSwiftInputs {
        base_flags,
        macro_digests,
        swift_paths_sorted,
        swift_abs_paths,
        resolved_sources,
        swift_effective_paths,
        uses_appintents,
        use_incremental,
        emit_interface,
        underlying_module_digest,
        dep_frameworks_digest,
        xcframework_digests,
        whole_key,
        swift_file_digests,
        inc_dir,
        state_path,
        lookup_dirs,
    };
    Ok((cctx, inputs))
}

fn assemble_base_flags(
    cctx: &SwiftCompileContext<'_>,
    opt_flag: String,
    is_lib: bool,
    has_main_swift: bool,
) -> Result<Vec<String>> {
    let spec = cctx.spec;
    let target = spec.target;
    let tc = cctx.ctx.tc;

    let filtered_other_swift_flags =
        if let Some(other_sf) = target.build_settings.get("OTHER_SWIFT_FLAGS") {
            let extra_sf: Vec<String> = split_shell_words(other_sf)
                .into_iter()
                .filter(|t| {
                    !t.is_empty()
                        && t != "$(inherited)"
                        && t != "-whole-module-optimization"
                        && t != "-wmo"
                })
                .collect();
            validate_compiler_flags(&extra_sf)?;
            validate_direct_flags_with_policy(
                &extra_sf,
                crate::flag_policy::FlagDialect::Swift,
                spec.source_root,
                cctx.ctx.flag_policy,
                "OTHER_SWIFT_FLAGS",
            )?;
            let provided_mods =
                collect_provided_dep_module_names(spec.dep_framework_dirs, spec.dep_modulemaps);
            filter_duplicate_pod_modulemap_flags(&extra_sf, &provided_mods, true)
        } else {
            Vec::new()
        };

    let xcf_swiftc_flags: Vec<String> = spec
        .resolved_xcframeworks
        .iter()
        .flat_map(|xcf| xcf.compiler_flags_swiftc())
        .collect();
    let testing_flags = if cctx.is_unit_test {
        testing_swift_flags(tc)
    } else {
        Vec::new()
    };

    let macro_plugin_flags = swiftc_load_plugin_executable_args(spec.target_macro_plugins);
    Ok(build_xcode_swift_base_flags_pure(
        &XcodeSwiftBaseFlagsSpec {
            triple: spec.triple,
            sdk_path: &tc.sdk_path,
            developer_dir: Some(&tc.developer_dir),
            module_name: &target.module_name,
            build_settings: &target.build_settings,
            opt_flag: &opt_flag,
            llvm_lto: cctx.llvm_lto,
            emit_debug_info: spec.emit_debug_info,
            enable_testing: cctx.enable_testing,
            app_ext_api_only: cctx.app_ext_api_only,
            is_unit_test: cctx.is_unit_test,
            is_lib,
            has_main_swift,
            testing_swift_flags: &testing_flags,
            filtered_other_swift_flags: &filtered_other_swift_flags,
            extra_c_defs: spec.extra_c_defs,
            xcf_swiftc_flags: &xcf_swiftc_flags,
            host_plugin_flags: spec.host_plugin_flags,
            macro_plugin_flags: &macro_plugin_flags,
        },
    ))
}

fn resolve_work_root_parent<'a>(
    ctx: &'a DirectBuildCtx<'_>,
    target_work_dir: &'a Path,
) -> &'a Path {
    ctx.work_root_from_mat_dir()
        .or_else(|| {
            target_work_dir.ancestors().find_map(|p| {
                let name = p.file_name().and_then(|s| s.to_str())?;
                (name == "targets" || name == "products")
                    .then(|| p.parent())
                    .flatten()
            })
        })
        .or_else(|| {
            target_work_dir
                .ancestors()
                .find(|p| p.file_name().and_then(|s| s.to_str()) == Some("direct-build"))
        })
        .unwrap_or_else(|| {
            target_work_dir
                .parent()
                .and_then(|p| p.parent())
                .unwrap_or(target_work_dir)
        })
}

pub(super) fn build_swift_target_action_breakdown(
    cctx: &SwiftCompileContext<'_>,
    inputs: &PreparedSwiftInputs,
    kind: ActionKind,
    pcm_hash: Option<String>,
    outcome: ActionCacheOutcome,
) -> ActionKeyBreakdown {
    let spec = cctx.spec;
    let ctx = cctx.ctx;
    let tc_domain = ctx.tc_domain().copied().unwrap_or([0u8; 32]);
    let work_root_parent = resolve_work_root_parent(ctx, spec.target_work_dir);
    let roots = NormalizationRoots::from_roots(NormalizationRootPaths {
        source_root: Some(spec.source_root),
        work_root: Some(work_root_parent),
        cache_dir: Some(ctx.cache_dir),
        global_cache_dir: ctx.global_cache_dir,
        mat_dir: ctx.mat_dir,
        shared_module_cache: Some(ctx.shared_module_cache),
        ..Default::default()
    });

    let mut source_inputs = BTreeMap::new();
    for ((rel, _), (dig, _)) in inputs
        .swift_paths_sorted
        .iter()
        .zip(&inputs.swift_file_digests)
    {
        source_inputs.insert(rel.clone(), hex::encode(dig));
    }

    let mut upstream_abi = BTreeMap::new();
    let hdr_fp = fingerprint_header_dirs_memoized(
        spec.effective_header_dirs,
        spec.source_root,
        ctx.hdr_dir_cache,
        ctx.stat_cache,
    );
    upstream_abi.insert("headers".to_string(), hex::encode(hdr_fp));
    if let Some(bh) = cctx.effective_bridging_header
        && let Ok((_, d)) = ctx.stat_cache.hash_file(bh)
    {
        upstream_abi.insert("bridging_header".to_string(), hex::encode(d));
    }
    for (mname, smod_dir, abi_opt) in spec.dep_swiftmodules {
        let dig_hex = if let Some(d) = abi_opt {
            hex::encode(d)
        } else {
            hex::encode(hash_swiftmodule_dir_stat_cached(
                mname,
                smod_dir,
                ctx.stat_cache,
            ))
        };
        upstream_abi.insert(format!("dep_swiftmodule:{mname}"), dig_hex);
    }
    for mm in spec.dep_modulemaps {
        if let Some(d) = hash_modulemap_normalized(mm, ctx.stat_cache) {
            let label = normalize_breakdown_arg(&mm.display().to_string(), &roots);
            upstream_abi.insert(format!("dep_modulemap:{label}"), hex::encode(d));
        }
    }
    if let Some(d) = inputs.underlying_module_digest {
        upstream_abi.insert("underlying_fw".to_string(), hex::encode(d));
    }
    if let Some(d) = inputs.dep_frameworks_digest {
        upstream_abi.insert("dep_frameworks".to_string(), hex::encode(d));
    }
    for (idx, d) in inputs.xcframework_digests.iter().enumerate() {
        upstream_abi.insert(format!("xcf:{idx}"), hex::encode(d));
    }
    for (idx, h) in inputs.macro_digests.iter().enumerate() {
        upstream_abi.insert(format!("macro:{idx}"), h.clone());
    }
    if let Some(cp) = ctx.cocoapods_state_digest {
        upstream_abi.insert("cocoapods_state".to_string(), hex::encode(cp));
    }

    let mut argv_for_key = inputs.base_flags.clone();
    argv_for_key.push(if inputs.use_incremental {
        "-incremental".to_string()
    } else {
        "-whole-module-optimization".to_string()
    });
    if inputs.emit_interface {
        argv_for_key.push("-emit-module-interface".to_string());
    }
    if let Some(objc_hdr) = spec.objc_header_name {
        argv_for_key.push("-emit-objc-header-path".to_string());
        argv_for_key.push(objc_hdr.to_string());
    }

    build_swift_action_breakdown(SwiftBreakdownSpec {
        action_id: format!("swift:{}:{}", spec.target.name, spec.target.module_name),
        target_name: &spec.target.name,
        kind,
        tool_ver: format_tool_ver_from_tc(ctx.tc, &tc_domain),
        argv_for_key: &argv_for_key,
        roots: &roots,
        source_inputs,
        upstream_abi,
        pcm_hash,
        precomputed_digest: Some(inputs.whole_key.clone()),
        outcome,
    })
}

/// Materialize worktree-independent dependency directories, sync shadow sources, assemble the
/// incremental OFM table, and run optional explicit-module scanning after a whole-target CAS miss.
pub(super) fn prepare_swift_workdir(
    cctx: &SwiftCompileContext<'_>,
    inputs: &PreparedSwiftInputs,
) -> Result<PreparedSwiftWorkdir> {
    let spec = cctx.spec;
    let ctx = cctx.ctx;
    let target = spec.target;
    let inc_dir = &inputs.inc_dir;

    fs::create_dir_all(inc_dir)?;
    let shadow_src_abs = inc_dir.join(".src");
    fs::create_dir_all(&shadow_src_abs)?;
    fs::create_dir_all(inc_dir.join("objs"))?;
    fs::create_dir_all(inc_dir.join("deps"))?;
    fs::create_dir_all(inc_dir.join("swiftmod"))?;
    fs::create_dir_all(inc_dir.join("gen"))?;
    if inputs.uses_appintents {
        fs::create_dir_all(inc_dir.join("consts"))?;
    }

    let prev_state: SwiftIncState = fs::read_to_string(&inputs.state_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    // Before anything below rewrites `.src`, `objs/`, or driver state, record a state that
    // vouches only for what this compile leaves untouched, so a failed or killed compile is never
    // trusted by the next build.
    let current_hashes: BTreeMap<&str, String> = inputs
        .swift_paths_sorted
        .iter()
        .zip(&inputs.swift_file_digests)
        .map(|((rel, _), (digest, _))| (rel.as_str(), hex::encode(digest)))
        .collect();
    let active_variant_id = ctx.variant().id();
    let variant_changed = prev_state
        .variant_id
        .as_deref()
        .is_some_and(|prev_vid| prev_vid != active_variant_id.as_str());
    if variant_changed {
        let _ = fs::remove_file(inc_dir.join("master.priors"));
    }
    mark_swift_state_in_flight(&inputs.state_path, &prev_state, &current_hashes)?;

    let priors_mtime = fs::metadata(inc_dir.join("master.priors"))
        .ok()
        .and_then(|m| m.modified().ok());
    let older_than_priors =
        priors_mtime.map(|pm| pm.checked_sub(Duration::from_secs(2)).unwrap_or(UNIX_EPOCH));

    let StagedDepSwiftmodules {
        mut new_dep_hashes,
        mut dep_search_args,
        staged_inc_deps_dir,
    } = stage_dep_swiftmodules(
        spec.dep_swiftmodules,
        spec.dep_framework_dirs,
        ctx.global_cache_dir.unwrap_or(ctx.cache_dir),
        ctx.stat_cache,
    )?;

    let work_root_parent = resolve_work_root_parent(ctx, spec.target_work_dir);
    let normalizer = DepPathNormalizer::new(
        spec.source_root,
        Some(spec.source_root),
        Some(work_root_parent),
        ctx.cache_dir,
        ctx.tc,
        ctx.shared_module_cache,
    )
    .with_global_cache_dir(ctx.global_cache_dir)
    .with_source_packages_dirs(ctx.source_packages_dirs);

    let mut all_mm_unchanged = stage_dep_modulemaps(
        cctx,
        &prev_state,
        work_root_parent,
        &normalizer,
        &mut new_dep_hashes,
        &mut dep_search_args,
    )?;

    let mut sorted_fw_dirs: Vec<&PathBuf> = spec.dep_framework_dirs.iter().collect();
    sorted_fw_dirs.sort();
    sorted_fw_dirs.dedup();
    for fw_dir in sorted_fw_dirs {
        let fw_str = fw_dir.display().to_string();
        dep_search_args.push("-F".into());
        dep_search_args.push(fw_str.clone());
        dep_search_args.push("-Xcc".into());
        dep_search_args.push(format!("-F{fw_str}"));
    }

    if let Some(d) = inputs.underlying_module_digest {
        let h = hex::encode(d);
        if prev_state
            .dep_hashes
            .get("__underlying_fw")
            .map(String::as_str)
            != Some(h.as_str())
        {
            all_mm_unchanged = false;
            // Bump staged underlying modulemap mtime past `master.priors` so `swiftc -incremental`
            // reloads changed underlying ObjC headers even when edited within the same second.
            if let (Some(pm), Some(fw_parent)) = (priors_mtime, spec.underlying_framework_dir) {
                let mm_file = fw_parent
                    .join(format!("{}.framework", target.product_name))
                    .join("Modules/module.modulemap");
                if mm_file.is_file() {
                    set_path_mtime(&mm_file, pm + Duration::from_secs(1), true);
                }
            }
        }
        new_dep_hashes.insert("__underlying_fw".to_string(), h);
    }
    if let Some(d) = inputs.dep_frameworks_digest {
        let h = hex::encode(d);
        if prev_state.dep_hashes.get("__dep_fws").map(String::as_str) != Some(h.as_str()) {
            all_mm_unchanged = false;
            // Dependents NEVER mutate another target's staged `Modules/module.modulemap` mtime
            // (doing so across parallel dependents races with Clang's shared implicit PCM cache).
            // When an upstream framework's headers/modulemap digest actually changes, drop ONLY this
            // target's own incremental priors file so `swiftc -incremental` recompiles cleanly even
            // within a 1-second timestamp window.
            if prev_state.dep_hashes.contains_key("__dep_fws") {
                let _ = fs::remove_file(inc_dir.join("master.priors"));
            }
        }
        new_dep_hashes.insert("__dep_fws".to_string(), h);
    }

    let wt_link = inc_dir.join(".wt");
    ensure_symlink(spec.source_root, &wt_link)?;
    if all_mm_unchanged && let Some(older) = older_than_priors {
        set_path_mtime(&wt_link, older, false);
    }

    let header_and_bridge_args = build_header_and_bridge_args(cctx);
    let SyncedSwiftSources {
        new_file_hashes,
        rel_swift_inputs,
        object_rel_paths,
        const_values_rel_paths,
        active_dep_rels,
        ofm,
    } = sync_shadow_sources_and_ofm(cctx, inputs, &prev_state, priors_mtime, older_than_priors)?;

    let swiftmodule_rel = spec
        .emit_module
        .then(|| format!("swiftmod/{}.swiftmodule", target.module_name));
    let objc_header_rel = spec.objc_header_name.map(|h| format!("gen/{h}"));

    let max_j = spec.jobs_override.unwrap_or_else(effective_jobs).max(1);
    let min_j = (max_j / 2).clamp(1, 6.min(max_j));

    let mut driver_common = inputs.base_flags.clone();
    driver_common.push("-file-compilation-dir".into());
    driver_common.push(spec.source_root.display().to_string());
    driver_common.push("-module-cache-path".into());
    driver_common.push(ctx.shared_module_cache.display().to_string());
    driver_common.extend(header_and_bridge_args.iter().cloned());
    driver_common.extend(dep_search_args.iter().cloned());

    let base_fe_common = lower_swiftc_to_frontend_common(
        &driver_common,
        ctx.tc.sdk_target(),
        &ctx.tc.sdk_version,
        spec.emit_debug_info,
        ctx.session_file.filter(|p| p.is_file()),
        &ctx.tc.frontend_plugin_args,
    );

    let target_explicit_dir = spec.target_work_dir.join("explicit-mods");
    let clean_swift_input_strs: Vec<String> = rel_swift_inputs
        .iter()
        .map(|(_, clean_in, _)| clean_in.clone())
        .collect();
    let overlay_scope = format!(
        "target:{}:{}:{}",
        spec.source_root.display(),
        target.module_name,
        spec.target_work_dir.display()
    );
    let vfs_overlay_path = inputs.resolved_sources.emit_overlay_for_compile_inputs(
        ctx.cache_dir,
        &overlay_scope,
        &shadow_src_abs,
        &clean_swift_input_strs,
    )?;
    let virtual_source_map = inputs.resolved_sources.has_virtual().then(|| {
        inputs
            .resolved_sources
            .shadow_map_for_inputs(&shadow_src_abs, &clean_swift_input_strs)
    });
    let prepared_explicit: Option<PreparedExplicitModules> = if explicit_modules_enabled()
        && ctx.tc.swift_frontend_bin.is_some()
        && !clean_swift_input_strs.is_empty()
    {
        match prepare_explicit_modules(
            &ExplicitModulesRequest {
                module_name: &target.module_name,
                source_root: spec.source_root,
                repo_root: Some(spec.source_root),
                work_root: Some(work_root_parent),
                target_explicit_dir: &target_explicit_dir,
                fe_common_args: &base_fe_common,
                swift_inputs: &clean_swift_input_strs,
                compile_cwd: &shadow_src_abs,
                virtual_source_map: virtual_source_map.as_ref(),
            },
            ctx,
        ) {
            Ok(prep) => Some(prep),
            Err(err) => {
                record_explicit_module_fallback(&target.name, &err, ctx.counters);
                wait_pcm_ready(ctx.pcm_gate);
                None
            }
        }
    } else {
        wait_pcm_ready(ctx.pcm_gate);
        None
    };

    Ok(PreparedSwiftWorkdir {
        shadow_src_abs,
        wt_link,
        prev_state,
        priors_mtime,
        new_dep_hashes,
        dep_search_args,
        staged_inc_deps_dir,
        all_mm_unchanged,
        header_and_bridge_args,
        new_file_hashes,
        rel_swift_inputs,
        clean_swift_input_strs,
        object_rel_paths,
        const_values_rel_paths,
        active_dep_rels,
        ofm,
        swiftmodule_rel,
        objc_header_rel,
        max_j,
        min_j,
        base_fe_common,
        vfs_overlay_path,
        prepared_explicit,
        normalizer: Some(normalizer),
    })
}

struct StagedDepSwiftmodules {
    new_dep_hashes: BTreeMap<String, String>,
    dep_search_args: Vec<String>,
    staged_inc_deps_dir: Option<PathBuf>,
}

/// Materialize imported `.swiftmodule` dependencies into a worktree-independent, content-addressed
/// directory `<cache_dir>/inc-deps/<deps_bundle_key>/` and pass `-I <shared_inc_deps_dir>`.
///
/// Modules already provided as framework bundles inside `dep_framework_dirs`
/// (`<fw_dir>/<Mod>.framework/Modules/<Mod>.swiftmodule/`) are still hashed into `new_dep_hashes`
/// for incremental invalidation, but are NOT staged into `-I` so `swiftc` imports them via `-F`
/// as framework modules and emits `LC_LINKER_OPTION: -framework <Mod>` (matching Xcode 27.2).
fn stage_dep_swiftmodules(
    dep_swiftmodules: &[(String, PathBuf, Option<[u8; 32]>)],
    dep_framework_dirs: &[PathBuf],
    cache_dir: &Path,
    stat_cache: &StatHashCache,
) -> Result<StagedDepSwiftmodules> {
    let mut new_dep_hashes = BTreeMap::new();
    let mut dep_files_to_stage: Vec<(String, PathBuf, String)> = Vec::new();
    for (mname, smod_dir, _) in dep_swiftmodules {
        let provided_as_framework = dep_framework_dirs.iter().any(|fw_dir| {
            fw_dir
                .join(format!("{mname}.framework/Modules/{mname}.swiftmodule"))
                .is_dir()
        });
        for ext in ["swiftmodule", "swiftdoc", "swiftsourceinfo"] {
            let fname = format!("{mname}.{ext}");
            let src = smod_dir.join(&fname);
            if src.is_file() {
                let (_, d) = stat_cache.hash_file(&src)?;
                let h = hex::encode(d);
                new_dep_hashes.insert(fname.clone(), h.clone());
                if !provided_as_framework {
                    dep_files_to_stage.push((fname, src, h));
                }
            }
        }
    }
    dep_files_to_stage.sort_by(|a, b| a.0.cmp(&b.0));
    dep_files_to_stage.dedup_by(|a, b| a.0 == b.0);

    let mut dep_search_args: Vec<String> = Vec::new();
    let mut staged_inc_deps_dir: Option<PathBuf> = None;
    if !dep_files_to_stage.is_empty() {
        let mut dh = Sha256::new();
        dh.update(b"xcloom-inc-deps-v1\0");
        for (fname, _, h) in &dep_files_to_stage {
            dh.update(fname.as_bytes());
            dh.update(b"\0");
            dh.update(h.as_bytes());
            dh.update(b"\0");
        }
        let deps_bundle_key = hex::encode(dh.finalize());
        let shared_inc_deps_dir = cache_dir.join("inc-deps").join(&deps_bundle_key);
        ensure_staged_dir(
            &shared_inc_deps_dir,
            |dir| {
                dep_files_to_stage
                    .iter()
                    .all(|(fname, _, _)| dir.join(fname).is_file())
            },
            |stage| {
                for (fname, src, _) in &dep_files_to_stage {
                    clone_or_copy_entry(src, &stage.join(fname))?;
                }
                Ok(())
            },
        )?;
        dep_search_args.push("-I".into());
        dep_search_args.push(shared_inc_deps_dir.display().to_string());
        staged_inc_deps_dir = Some(shared_inc_deps_dir);
    }
    Ok(StagedDepSwiftmodules {
        new_dep_hashes,
        dep_search_args,
        staged_inc_deps_dir,
    })
}

/// Materialize dependency modulemaps into worktree-independent directories under
/// `<cache_dir>/inc-mm/` (or `<target_work_dir>/inc-mm/` when containing worktree symlinks).
fn stage_dep_modulemaps(
    cctx: &SwiftCompileContext<'_>,
    prev_state: &SwiftIncState,
    work_root_parent: &Path,
    normalizer: &DepPathNormalizer,
    new_dep_hashes: &mut BTreeMap<String, String>,
    dep_search_args: &mut Vec<String>,
) -> Result<bool> {
    let spec = cctx.spec;
    let ctx = cctx.ctx;
    let cache_dir = ctx.global_cache_dir.unwrap_or(ctx.cache_dir);
    let mut sorted_mms: Vec<(String, String, &PathBuf)> = spec
        .dep_modulemaps
        .iter()
        .filter(|mm| mm.is_file())
        .map(|mm| {
            let leaf = mm
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("module.modulemap")
                .to_string();
            let parent_leaf = mm
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            (format!("{parent_leaf}__{leaf}"), leaf, mm)
        })
        .collect();
    sorted_mms.sort_by(|a, b| a.0.cmp(&b.0));
    sorted_mms.dedup_by(|a, b| a.2 == b.2);

    let mut all_mm_unchanged = !prev_state.dep_hashes.is_empty()
        && new_dep_hashes
            .iter()
            .all(|(k, v)| prev_state.dep_hashes.get(k) == Some(v));

    if sorted_mms.is_empty() {
        return Ok(all_mm_unchanged);
    }

    let mut mh = Sha256::new();
    mh.update(b"xcloom-inc-mm-v3\0");
    let spm_mm_root = cache_dir.join("spm-mm");
    let local_spm_mm_root = ctx.cache_dir.join("spm-mm");
    let mut direct_mm_paths: Vec<&PathBuf> = Vec::new();
    let mut static_mm_entries: Vec<(String, String, &PathBuf)> = Vec::new();
    let mut mm_stage_specs: Vec<MmSlotSpec<'_>> = Vec::new();
    for (idx, (_tag_name, leaf, mm)) in sorted_mms.iter().enumerate() {
        let (_, d) = ctx.stat_cache.hash_file(mm)?;
        let is_shared_spm_mm = mm.starts_with(&spm_mm_root) || mm.starts_with(&local_spm_mm_root);
        let is_ephemeral_synth = !is_shared_spm_mm && mm.starts_with(work_root_parent);
        let is_static_mod_dir = is_ephemeral_synth
            && matches!(
                mm.parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str()),
                Some("static-mod" | "objc")
            );
        let combined_h = if is_static_mod_dir {
            let mut sh = Sha256::new();
            sh.update(d);
            if let Some(parent) = mm.parent() {
                sh.update(ctx.stat_cache.hash_dir_headers(parent));
            }
            hex::encode(sh.finalize())
        } else {
            hex::encode(d)
        };
        let mk = format!("__mm:{idx:03}:{leaf}");
        if prev_state.dep_hashes.get(&mk).map(String::as_str) != Some(combined_h.as_str()) {
            all_mm_unchanged = false;
        }
        new_dep_hashes.insert(mk, combined_h.clone());
        if is_shared_spm_mm {
            // Already materialized in a canonical, immutable `<cache_dir>/spm-mm/<sha256>/`
            // directory shared across every target and worktree — pass directly so Clang
            // always resolves the exact same path & inode across cached `.swiftmodule`s.
            direct_mm_paths.push(*mm);
        } else if is_static_mod_dir {
            static_mm_entries.push((combined_h, leaf.clone(), *mm));
        } else {
            let slot_idx = mm_stage_specs.len();
            mh.update((slot_idx as u64).to_le_bytes());
            mh.update(leaf.as_bytes());
            mh.update(b"\0");
            mh.update(combined_h.as_bytes());
            mh.update(b"\0");
            if !is_ephemeral_synth && let Some(parent) = mm.parent() {
                mh.update(normalizer.normalize_search_dir(parent).as_bytes());
            }
            mh.update(b"\0");
            mm_stage_specs.push((slot_idx, leaf.clone(), *mm, is_ephemeral_synth));
        }
    }

    for mm in &direct_mm_paths {
        dep_search_args.push("-Xcc".into());
        dep_search_args.push(format!("-fmodule-map-file={}", mm.display()));
        if let Some(parent) = mm.parent() {
            dep_search_args.push("-I".into());
            dep_search_args.push(parent.display().to_string());
            dep_search_args.push("-Xcc".into());
            dep_search_args.push(format!("-I{}", parent.display()));
        }
    }
    for (combined_h, leaf, mm) in &static_mm_entries {
        let shared_static_dir = stage_static_mm_dir(cache_dir, combined_h, leaf, mm)?;
        dep_search_args.push("-Xcc".into());
        dep_search_args.push(format!(
            "-fmodule-map-file={}/{leaf}",
            shared_static_dir.display()
        ));
        dep_search_args.push("-I".into());
        dep_search_args.push(shared_static_dir.display().to_string());
        dep_search_args.push("-Xcc".into());
        dep_search_args.push(format!("-I{}", shared_static_dir.display()));
    }
    if !mm_stage_specs.is_empty() {
        let mm_key = hex::encode(mh.finalize());
        // Keep directories containing absolute worktree symlinks scoped to `target_work_dir`
        // so removing a worktree never leaks dangling symlinks inside shared `cache_dir/inc-mm/`.
        let has_worktree_symlink = mm_stage_specs
            .iter()
            .any(|(_, _, _, is_ephemeral_synth)| !*is_ephemeral_synth);
        let mm_parent = if has_worktree_symlink {
            spec.target_work_dir.join("inc-mm")
        } else {
            cache_dir.join("inc-mm")
        };
        let shared_mm_dir = mm_parent.join(&mm_key);
        stage_mm_slots(&shared_mm_dir, &mm_stage_specs)?;
        for (slot_idx, leaf, _, _) in &mm_stage_specs {
            let slot_abs = shared_mm_dir.join(format!("{slot_idx:03}"));
            dep_search_args.push("-Xcc".into());
            dep_search_args.push(format!("-fmodule-map-file={}/{leaf}", slot_abs.display()));
            dep_search_args.push("-I".into());
            dep_search_args.push(slot_abs.display().to_string());
            dep_search_args.push("-Xcc".into());
            dep_search_args.push(format!("-I{}", slot_abs.display()));
        }
    }

    Ok(all_mm_unchanged)
}

/// One `NNN` slot of a staged modulemap directory: `(slot index, modulemap file name, modulemap,
/// copied)`. A copied slot is a directory holding a copy of the modulemap; any other slot is a
/// symlink to the modulemap's directory, so the headers next to it resolve too.
type MmSlotSpec<'a> = (usize, String, &'a PathBuf, bool);

/// Make `dir` the staged modulemap directory for `slots`.
///
/// The directory name is a hash of the slots with worktree and SwiftPM roots normalized away
/// (`DepPathNormalizer::normalize_search_dir`), so it stays the same when a checkout moves: the
/// `SourcePackages` tree a reused VM purges and restores at `SourcePackages.xcloom-checkouts`,
/// or another worktree's source root. A symlink slot still names the old absolute directory
/// then, so a slot is reused only while it points at this build's modulemap directory, and
/// repointed otherwise. A reused VM's builds failed on every run with `module map file
/// '<dir>/000/module.modulemap' not found` while `.ready` alone was trusted.
fn stage_mm_slots(dir: &Path, slots: &[MmSlotSpec<'_>]) -> Result<()> {
    ensure_staged_dir(
        dir,
        |dir| mm_slots_current(dir, slots),
        |stage| {
            for (slot_idx, leaf, mm, copied) in slots {
                let slot = stage.join(format!("{slot_idx:03}"));
                if *copied {
                    fs::create_dir_all(&slot)?;
                    clone_or_copy_entry(mm, &slot.join(leaf))?;
                } else if let Some(parent) = mm.parent() {
                    ensure_symlink(parent, &slot)?;
                }
            }
            Ok(())
        },
    )
}

/// Every slot of `dir` is what `slots` asks for now: a copied slot is a real directory holding
/// its modulemap, a linked slot links to the modulemap's current directory, and the modulemap
/// resolves through it.
fn mm_slots_current(dir: &Path, slots: &[MmSlotSpec<'_>]) -> bool {
    slots.iter().all(|(slot_idx, leaf, mm, copied)| {
        let slot = dir.join(format!("{slot_idx:03}"));
        let link = fs::read_link(&slot);
        let shape_ok = if *copied {
            link.is_err()
        } else {
            mm.parent()
                .is_some_and(|parent| link.as_deref().ok() == Some(parent))
        };
        shape_ok && slot.join(leaf).is_file()
    })
}

/// Copy the directory of a synthesized `static-mod` / `objc` modulemap (the modulemap and the
/// headers next to it) into `<cache_dir>/inc-mm/static-<combined_h>/`; returns that directory.
fn stage_static_mm_dir(
    cache_dir: &Path,
    combined_h: &str,
    leaf: &str,
    mm: &Path,
) -> Result<PathBuf> {
    let dir = cache_dir
        .join("inc-mm")
        .join(format!("static-{combined_h}"));
    ensure_staged_dir(
        &dir,
        |dir| dir.join(leaf).is_file(),
        |stage| {
            if let Some(parent) = mm.parent() {
                let mut rel_files: Vec<(String, PathBuf)> = Vec::new();
                collect_dir_files_sorted(parent, "", &mut rel_files)?;
                for (rel, src_file) in rel_files {
                    let dst_file = stage.join(&rel);
                    if let Some(dp) = dst_file.parent() {
                        fs::create_dir_all(dp)?;
                    }
                    clone_or_copy_file_deref(&src_file, &dst_file)?;
                }
            }
            Ok(())
        },
    )?;
    Ok(dir)
}

/// Keep the staged directory `dir` when it has `.ready` and `is_complete` accepts it; otherwise
/// build it again: `fill` a private stage next to it, mark it `.ready`, move the old `dir` aside
/// and publish the stage in its place.
///
/// `.ready` alone proves only that the directory was complete once: a symlink in it can dangle
/// after its target was purged, or name a checkout that has since moved. The old directory is
/// moved aside before publishing because the sealed publish keeps an entry whose seal still
/// matches, and a seal records a symlink's text, not whether its target exists.
fn ensure_staged_dir(
    dir: &Path,
    is_complete: impl Fn(&Path) -> bool,
    fill: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let ready = |d: &Path| d.join(".ready").is_file() && is_complete(d);
    if ready(dir) {
        return Ok(());
    }
    let parent = dir
        .parent()
        .ok_or_else(|| anyhow::anyhow!("staged directory {} has no parent", dir.display()))?;
    let seq = || NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage = parent.join(format!(".stage-{}-{}", std::process::id(), seq()));
    fs::create_dir_all(&stage)?;
    let filled = fill(&stage).and_then(|()| Ok(fs::write(stage.join(".ready"), b"ok")?));
    if let Err(e) = filled {
        let _ = fs::remove_dir_all(&stage);
        return Err(e);
    }
    // Another build of the same target may have repaired it meanwhile.
    if !ready(dir) && dir.symlink_metadata().is_ok() {
        let aside = parent.join(format!(".stale-{}-{}", std::process::id(), seq()));
        match fs::rename(dir, &aside) {
            Ok(()) => {
                let _ = fs::remove_dir_all(&aside);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                let _ = fs::remove_dir_all(&stage);
                return Err(e)
                    .with_context(|| format!("moving incomplete {} aside", dir.display()));
            }
        }
    }
    let commit_res = atomic_commit_dir_to_cas(&stage, dir, PublishMeta::default());
    let _ = fs::remove_dir_all(&stage);
    commit_res
}

fn build_header_and_bridge_args(cctx: &SwiftCompileContext<'_>) -> Vec<String> {
    let spec = cctx.spec;
    let mut header_and_bridge_args: Vec<String> = Vec::new();
    if let Some(fw_parent) = spec.underlying_framework_dir {
        let fw_str = fw_parent.display().to_string();
        header_and_bridge_args.push("-import-underlying-module".into());
        header_and_bridge_args.push("-F".into());
        header_and_bridge_args.push(fw_str.clone());
        header_and_bridge_args.push("-Xcc".into());
        header_and_bridge_args.push(format!("-F{fw_str}"));
    } else if let Some(bh) = cctx.effective_bridging_header
        && bh.is_file()
    {
        let rel = display_rel(bh, spec.source_root);
        let mapped = if Path::new(&rel).is_absolute() {
            bh.display().to_string()
        } else {
            format!("../.wt/{rel}")
        };
        header_and_bridge_args.push("-import-objc-header".into());
        header_and_bridge_args.push(mapped);
    }
    let (angle_hdrs, quote_hdrs) = crate::pbxproj_build::partition_header_search_dirs(
        spec.target,
        spec.source_root,
        spec.effective_header_dirs,
    );
    let map_hdr = |hd: &PathBuf| {
        let rel = display_rel(hd, spec.source_root);
        let mapped = if rel == "." || rel.is_empty() {
            "../.wt".to_string()
        } else if Path::new(&rel).is_absolute() {
            hd.display().to_string()
        } else {
            format!("../.wt/{rel}")
        };
        (rel, mapped)
    };
    let mut sorted_quote: Vec<(String, String, &PathBuf)> = quote_hdrs
        .iter()
        .map(|hd| {
            let (rel, mapped) = map_hdr(hd);
            (rel, mapped, hd)
        })
        .collect();
    sorted_quote.sort_by(|a, b| a.0.cmp(&b.0));
    sorted_quote.dedup_by(|a, b| a.2 == b.2);
    for (_, mapped, _) in sorted_quote {
        header_and_bridge_args.push("-Xcc".into());
        header_and_bridge_args.push("-iquote".into());
        header_and_bridge_args.push("-Xcc".into());
        header_and_bridge_args.push(mapped);
    }
    let mut sorted_hdrs: Vec<(String, String, &PathBuf)> = angle_hdrs
        .iter()
        .map(|hd| {
            let (rel, mapped) = map_hdr(hd);
            (rel, mapped, hd)
        })
        .collect();
    sorted_hdrs.sort_by(|a, b| a.0.cmp(&b.0));
    sorted_hdrs.dedup_by(|a, b| a.2 == b.2);
    for (_, mapped, _) in sorted_hdrs {
        header_and_bridge_args.push("-I".into());
        header_and_bridge_args.push(mapped.clone());
        header_and_bridge_args.push("-Xcc".into());
        header_and_bridge_args.push(format!("-I{mapped}"));
    }
    header_and_bridge_args
}

struct SyncedSwiftSources {
    new_file_hashes: BTreeMap<String, String>,
    rel_swift_inputs: Vec<(String, String, String)>,
    object_rel_paths: Vec<String>,
    const_values_rel_paths: Vec<String>,
    active_dep_rels: BTreeSet<String>,
    ofm: serde_json::Map<String, serde_json::Value>,
}

fn sync_shadow_sources_and_ofm(
    cctx: &SwiftCompileContext<'_>,
    inputs: &PreparedSwiftInputs,
    prev_state: &SwiftIncState,
    priors_mtime: Option<SystemTime>,
    older_than_priors: Option<SystemTime>,
) -> Result<SyncedSwiftSources> {
    let inc_dir = &inputs.inc_dir;
    let swift_paths_sorted = &inputs.swift_paths_sorted;
    let swift_file_digests = &inputs.swift_file_digests;
    let is_unit_test = cctx.is_unit_test;

    let mut new_file_hashes = BTreeMap::new();
    let mut rel_swift_inputs: Vec<(String, String, String)> =
        Vec::with_capacity(swift_paths_sorted.len());
    let mut object_rel_paths: Vec<String> = Vec::new();
    let mut const_values_rel_paths: Vec<String> = Vec::new();
    let mut active_dep_rels: BTreeSet<String> = BTreeSet::new();
    let mut ofm = serde_json::Map::new();
    ofm.insert(
        String::new(),
        serde_json::json!({ "swift-dependencies": "../master.swiftdeps" }),
    );

    let active_rels: BTreeSet<&str> = swift_paths_sorted.iter().map(|(r, _)| r.as_str()).collect();
    for old_rel in prev_state.file_hashes.keys() {
        if !active_rels.contains(old_rel.as_str()) {
            let _ = fs::remove_file(inc_dir.join(".src").join(old_rel));
        }
    }

    // Pre-create unique shadow parent directories once, then sync all Swift shadow files in
    // parallel via APFS `clonefile(2)` (with `fs::copy` fallback), reusing the `(sha256, len)`
    // digests already computed by `compute_swift_target_cache_key_fast`.
    let mut shadow_parents: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_shadow_paths: std::collections::HashSet<PathBuf> =
        std::collections::HashSet::with_capacity(swift_paths_sorted.len());
    let mut all_shadow_disjoint = true;
    for (rel, _) in swift_paths_sorted {
        let shadow_abs = inc_dir.join(format!(".src/{}", rel.trim_start_matches('/')));
        if !seen_shadow_paths.insert(shadow_abs.clone()) {
            all_shadow_disjoint = false;
        }
        if let Some(p) = shadow_abs.parent() {
            shadow_parents.insert(p.to_path_buf());
        }
    }
    for p in shadow_parents {
        fs::create_dir_all(p)?;
    }

    let sync_one =
        |(idx, (rel, abs)): (usize, &(String, PathBuf))| -> Result<(String, String, String, String)> {
            let fhash = hex::encode(swift_file_digests[idx].0);
            let clean_rel = rel.trim_start_matches('/').to_string();
            let shadow_rel = format!(".src/{clean_rel}");
            let clean_rel = if is_unit_test && !rel.starts_with("__generated/") {
                abs.display().to_string()
            } else {
                clean_rel
            };
            let shadow_abs = inc_dir.join(&shadow_rel);
            let prev_h = prev_state.file_hashes.get(rel).map(String::as_str);
            if prev_h != Some(fhash.as_str()) || !shadow_abs.is_file() {
                sync_shadow_file_clone_if_changed(
                    abs,
                    &shadow_abs,
                    &fhash,
                    prev_h,
                    priors_mtime,
                )?;
            } else if let (Some(pm), Some(older)) = (priors_mtime, older_than_priors)
                && fs::metadata(&shadow_abs)
                    .and_then(|m| m.modified())
                    .is_ok_and(|mt| mt > pm)
            {
                set_path_mtime(&shadow_abs, older, true);
            }
            Ok((rel.clone(), fhash, clean_rel, shadow_rel))
        };
    let synced_files: Vec<(String, String, String, String)> = if all_shadow_disjoint {
        swift_paths_sorted
            .par_iter()
            .enumerate()
            .map(sync_one)
            .collect::<Result<Vec<_>>>()?
    } else {
        swift_paths_sorted
            .iter()
            .enumerate()
            .map(sync_one)
            .collect::<Result<Vec<_>>>()?
    };

    for (idx, (rel, fhash, clean_rel, shadow_rel)) in synced_files.into_iter().enumerate() {
        let abs = &swift_paths_sorted[idx].1;
        new_file_hashes.insert(rel.clone(), fhash);
        rel_swift_inputs.push((rel.clone(), clean_rel.clone(), shadow_rel));

        if inputs.use_incremental {
            let stem = abs.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
            let h8 = short_rel_path_hash8(&rel);
            let obj_rel = format!("objs/{h8}_{stem}.o");
            let dep_rel = format!("deps/{h8}_{stem}.swiftdeps");
            object_rel_paths.push(obj_rel.clone());
            active_dep_rels.insert(dep_rel.clone());
            let mut entry = serde_json::Map::new();
            entry.insert(
                "object".into(),
                serde_json::Value::String(format!("../{obj_rel}")),
            );
            if cctx.llvm_lto.is_enabled() {
                entry.insert(
                    "llvm-bc".into(),
                    serde_json::Value::String(format!("../{obj_rel}")),
                );
            }
            entry.insert(
                "swift-dependencies".into(),
                serde_json::Value::String(format!("../{dep_rel}")),
            );
            if inputs.uses_appintents {
                let cv_rel = format!("consts/{h8}_{stem}.swiftconstvalues");
                const_values_rel_paths.push(cv_rel.clone());
                entry.insert(
                    "const-values".into(),
                    serde_json::Value::String(format!("../{cv_rel}")),
                );
            }
            ofm.insert(clean_rel, serde_json::Value::Object(entry));
        }
    }

    Ok(SyncedSwiftSources {
        new_file_hashes,
        rel_swift_inputs,
        object_rel_paths,
        const_values_rel_paths,
        active_dep_rels,
        ofm,
    })
}

#[cfg(test)]
#[path = "prepare_tests.rs"]
mod tests;
