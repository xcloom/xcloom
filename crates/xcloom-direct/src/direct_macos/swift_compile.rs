//! Direct macOS Swift target compilation orchestrator (`compile_swift_target_direct*`).
//!
//! Coordinates four cohesive responsibilities:
//! - `swift_compile.rs`: public entrypoints, typed `SwiftCompileContext`, single-fire
//!   `Stage1Signal` guard, high-level orchestration, and compact `swiftc -c` fallback.
//! - `swift_compile/prepare.rs`: flag/input assembly, dep swiftmodule/modulemap staging,
//!   `DepPathNormalizer`, shadow source sync, OFM assembly, and explicit-module scan.
//! - `swift_compile/two_pass.rs`: Debug `-Onone` two-pass `swift-frontend` state machine
//!   (bridging PCH, CST incremental fast-path, cold overlap / bg leaf Stage-1, warm Stage-2).
//! - `swift_compile/cache_state.rs`: whole-target CAS probe/restore, diagnostics merge,
//!   `LocalObjStamp` table, atomic `state.json`, `deferred_bg_cas` commit, and `.wt` hygiene.

use super::action_plan::{
    build_swift_action_breakdown, build_swift_driver_invocation_pure,
    build_swift_frontend_emit_module_args_pure, build_xcode_swift_base_flags_pure,
    compute_explicit_args_pcm_hash, format_tool_ver_from_tc, lower_swiftc_to_frontend_common,
    normalize_breakdown_arg, plan_dynamic_swift_argv_for_prepared, ActionCacheOutcome,
    ActionKeyBreakdown, ActionKind, NormalizationRootPaths, NormalizationRoots, SwiftBreakdownSpec,
    SwiftDriverInvocationSpec, SwiftDriverMode, SwiftEmitModuleArgSpec, SwiftSourceReader,
    ToolKind, XcodeSwiftBaseFlagsSpec,
};
use super::appintents::{
    ensure_appintents_protocols_file, target_effective_paths_use_appintents_cached,
};
use super::cocoapods::{collect_provided_dep_module_names, filter_duplicate_pod_modulemap_flags};
use super::explicit_modules::{
    explicit_modules_enabled, prepare_explicit_modules, record_explicit_module_fallback,
    ExplicitModulesRequest, PreparedExplicitModules,
};
use super::keys::{
    atomic_commit_dir_to_cas, atomic_commit_dir_to_cas_excluding, collect_dir_files_sorted,
    compute_swift_target_cache_key_fast, drop_stale_search_args, fingerprint_xcframework_slice,
    hash_modulemap_normalized, hash_swiftmodule_dir_stat_cached, CasCounters, SwiftKeyInputs,
    SWIFT_2PASS_BUCKET, SWIFT_2PASS_COMMIT_EXCLUDES,
};
use super::objc_fw::fingerprint_framework_dirs;
use super::perfile_cas::{
    collect_own_swift_path_set, collect_tracked_swiftmodule_dirs, has_swift_perfile_artifact_key,
    load_swift_target_snapshot, lookup_swift_perfile_cas, mark_perfile_swift_env_seen,
    perfile_cas_enabled, perfile_swift_env_seen, record_swift_fastpath_artifact,
    record_swift_perfile_cas_with_meta, remove_swift_target_snapshot,
    restore_swift_objc_header_cas, restore_swift_perfile_by_key, save_swift_target_snapshot,
    store_swift_objc_header_cas, verify_swift_ext_deps_ref, DepPathNormalizer, SwiftPerFileEnv,
    SwiftPerFileMemo, SwiftRecordedFileMeta, SwiftSnapshotVariant, SwiftTargetSnapshot,
    SwiftTargetSnapshotFile,
};
use super::source_transform::ResolvedTargetSwiftSources;
use super::spm_build::fingerprint_header_dirs_memoized;
use super::swift_abi::{
    abi_pruning_enabled, compute_swift_module_abi_digest, diff_swift_file_cst,
    extract_swift_file_cst_summary, raw_swiftmodule_digest, ParsedSwiftAbiDescriptor,
    SwiftFileCstDiff, SwiftFileCstSummary,
};
use super::swift_batch::{run_swift_frontend_lpt_batches, SwiftFrontendBatchSpec};
use super::toolchain::{
    dedup_compiler_diagnostics, diagnostic_matches_source_rel, effective_jobs,
    parse_direct_compiler_warnings, perf_core_jobs, read_cached_sidecar_diagnostics,
    resolve_swift_lto_mode, resolve_swift_opt_flag, run_direct_tool_ctx,
    run_direct_tool_ctx_capture, run_direct_tool_with_sandbox_capture, set_path_mtime,
    target_application_extension_api_only, testing_swift_flags, validate_direct_flags_with_policy,
    wait_pcm_ready, LlvmLtoMode, NEXT_STAGE_SEQ,
};
use super::variant::append_vfsoverlay_args;
use super::DirectBuildCtx;
use crate::pbxproj_build::{
    display_rel, hash_swiftmodule_dir, split_shell_words, validate_compiler_flags, PbxSourceFile,
    ResolvedPbxTarget,
};
use crate::spm_graph::StatHashCache;
use crate::spm_macros::{swiftc_load_plugin_executable_args, CompiledHostMacroPlugin};
use crate::xcframework::ResolvedXcFrameworkSlice;
use anyhow::Result;
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::fs_clone::clone_or_copy_entry;

mod cache_state;
mod prepare;
mod two_pass;

use cache_state::{
    build_and_save_swift_target_snapshot, collect_local_obj_keys, compute_base_2pass_env_hex,
    compute_target_env_key, mark_swift_state_in_flight, prune_unlisted_rel_files,
    record_all_perfile_metas, run_bg_perfile_record_bundle, whole_target_cas_entry,
    write_state_json_atomic, BgPerFileBundle, PerFilePaths,
};
#[cfg(test)]
pub(super) use cache_state::{
    finalize_2pass_local_env_hex, local_obj_stamp_matches, outputs_from_swift_state,
    swift_state_covers_request, unit_test_key_tag, LocalObjStamp, SwiftIncState,
};
#[cfg(not(test))]
use cache_state::{
    finalize_2pass_local_env_hex, local_obj_stamp_matches, unit_test_key_tag, SwiftIncState,
};
use prepare::{
    bridging_pch_enabled, rewrite_import_objc_header_arg, short_rel_path_hash8,
    try_precompile_bridging_header_pch, PreparedSwiftInputs, PreparedSwiftWorkdir,
};
pub(super) use prepare::{
    build_wmo_output_file_map, ensure_symlink, push_canonical_primary_file_inputs,
};
#[cfg(test)]
pub(super) use prepare::{sync_shadow_file_clone_if_changed, sync_shadow_file_if_changed};

pub(super) struct SwiftStage1Interface {
    pub(super) swiftmodule_dir: Option<PathBuf>,
    pub(super) swiftmodule_abi_digest: Option<[u8; 32]>,
    pub(super) swiftmodule_abi_pruned: bool,
    pub(super) generated_header_dir: Option<PathBuf>,
    pub(super) recompiled_this_build: bool,
}

pub(super) struct CompiledSwiftTargetOut {
    pub(super) object_files: Vec<PathBuf>,
    pub(super) const_values_files: Vec<PathBuf>,
    pub(super) swift_source_files: Vec<PathBuf>,
    pub(super) compile_cwd: PathBuf,
    pub(super) swiftmodule_dir: Option<PathBuf>,
    pub(super) swiftmodule_abi_digest: Option<[u8; 32]>,
    pub(super) swiftmodule_abi_pruned: bool,
    pub(super) recompiled_this_build: bool,
    pub(super) generated_header_dir: Option<PathBuf>,
    pub(super) base_flags: Vec<String>,
    pub(super) inc_dir: PathBuf,
    pub(super) dep_search_args: Vec<String>,
    pub(super) header_and_bridge_args: Vec<String>,
}

pub(super) struct SwiftTargetCompileSpec<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) swift_files: &'a [&'a PbxSourceFile],
    pub(super) extra_generated_swift: &'a [PathBuf],
    pub(super) source_root: &'a Path,
    pub(super) target_work_dir: &'a Path,
    pub(super) triple: &'a str,
    pub(super) is_debug: bool,
    pub(super) is_appex: bool,
    pub(super) emit_debug_info: bool,
    pub(super) emit_module: bool,
    pub(super) objc_header_name: Option<&'a str>,
    pub(super) effective_header_dirs: &'a [PathBuf],
    pub(super) dep_swiftmodules: &'a [(String, PathBuf, Option<[u8; 32]>)],
    pub(super) dep_modulemaps: &'a [PathBuf],
    pub(super) dep_framework_dirs: &'a [PathBuf],
    pub(super) underlying_framework_dir: Option<&'a Path>,
    pub(super) resolved_xcframeworks: &'a [ResolvedXcFrameworkSlice],
    pub(super) host_plugin_flags: &'a [String],
    pub(super) target_macro_plugins: &'a [CompiledHostMacroPlugin],
    pub(super) extra_c_defs: &'a [String],
    pub(super) jobs_override: Option<usize>,
    pub(super) budget_tier: usize,
    pub(super) has_recompiled_abi_pruned_dep: bool,
}

/// Shared immutable context threaded through `prepare`, `two_pass`, `cache_state`, and the
/// `swiftc -c` fallback path.
struct SwiftCompileContext<'a> {
    spec: &'a SwiftTargetCompileSpec<'a>,
    ctx: &'a DirectBuildCtx<'a>,
    is_unit_test: bool,
    is_debug_onone: bool,
    llvm_lto: LlvmLtoMode,
    enable_testing: bool,
    app_ext_api_only: bool,
    effective_bridging_header: Option<&'a Path>,
}

/// Single-fire, thread-safe guard wrapping `on_stage1` so the callback fires at most once across
/// all exit paths (whole-target CAS hit, CST fast-path, two-pass Stage-1, and `swiftc` finalize),
/// and stays armed if an overlapped Stage-1 fails and falls back to `swiftc -c`.
struct Stage1Signal<F> {
    cb: std::sync::Mutex<Option<F>>,
}

impl<F: FnOnce(SwiftStage1Interface) + Send> Stage1Signal<F> {
    fn new(cb: Option<F>) -> Self {
        Self {
            cb: std::sync::Mutex::new(cb),
        }
    }

    fn fire(&self, iface: SwiftStage1Interface) {
        let taken = self.cb.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(cb) = taken {
            cb(iface);
        }
    }
}

struct TwoPassSuccess {
    object_rel_paths: Vec<String>,
    const_values_rel_paths: Vec<String>,
    swiftmodule_abi_digest: Option<[u8; 32]>,
    swiftmodule_abi_pruned: bool,
    final_2pass_env_hex: Option<String>,
    recorded_2pass_obj_keys: Option<Vec<(usize, String)>>,
    s1_captured_warns: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
    deferred_bg_cas: Option<Box<dyn FnOnce() + Send>>,
}

enum SwiftCompileExecution {
    TwoPass(TwoPassSuccess),
    SwiftcFallback {
        swiftc_captured_warns: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
    },
}

pub(super) fn compile_swift_target_direct(
    spec: &SwiftTargetCompileSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<CompiledSwiftTargetOut> {
    compile_swift_target_direct_with_callback::<fn(SwiftStage1Interface)>(spec, ctx, None)
}

/// Same as [`compile_swift_target_direct`], invoking `on_stage1` as soon as the target's
/// `.swiftmodule` + optional `-Swift.h` interface is ready (on cache hit, or immediately after
/// Stage-1 `-emit-module` finishes while Stage-2 `.o` codegen is still running in parallel).
pub(super) fn compile_swift_target_direct_with_callback<F>(
    spec: &SwiftTargetCompileSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
    on_stage1: Option<F>,
) -> Result<CompiledSwiftTargetOut>
where
    F: FnOnce(SwiftStage1Interface) + Send,
{
    let stage1_signal = Stage1Signal::new(on_stage1);
    let (cctx, inputs) = prepare::prepare_swift_inputs(spec, ctx)?;
    if let Some(hit_out) =
        cache_state::try_restore_whole_target_cas(&cctx, &inputs, &stage1_signal)?
    {
        let hit_kind = if cctx.is_debug_onone
            && !inputs.emit_interface
            && ctx.tc.swift_frontend_bin.is_some()
            && (inputs.use_incremental || spec.emit_module)
        {
            ActionKind::SwiftFrontendEmitModule
        } else {
            ActionKind::SwiftCompileDriver
        };
        let action_id = format!("swift:{}:{}", spec.target.name, spec.target.module_name);
        ctx.counters
            .record_action_breakdown_with(&action_id, ActionCacheOutcome::Hit, || {
                prepare::build_swift_target_action_breakdown(
                    &cctx,
                    &inputs,
                    hit_kind,
                    None,
                    ActionCacheOutcome::Hit,
                )
            });
        return Ok(hit_out);
    }

    ctx.counters.miss();
    // Wall time from this whole-target miss to its commit, sealed on the whole-target entry.
    let t_target_miss = Instant::now();
    ctx.counters.compiled_swift.fetch_add(1, Ordering::Relaxed);
    ctx.counters.set_active_target(Some(&spec.target.name));
    ctx.counters
        .record_miss_example(format!("Swift target '{}'", spec.target.name));

    let mut workdir = prepare::prepare_swift_workdir(&cctx, &inputs)?;
    // The two-pass frontend path does not write module interfaces; swiftc does.
    let try_frontend_2pass = cctx.is_debug_onone
        && !inputs.emit_interface
        && ctx.tc.swift_frontend_bin.is_some()
        && (inputs.use_incremental || spec.emit_module)
        && !workdir.rel_swift_inputs.is_empty();

    let execution = if try_frontend_2pass
        && let Some(normalizer) = workdir.normalizer.take()
        && let Some(tp) = two_pass::try_compile_swift_two_pass(
            &cctx,
            &inputs,
            &workdir,
            normalizer,
            &stage1_signal,
        )? {
        SwiftCompileExecution::TwoPass(tp)
    } else {
        let swiftc_captured_warns =
            run_swiftc_fallback(&cctx, &inputs, &mut workdir, try_frontend_2pass)?;
        SwiftCompileExecution::SwiftcFallback {
            swiftc_captured_warns,
        }
    };

    let exec_kind = match execution {
        SwiftCompileExecution::TwoPass(_) => ActionKind::SwiftFrontendEmitModule,
        SwiftCompileExecution::SwiftcFallback { .. } => ActionKind::SwiftCompileDriver,
    };
    let explicit_pcm_hash = workdir.prepared_explicit.as_ref().map(|prep| {
        compute_explicit_args_pcm_hash(&prep.frontend_args, prep.bridging_pch_path.as_deref())
    });
    let action_id = format!("swift:{}:{}", spec.target.name, spec.target.module_name);
    ctx.counters
        .record_action_breakdown_with(&action_id, ActionCacheOutcome::Miss, || {
            prepare::build_swift_target_action_breakdown(
                &cctx,
                &inputs,
                exec_kind,
                explicit_pcm_hash,
                ActionCacheOutcome::Miss,
            )
        });

    let out = cache_state::finalize_and_commit_swift_compile(
        &cctx,
        inputs,
        workdir,
        execution,
        t_target_miss,
        &stage1_signal,
    )?;
    ctx.counters
        .record_target_completed(Some(&spec.target.name));
    Ok(out)
}

/// Compact `swiftc -c` fallback path for Release/WMO builds, single-file non-module targets, or
/// when two-pass `swift-frontend` is unavailable or declines a target.
fn run_swiftc_fallback(
    cctx: &SwiftCompileContext<'_>,
    inputs: &PreparedSwiftInputs,
    workdir: &mut PreparedSwiftWorkdir,
    tried_frontend_2pass: bool,
) -> Result<Vec<xcloom_core::diagnostics::CompilerDiagnostic>> {
    let spec = cctx.spec;
    let ctx = cctx.ctx;
    let tc = ctx.tc;
    let inc_dir = &inputs.inc_dir;

    let permit = ctx
        .budget
        .map(|b| b.acquire_tier_up_to(spec.budget_tier, workdir.min_j, workdir.max_j));
    let effective_j = permit.as_ref().map(|p| p.slots).unwrap_or(workdir.max_j);

    let appintents_protocols_arg = if inputs.uses_appintents {
        let protocols_path = inc_dir.join("appintents-protocols.json");
        ensure_appintents_protocols_file(&tc.toolchain_usr_dir, &protocols_path)?;
        Some("../appintents-protocols.json".to_string())
    } else {
        None
    };

    let driver_mode = if inputs.use_incremental {
        let ofm_json =
            serde_json::to_string_pretty(&serde_json::Value::Object(workdir.ofm.clone()))?;
        let ofm_path = inc_dir.join("ofm.json");
        let existing_ofm = fs::read_to_string(&ofm_path).ok();
        if existing_ofm.as_deref() != Some(ofm_json.as_str()) {
            fs::write(&ofm_path, ofm_json)?;
        }
        SwiftDriverMode::Incremental {
            ofm_arg: "../ofm.json".to_string(),
        }
    } else if inputs.uses_appintents || workdir.rel_swift_inputs.len() > 1 {
        // Multi-file WMO (and AppIntents WMO) must pass `-num-threads <N>` + per-file
        // `-output-file-map` so `swift-driver` forwards one `-o` per input file; single-`-o`
        // WMO with >= 2 inputs fails when `-index-store-path` is enabled.
        let (wmo_ofm, wmo_objs, wmo_consts) = build_wmo_output_file_map(
            &spec.target.module_name,
            &workdir.rel_swift_inputs,
            cctx.llvm_lto.is_enabled(),
            inputs.uses_appintents,
        );
        workdir.object_rel_paths.extend(wmo_objs);
        workdir.const_values_rel_paths.extend(wmo_consts);
        let ofm_json = serde_json::to_string_pretty(&serde_json::Value::Object(wmo_ofm))?;
        let ofm_path = inc_dir.join("ofm.json");
        fs::write(&ofm_path, ofm_json)?;
        let threads = effective_j.min(workdir.rel_swift_inputs.len()).max(1);
        SwiftDriverMode::MultiFileWmo {
            threads,
            ofm_arg: "../ofm.json".to_string(),
        }
    } else {
        debug_assert!(workdir.rel_swift_inputs.len() <= 1);
        let obj_rel = format!("objs/{}.o", spec.target.module_name);
        workdir.object_rel_paths.push(obj_rel.clone());
        SwiftDriverMode::SingleFileWmo {
            obj_arg: format!("../{obj_rel}"),
        }
    };

    let emit_module_path_arg = workdir
        .swiftmodule_rel
        .as_ref()
        .map(|sm_rel| format!("../{sm_rel}"));
    let emit_interface_stem = workdir
        .swiftmodule_rel
        .as_ref()
        .filter(|_| inputs.emit_interface)
        .map(|sm_rel| format!("../{}", sm_rel.trim_end_matches(".swiftmodule")));
    let emit_objc_header_path_arg = workdir
        .objc_header_rel
        .as_ref()
        .map(|hdr_rel| format!("../{hdr_rel}"));

    // Run `swiftc` inside `inc_dir/.src` with `-file-compilation-dir <source_root>` (NOT
    // `-file-prefix-map`/`-debug-prefix-map`, which Clang's importer hashes into the Clang PCM
    // module-cache bucket and shatters PCM reuse across prewarm, SPM, build, and `xcloom hot`).
    // Also align DWARF version (`-dwarf-version=5`) with `frontend_sdk_canon_args` so iOS < 18
    // and macOS < 15 builds hit the exact same warm Clang PCM hash bucket as `swift-frontend`.
    let input_args: Vec<String> = workdir
        .rel_swift_inputs
        .iter()
        .map(|(_, s, _)| s.clone())
        .collect();
    let cmd_args = build_swift_driver_invocation_pure(&SwiftDriverInvocationSpec {
        base_flags: &inputs.base_flags,
        file_compilation_dir: spec.source_root,
        emit_debug_info: spec.emit_debug_info,
        appintents_protocols_arg: appintents_protocols_arg.as_deref(),
        shared_module_cache: ctx.shared_module_cache,
        session_file: ctx.session_file.filter(|p| p.is_file()),
        jobs: effective_j,
        header_and_bridge_args: &workdir.header_and_bridge_args,
        dep_search_args: &workdir.dep_search_args,
        emit_module_path_arg: emit_module_path_arg.as_deref(),
        emit_interface_stem: emit_interface_stem.as_deref(),
        emit_objc_header_path_arg: emit_objc_header_path_arg.as_deref(),
        mode: &driver_mode,
        input_args: &input_args,
        index_store_path: None,
    });

    // Prune any stale `.o`, `.swiftdeps`, or `.swiftconstvalues` files left over from removed or
    // renamed Swift sources before invoking `swiftc`.
    let keep_objs: BTreeSet<String> = workdir.object_rel_paths.iter().cloned().collect();
    prune_unlisted_rel_files(inc_dir, "objs", &keep_objs);
    if inputs.use_incremental {
        prune_unlisted_rel_files(inc_dir, "deps", &workdir.active_dep_rels);
    }
    if inputs.uses_appintents {
        let keep_consts: BTreeSet<String> =
            workdir.const_values_rel_paths.iter().cloned().collect();
        prune_unlisted_rel_files(inc_dir, "consts", &keep_consts);
    }

    let mut applied_explicit = false;
    let mut final_cmd_args = if !tried_frontend_2pass && !inputs.use_incremental {
        if let Some(ref prep) = workdir.prepared_explicit {
            applied_explicit = true;
            plan_dynamic_swift_argv_for_prepared(ToolKind::Swiftc, cmd_args, prep)
        } else {
            cmd_args
        }
    } else {
        cmd_args
    };
    if let Some(isp) = ctx.index_store_path
        && !final_cmd_args.iter().any(|a| a == "-index-store-path")
    {
        final_cmd_args.push("-index-store-path".into());
        final_cmd_args.push(isp.display().to_string());
    }
    // Rule 3: attach `-vfsoverlay <path>` ONLY to the executor invocation (`final_cmd_args`),
    // never into `inputs.base_flags` (which feed BSP / `sourcekit-lsp`).
    append_vfsoverlay_args(&mut final_cmd_args, workdir.vfs_overlay_path.as_deref());
    if !applied_explicit {
        wait_pcm_ready(ctx.pcm_gate);
    }

    let tool_res = run_direct_tool_ctx_capture(
        &tc.swiftc_bin,
        &final_cmd_args,
        Some(&workdir.shadow_src_abs),
        ctx,
        &format!("swiftc ({})", spec.target.module_name),
    );
    drop(permit);
    let swiftc_out = tool_res?;
    let swiftc_warns = parse_direct_compiler_warnings(
        &swiftc_out,
        spec.source_root,
        Some(&workdir.shadow_src_abs),
    );
    if !swiftc_warns.is_empty() {
        ctx.counters.record_diagnostics(&swiftc_warns);
    }
    if inputs.uses_appintents {
        let missing_consts: Vec<&str> = workdir
            .const_values_rel_paths
            .iter()
            .filter(|r| !inc_dir.join(r).is_file())
            .map(String::as_str)
            .collect();
        if workdir.const_values_rel_paths.is_empty() || !missing_consts.is_empty() {
            anyhow::bail!(
                "swiftc ({}) did not emit expected AppIntents .swiftconstvalues file(s): {}",
                spec.target.module_name,
                if missing_consts.is_empty() {
                    "<none registered>".to_string()
                } else {
                    missing_consts.join(", ")
                }
            );
        }
    }
    Ok(swiftc_warns)
}
