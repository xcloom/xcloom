//! Shared LPT `swift-frontend -c -primary-file` parallel batch runner for both
//! Xcode `.pbxproj` Swift targets (`swift_compile.rs`) and SwiftPM targets (`spm_target.rs`).
//!
//! Keeps batch scheduling, `CoreBudget` slot acquisition, canonical `-primary-file` ordering,
//! `-emit-dependencies-path` / `-emit-reference-dependencies-path`, optional AppIntents
//! `-emit-const-values-path`, and immediate per-file `.o` CAS recording in one place.

use super::core_budget::pack_lpt_swift_batches;
use super::perfile_cas::{record_swift_perfile_cas, SwiftPerFileEnv};
use super::swift_compile::push_canonical_primary_file_inputs;
use super::toolchain::{
    cached_diag_sidecar_path, dedup_compiler_diagnostics, diagnostic_matches_source_rel,
    parse_direct_compiler_warnings, perf_core_jobs, run_direct_tool_ctx_capture,
    write_cached_sidecar_diagnostics,
};
use super::DirectBuildCtx;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Instant;
use xcloom_core::cas_entry::PublishMeta;

/// Parameters describing one parallel LPT `swift-frontend -c` codegen run.
pub(super) struct SwiftFrontendBatchSpec<'a> {
    pub(super) sf_bin: &'a Path,
    pub(super) tool_label: &'a str,
    pub(super) source_root: &'a Path,
    pub(super) compile_cwd: &'a Path,
    pub(super) all_inputs: &'a [String],
    pub(super) miss_indices: &'a [usize],
    pub(super) file_sizes: &'a [u64],
    pub(super) obj_args: &'a [String],
    pub(super) obj_abs_paths: &'a [PathBuf],
    pub(super) rel_paths: &'a [String],
    pub(super) file_hashes: &'a [String],
    pub(super) d_args: &'a [String],
    pub(super) d_abs_paths: &'a [PathBuf],
    pub(super) sd_args: &'a [String],
    pub(super) sd_abs_paths: &'a [PathBuf],
    pub(super) appintents_protocols_arg: Option<&'a str>,
    pub(super) const_args: &'a [String],
    pub(super) const_abs_paths: &'a [PathBuf],
    pub(super) fe_common_args: &'a [String],
    pub(super) max_workers: usize,
    pub(super) default_tier: usize,
    pub(super) boost_large_singletons: bool,
    pub(super) emit_perfile_deps: bool,
    pub(super) pf_env: Option<&'a SwiftPerFileEnv<'a>>,
    pub(super) count_perfile_misses: bool,
    /// Optional Stage-1 throttle `(done_gate, max_workers_while_s1_active)`: while Stage-1
    /// `-emit-module` is running concurrently, only `max_workers_while_s1_active` workers dispatch
    /// batches (at lower tier so Stage-1 never starves for P-cores/memory bandwidth); remaining
    /// workers wake immediately when Stage-1 sets `*done = true` and notifies the condvar.
    pub(super) s1_throttle: Option<(&'a (Mutex<bool>, Condvar), usize)>,
}

/// Summary of one LPT `swift-frontend -c` codegen run.
pub(super) struct SwiftFrontendBatchResult {
    pub(super) ok: bool,
    pub(super) avg_wait_ms: u64,
    pub(super) worker_n: usize,
    #[allow(dead_code)]
    pub(super) first_error: Option<anyhow::Error>,
    pub(super) diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
    /// Producer cost of each input's `.o`, indexed like `all_inputs`: the wall time of the
    /// `swift-frontend` process that compiled it and the number of files that process compiled.
    /// Default for inputs this call did not compile.
    pub(super) producers: Vec<PublishMeta>,
}

/// Compile `spec.miss_indices` in parallel using LPT-packed `swift-frontend -frontend -c` batches.
pub(super) fn run_swift_frontend_lpt_batches(
    spec: &SwiftFrontendBatchSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> SwiftFrontendBatchResult {
    let uses_appintents = spec.appintents_protocols_arg.is_some();
    if spec.miss_indices.is_empty() {
        return SwiftFrontendBatchResult {
            ok: true,
            avg_wait_ms: 0,
            worker_n: 0,
            first_error: None,
            diagnostics: Vec::new(),
            producers: vec![PublishMeta::default(); spec.all_inputs.len()],
        };
    }

    if spec.count_perfile_misses {
        ctx.counters
            .perfile_o_misses
            .fetch_add(spec.miss_indices.len(), Ordering::Relaxed);
    }

    let sized_idx: Vec<(usize, u64)> = spec
        .miss_indices
        .iter()
        .map(|&i| (i, spec.file_sizes[i]))
        .collect();
    let batches = if spec.miss_indices.len() <= 4 {
        spec.miss_indices.iter().map(|&i| vec![i]).collect()
    } else {
        pack_lpt_swift_batches(&sized_idx)
    };

    let n_total = spec.all_inputs.len();
    let next_b = AtomicUsize::new(0);
    let batch_failed = AtomicBool::new(false);
    let wait_ms_total = AtomicU64::new(0);
    let worker_n = batches
        .len()
        .min(spec.max_workers)
        .min(perf_core_jobs())
        .max(1);
    let b_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
    let collected_diags: Mutex<Vec<xcloom_core::diagnostics::CompilerDiagnostic>> =
        Mutex::new(Vec::new());
    let producers: Mutex<Vec<PublishMeta>> = Mutex::new(vec![PublishMeta::default(); n_total]);

    std::thread::scope(|s| {
        for worker_idx in 0..worker_n {
            let next_ref = &next_b;
            let fail_ref = &batch_failed;
            let batches_ref = &batches;
            let err_ref = &b_err;
            let diags_ref = &collected_diags;
            let wm_ref = &wait_ms_total;
            let producers_ref = &producers;
            s.spawn(move || {
                if let Some(((s1_lock, s1_cv), s1_cap)) = spec.s1_throttle
                    && worker_idx >= s1_cap
                {
                    let mut done = s1_lock.lock().unwrap();
                    while !*done && !fail_ref.load(Ordering::Acquire) {
                        done = s1_cv.wait(done).unwrap();
                    }
                }
                loop {
                    if fail_ref.load(Ordering::Acquire) {
                        return;
                    }
                    let bi = next_ref.fetch_add(1, Ordering::Relaxed);
                    if bi >= batches_ref.len() {
                        return;
                    }
                    let batch = &batches_ref[bi];
                    let s1_still_running = spec
                        .s1_throttle
                        .is_some_and(|((s1_lock, _), _)| !*s1_lock.lock().unwrap());
                    let batch_tier = if s1_still_running {
                        (spec.default_tier + 1).min(3)
                    } else if spec.boost_large_singletons
                        && n_total >= 100
                        && batch.len() == 1
                        && spec.file_sizes[batch[0]] >= 40_960
                    {
                        1
                    } else {
                        spec.default_tier
                    };
                    let tw = Instant::now();
                    let _permit = ctx.budget.map(|b| b.acquire_tier(batch_tier, 1));
                    wm_ref.fetch_add(tw.elapsed().as_millis() as u64, Ordering::Relaxed);
                    if fail_ref.load(Ordering::Acquire) {
                        return;
                    }
                    let emit_bitcode = spec.fe_common_args.iter().any(|a| a.starts_with("-lto="));
                    let mut args: Vec<String> = Vec::with_capacity(
                        spec.all_inputs.len() + batch.len() * 10 + spec.fe_common_args.len() + 8,
                    );
                    args.push("-frontend".to_string());
                    args.push(if emit_bitcode { "-emit-bc" } else { "-c" }.to_string());
                    let ordered_batch = push_canonical_primary_file_inputs(
                        &mut args,
                        spec.all_inputs,
                        batch,
                        |inp| inp.as_str(),
                    );
                    for &i in &ordered_batch {
                        args.push("-o".to_string());
                        args.push(spec.obj_args[i].clone());
                    }
                    if let Some(proto_arg) = spec.appintents_protocols_arg {
                        args.push("-const-gather-protocols-file".to_string());
                        args.push(proto_arg.to_string());
                        for &i in &ordered_batch {
                            args.push("-emit-const-values-path".to_string());
                            args.push(spec.const_args[i].clone());
                        }
                    }
                    if spec.emit_perfile_deps {
                        for &i in &ordered_batch {
                            args.push("-emit-dependencies-path".to_string());
                            args.push(spec.d_args[i].clone());
                        }
                        for &i in &ordered_batch {
                            args.push("-emit-reference-dependencies-path".to_string());
                            args.push(spec.sd_args[i].clone());
                        }
                    }
                    args.extend(spec.fe_common_args.iter().cloned());
                    if let Some(isp) = ctx.index_store_path
                        && !args.iter().any(|a| a == "-index-store-path")
                    {
                        args.push("-index-store-path".to_string());
                        args.push(isp.display().to_string());
                    }
                    let t_compile = Instant::now();
                    let tool_out = match run_direct_tool_ctx_capture(
                        spec.sf_bin,
                        &args,
                        Some(spec.compile_cwd),
                        ctx,
                        spec.tool_label,
                    ) {
                        Ok(out) => out,
                        Err(e) => {
                            fail_ref.store(true, Ordering::Release);
                            let mut eg = err_ref.lock().unwrap();
                            if eg.is_none() {
                                *eg = Some(e);
                            }
                            if let Some(((s1_lock, s1_cv), _)) = spec.s1_throttle {
                                let _g = s1_lock.lock().unwrap();
                                s1_cv.notify_all();
                            }
                            return;
                        }
                    };
                    let produced = PublishMeta::measured(
                        t_compile.elapsed().as_millis() as u64,
                        ordered_batch.len(),
                    );
                    if let Ok(mut slots) = producers_ref.lock() {
                        for &i in &ordered_batch {
                            slots[i] = produced;
                        }
                    }
                    let batch_warns = parse_direct_compiler_warnings(
                        &tool_out,
                        spec.source_root,
                        Some(spec.compile_cwd),
                    );
                    if !batch_warns.is_empty() {
                        ctx.counters.record_diagnostics(&batch_warns);
                        diags_ref
                            .lock()
                            .unwrap()
                            .extend(batch_warns.iter().cloned());
                    }
                    let per_file_warns = assign_swift_batch_warnings_per_file(
                        &ordered_batch,
                        spec.rel_paths,
                        spec.all_inputs,
                        &batch_warns,
                    );
                    for (&i, file_warns) in ordered_batch.iter().zip(per_file_warns.iter()) {
                        let _ = fs::remove_file(cached_diag_sidecar_path(&spec.obj_abs_paths[i]));
                        if !file_warns.is_empty() {
                            write_cached_sidecar_diagnostics(&spec.obj_abs_paths[i], file_warns);
                        }
                    }
                    if let Some(pf_env_ref) = spec.pf_env
                        && spec.emit_perfile_deps
                    {
                        for &i in &ordered_batch {
                            let const_abs =
                                uses_appintents.then(|| spec.const_abs_paths[i].as_path());
                            let _ = record_swift_perfile_cas(
                                pf_env_ref,
                                &spec.rel_paths[i],
                                &spec.file_hashes[i],
                                &spec.obj_abs_paths[i],
                                const_abs,
                                &spec.d_abs_paths[i],
                                Some(&spec.sd_abs_paths[i]),
                                Some(spec.compile_cwd),
                                produced,
                            );
                        }
                    }
                }
            });
        }
    });

    let ok = !batch_failed.load(Ordering::Acquire)
        && spec.obj_abs_paths.iter().all(|p| p.is_file())
        && (!uses_appintents || spec.const_abs_paths.iter().all(|p| p.is_file()));
    let avg_wait_ms = wait_ms_total.load(Ordering::Relaxed) / (batches.len().max(1) as u64);
    let first_error = b_err.into_inner().unwrap();
    let mut diagnostics = collected_diags.into_inner().unwrap();
    dedup_compiler_diagnostics(&mut diagnostics);

    SwiftFrontendBatchResult {
        ok,
        avg_wait_ms,
        worker_n,
        first_error,
        diagnostics,
        producers: producers.into_inner().unwrap_or_default(),
    }
}

/// Partition warnings captured from a multi-file `swift-frontend -c` batch across each primary
/// file's sidecar, attaching any unmatched warnings (e.g. bridging or external header warnings)
/// to the first file in the batch so warm per-file CAS hits preserve them.
pub(super) fn assign_swift_batch_warnings_per_file(
    ordered_batch: &[usize],
    rel_paths: &[String],
    all_inputs: &[String],
    batch_warns: &[xcloom_core::diagnostics::CompilerDiagnostic],
) -> Vec<Vec<xcloom_core::diagnostics::CompilerDiagnostic>> {
    if ordered_batch.is_empty() {
        return Vec::new();
    }
    if batch_warns.is_empty() {
        return vec![Vec::new(); ordered_batch.len()];
    }
    if ordered_batch.len() == 1 {
        return vec![batch_warns.to_vec()];
    }
    let mut matched_any = vec![false; batch_warns.len()];
    let mut per_file: Vec<Vec<xcloom_core::diagnostics::CompilerDiagnostic>> = ordered_batch
        .iter()
        .map(|&i| {
            let file_rel = rel_paths
                .get(i)
                .map(String::as_str)
                .unwrap_or_else(|| all_inputs[i].as_str());
            let mut out = Vec::new();
            for (di, d) in batch_warns.iter().enumerate() {
                if diagnostic_matches_source_rel(d, file_rel) {
                    matched_any[di] = true;
                    out.push(d.clone());
                }
            }
            out
        })
        .collect();
    let unmatched: Vec<xcloom_core::diagnostics::CompilerDiagnostic> = batch_warns
        .iter()
        .enumerate()
        .filter_map(|(i, d)| (!matched_any[i]).then_some(d.clone()))
        .collect();
    if !unmatched.is_empty() {
        per_file[0].extend(unmatched);
        dedup_compiler_diagnostics(&mut per_file[0]);
    }
    per_file
}
