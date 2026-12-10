use super::*;
use crate::pbxproj_build::{display_rel, unique_cache_tmp_path};
use crate::spm_graph::StatHashCache;
use anyhow::{Context, Result};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[cfg(test)]
pub(super) fn compute_c_file_cache_key(
    src: &Path,
    source_root: &Path,
    flags: &[String],
    tc_domain: &[u8; 32],
    hdr_fingerprint: &[u8; 32],
    stat_cache: Option<&StatHashCache>,
) -> Result<String> {
    compute_c_file_cache_key_with_roots_and_pods(
        src,
        source_root,
        None,
        flags,
        tc_domain,
        hdr_fingerprint,
        stat_cache,
        None,
    )
}

#[cfg(test)]
pub(super) fn compute_c_file_cache_key_with_pods(
    src: &Path,
    source_root: &Path,
    flags: &[String],
    tc_domain: &[u8; 32],
    hdr_fingerprint: &[u8; 32],
    stat_cache: Option<&StatHashCache>,
    cocoapods_state_digest: Option<[u8; 32]>,
) -> Result<String> {
    compute_c_file_cache_key_with_roots_and_pods(
        src,
        source_root,
        None,
        flags,
        tc_domain,
        hdr_fingerprint,
        stat_cache,
        cocoapods_state_digest,
    )
}

fn path_is_under_root(path: &Path, root: &Path) -> bool {
    if path.starts_with(root) {
        return true;
    }
    if let (Ok(cp), Ok(cr)) = (fs::canonicalize(path), fs::canonicalize(root)) {
        return cp.starts_with(&cr);
    }
    false
}

pub(super) fn normalize_c_source_rel(
    src: &Path,
    source_root: &Path,
    cache_dir: Option<&Path>,
    global_cache_dir: Option<&Path>,
) -> String {
    if cache_dir.is_some_and(|c| path_is_under_root(src, c))
        || global_cache_dir.is_some_and(|g| path_is_under_root(src, g))
    {
        let fname = src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Generated.m");
        format!("__cas_generated/{fname}")
    } else {
        display_rel(src, source_root)
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_c_file_cache_key_with_roots_and_pods(
    src: &Path,
    source_root: &Path,
    repo_root: Option<&Path>,
    flags: &[String],
    tc_domain: &[u8; 32],
    hdr_fingerprint: &[u8; 32],
    stat_cache: Option<&StatHashCache>,
    cocoapods_state_digest: Option<[u8; 32]>,
) -> Result<String> {
    compute_c_file_cache_key_with_cas_roots_and_pods(
        src,
        source_root,
        repo_root,
        None,
        None,
        flags,
        tc_domain,
        hdr_fingerprint,
        stat_cache,
        cocoapods_state_digest,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compute_c_file_cache_key_with_cas_roots_and_pods(
    src: &Path,
    source_root: &Path,
    repo_root: Option<&Path>,
    cache_dir: Option<&Path>,
    global_cache_dir: Option<&Path>,
    flags: &[String],
    tc_domain: &[u8; 32],
    hdr_fingerprint: &[u8; 32],
    stat_cache: Option<&StatHashCache>,
    cocoapods_state_digest: Option<[u8; 32]>,
) -> Result<String> {
    let rel = normalize_c_source_rel(src, source_root, cache_dir, global_cache_dir);
    let (source_len, source_digest) = if let Some(sc) = stat_cache {
        sc.hash_file(src)?
    } else {
        let src_bytes = fs::read(src).with_context(|| format!("reading {}", src.display()))?;
        let d: [u8; 32] = Sha256::digest(&src_bytes).into();
        (src_bytes.len() as u64, d)
    };
    let norm_roots = NormalizationRoots::for_cache_key(source_root, repo_root);
    Ok(compute_clang_cache_key_pure(&ClangCacheKeyInput {
        rel: &rel,
        norm_roots: &norm_roots,
        flags,
        tc_domain,
        hdr_fingerprint,
        source_len,
        source_digest: &source_digest,
        cocoapods_state_digest,
    }))
}

struct ClangBreakdownRecordContext<'a> {
    target_name: &'a str,
    src: &'a Path,
    source_root: &'a Path,
    repo_root: Option<&'a Path>,
    work_root: Option<&'a Path>,
    flags: &'a [String],
    hdr_fingerprint: &'a [u8; 32],
    key: Option<&'a str>,
    outcome: ActionCacheOutcome,
    precomputed_roots: Option<&'a NormalizationRoots>,
}

fn record_clang_action_breakdown(
    rec: ClangBreakdownRecordContext<'_>,
    ctx: &DirectBuildCtx<'_>,
    tc_domain: &[u8; 32],
) {
    let rel = normalize_c_source_rel(
        rec.src,
        rec.source_root,
        Some(ctx.cache_dir),
        ctx.global_cache_dir,
    );
    let action_id = format!("clang:{}:{rel}", rec.target_name);
    ctx.counters
        .try_record_action_breakdown_with(&action_id, rec.outcome, || {
            let Ok((source_len, source_digest)) = ctx.stat_cache.hash_file(rec.src) else {
                return None;
            };
            let owned_roots;
            let roots = match rec.precomputed_roots {
                Some(r) => r,
                None => {
                    owned_roots = NormalizationRoots::from_roots(NormalizationRootPaths {
                        source_root: Some(rec.source_root),
                        repo_root: rec.repo_root,
                        work_root: rec.work_root.or_else(|| ctx.work_root_from_mat_dir()),
                        cache_dir: Some(ctx.cache_dir),
                        global_cache_dir: ctx.global_cache_dir,
                        mat_dir: ctx.mat_dir,
                        shared_module_cache: Some(ctx.shared_module_cache),
                    });
                    &owned_roots
                }
            };
            let digest = match rec.key {
                Some(k) if !k.is_empty() => k.to_string(),
                _ => compute_clang_cache_key_pure(&ClangCacheKeyInput {
                    rel: &rel,
                    norm_roots: roots,
                    flags: rec.flags,
                    tc_domain,
                    hdr_fingerprint: rec.hdr_fingerprint,
                    source_len,
                    source_digest: &source_digest,
                    cocoapods_state_digest: ctx.cocoapods_state_digest,
                }),
            };
            Some(build_clang_action_breakdown(ClangBreakdownSpec {
                target_name: rec.target_name,
                rel: &rel,
                source_digest,
                hdr_fingerprint: *rec.hdr_fingerprint,
                flags: rec.flags,
                roots,
                tool_ver: format_tool_ver_from_tc(ctx.tc, tc_domain),
                cocoapods_state_digest: ctx.cocoapods_state_digest,
                key: digest,
                outcome: rec.outcome,
            }))
        });
}

pub(super) struct CCompileSpec<'a> {
    pub(super) src: &'a Path,
    pub(super) source_root: &'a Path,
    pub(super) work_root: Option<&'a Path>,
    pub(super) flags: &'a [String],
    pub(super) unhashed_flags: &'a [String],
    pub(super) hdr_fingerprint: &'a [u8; 32],
    pub(super) use_global_cache: bool,
    pub(super) normalizer: Option<Arc<DepPathNormalizer>>,
}

/// Build one shared thread-safe `Arc<DepPathNormalizer>` per target so parallel C/ObjC compiles
/// avoid per-file `fs::canonicalize` syscall storms and share a single warmed path cache.
pub(super) fn build_shared_c_dep_normalizer(
    source_root: &Path,
    work_root: Option<&Path>,
    ctx: &DirectBuildCtx<'_>,
) -> Option<Arc<DepPathNormalizer>> {
    perfile_cas_enabled().then(|| {
        Arc::new(
            DepPathNormalizer::new(
                source_root,
                None,
                work_root,
                ctx.cache_dir,
                ctx.tc,
                ctx.shared_module_cache,
            )
            .with_global_cache_dir(ctx.global_cache_dir)
            .with_source_packages_dirs(ctx.source_packages_dirs),
        )
    })
}

/// Cold multi-file `clang -c` batch threshold: batch `>= 4` same-flag files when every file in
/// the group missed per-file CAS (amortizing `clang` spawn + SDK/PCH parse on 4-11 file modules),
/// while keeping `>= 12` for partial-miss incremental groups so small warm rebuilds stay parallel.
pub(super) fn clang_group_batch_threshold(group_misses: usize, group_total: usize) -> usize {
    if group_misses > 0 && group_misses == group_total {
        4
    } else {
        12
    }
}

fn is_c_depfile_eligible_source(src: &Path) -> bool {
    let ext = src
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(ext.as_str(), "c" | "m" | "cc" | "cpp" | "cxx" | "mm")
}

pub(super) fn compile_c_file_cached_direct_for_target(
    target_name: &str,
    spec: &CCompileSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<PathBuf> {
    let CCompileSpec {
        src,
        source_root,
        work_root,
        flags,
        unhashed_flags,
        hdr_fingerprint,
        use_global_cache,
        ref normalizer,
    } = *spec;
    let tc_domain = ctx.tc_domain()?;
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let global_cache_dir = if use_global_cache {
        ctx.global_cache_dir
    } else {
        None
    };
    let stat_cache = Some(ctx.stat_cache);
    let counters = ctx.counters;

    let use_perfile_dep = perfile_cas_enabled() && is_c_depfile_eligible_source(src);
    let normalizer: Option<Arc<DepPathNormalizer>> = if use_perfile_dep {
        Some(match normalizer {
            Some(shared) => Arc::clone(shared),
            None => Arc::new(
                DepPathNormalizer::new(
                    source_root,
                    None,
                    work_root,
                    cache_dir,
                    tc,
                    ctx.shared_module_cache,
                )
                .with_global_cache_dir(ctx.global_cache_dir)
                .with_source_packages_dirs(ctx.source_packages_dirs),
            ),
        })
    } else {
        None
    };
    let perfile_base_key = if let Some(ref norm) = normalizer {
        compute_c_perfile_base_key(
            src,
            source_root,
            None,
            Some(norm.as_ref()),
            flags,
            unhashed_flags,
            tc_domain,
            ctx.stat_cache,
            ctx.cocoapods_state_digest,
        )
        .ok()
    } else {
        None
    };
    if let (Some(base_k), Some(norm)) = (&perfile_base_key, &normalizer)
        && let Some(hit_obj) = lookup_c_perfile_cas(
            base_k,
            norm.as_ref(),
            cache_dir,
            global_cache_dir,
            ctx.stat_cache,
            counters,
        )
    {
        counters.hit();
        record_clang_action_breakdown(
            ClangBreakdownRecordContext {
                target_name,
                src,
                source_root,
                repo_root: None,
                work_root,
                flags,
                hdr_fingerprint,
                key: None,
                outcome: ActionCacheOutcome::Hit,
                precomputed_roots: None,
            },
            ctx,
            tc_domain,
        );
        return Ok(hit_obj);
    }

    let key = compute_c_file_cache_key_with_cas_roots_and_pods(
        src,
        source_root,
        None,
        Some(cache_dir),
        ctx.global_cache_dir,
        flags,
        tc_domain,
        hdr_fingerprint,
        stat_cache,
        ctx.cocoapods_state_digest,
    )?;
    let cas_obj = cache_dir.join("clang").join(format!("{key}.o"));
    if cas_hit_file(&cas_obj) {
        counters.hit();
        counters.record_diagnostics(&read_cached_sidecar_diagnostics(&cas_obj));
        record_clang_action_breakdown(
            ClangBreakdownRecordContext {
                target_name,
                src,
                source_root,
                repo_root: None,
                work_root,
                flags,
                hdr_fingerprint,
                key: Some(&key),
                outcome: ActionCacheOutcome::Hit,
                precomputed_roots: None,
            },
            ctx,
            tc_domain,
        );
        return Ok(cas_obj);
    }
    if let Some(gdir) = global_cache_dir {
        let g_obj = gdir.join("clang").join(format!("{key}.o"));
        if g_obj.is_file() {
            counters.hit();
            counters.record_global_use("clang", &format!("{key}.o"));
            let g_diag = cached_diag_sidecar_path(&g_obj);
            if g_diag.is_file() {
                let _ = atomic_commit_file_to_cas(
                    &g_diag,
                    &cached_diag_sidecar_path(&cas_obj),
                    PublishMeta::default(),
                );
            }
            let _ = replicate_file_to_cas(&g_obj, &cas_obj);
            let resolved = if cas_hit_file(&cas_obj) {
                cas_obj
            } else {
                g_obj
            };
            counters.record_diagnostics(&read_cached_sidecar_diagnostics(&resolved));
            record_clang_action_breakdown(
                ClangBreakdownRecordContext {
                    target_name,
                    src,
                    source_root,
                    repo_root: None,
                    work_root,
                    flags,
                    hdr_fingerprint,
                    key: Some(&key),
                    outcome: ActionCacheOutcome::Hit,
                    precomputed_roots: None,
                },
                ctx,
                tc_domain,
            );
            return Ok(resolved);
        }
    }
    let unit_name = src.file_name().and_then(|s| s.to_str()).unwrap_or("unit");
    counters.miss_clang(format!("Clang/ObjC '{unit_name}'"));
    record_clang_action_breakdown(
        ClangBreakdownRecordContext {
            target_name,
            src,
            source_root,
            repo_root: None,
            work_root,
            flags,
            hdr_fingerprint,
            key: Some(&key),
            outcome: ActionCacheOutcome::Miss,
            precomputed_roots: None,
        },
        ctx,
        tc_domain,
    );
    if use_perfile_dep {
        counters.perfile_o_misses.fetch_add(1, Ordering::Relaxed);
    }
    let tmp = unique_cache_tmp_path(&cache_dir.join("clang"), &key, "o");
    let tmp_dep = unique_cache_tmp_path(&cache_dir.join("clang"), &key, "d");
    if let Some(parent) = tmp.parent() {
        fs::create_dir_all(parent)?;
    }
    let args = build_clang_single_file_argv_pure(
        src,
        &tmp,
        use_perfile_dep.then_some(tmp_dep.as_path()),
        flags,
        unhashed_flags,
        ctx.index_store_path,
        is_c_depfile_eligible_source(src),
    );
    let t_compile = Instant::now();
    let tool_out =
        match run_direct_tool_ctx_capture(&tc.clang_bin, &args, Some(source_root), ctx, "clang -c")
        {
            Ok(out) => out,
            Err(err) => {
                let _ = fs::remove_file(&tmp);
                let _ = fs::remove_file(&tmp_dep);
                return Err(err);
            }
        };
    let produced = PublishMeta::measured(t_compile.elapsed().as_millis() as u64, 1);
    let diags = parse_direct_compiler_warnings(&tool_out, source_root, Some(source_root));
    if !diags.is_empty() {
        counters.record_diagnostics(&diags);
        write_cached_sidecar_diagnostics(&tmp, &diags);
    }
    if let (Some(base_k), Some(norm)) = (&perfile_base_key, &normalizer) {
        let _ = record_c_perfile_cas(
            base_k,
            &tmp_dep,
            &tmp,
            Some(source_root),
            norm.as_ref(),
            cache_dir,
            global_cache_dir,
            ctx.stat_cache,
            produced,
        );
    }
    let _ = fs::remove_file(&tmp_dep);
    let tmp_diag = cached_diag_sidecar_path(&tmp);
    if tmp_diag.is_file() {
        let _ = atomic_commit_file_to_cas(
            &tmp_diag,
            &cached_diag_sidecar_path(&cas_obj),
            PublishMeta::default(),
        );
    }
    atomic_commit_file_to_cas(&tmp, &cas_obj, produced)?;
    if let Some(gdir) = global_cache_dir {
        let g_obj = gdir.join("clang").join(format!("{key}.o"));
        if tmp_diag.is_file() {
            let _ = atomic_commit_file_to_cas(
                &tmp_diag,
                &cached_diag_sidecar_path(&g_obj),
                PublishMeta::default(),
            );
        }
        let _ = atomic_commit_file_to_cas(&tmp, &g_obj, produced);
    }
    let _ = fs::remove_file(&tmp_diag);
    let _ = fs::remove_file(&tmp);
    Ok(cas_obj)
}

pub(super) fn clang_flags_all_include_dirs_absolute(flags: &[String]) -> bool {
    let mut i = 0usize;
    while i < flags.len() {
        let f = flags[i].as_str();
        if f == "-I" || f == "-isystem" {
            if let Some(next) = flags.get(i + 1)
                && !Path::new(next).is_absolute()
            {
                return false;
            }
            i += 2;
            continue;
        }
        if let Some(rest) = f.strip_prefix("-I")
            && !rest.is_empty()
            && !Path::new(rest).is_absolute()
        {
            return false;
        }
        i += 1;
    }
    true
}

pub(super) struct BatchedClangSpec<'a> {
    pub(super) target_name: &'a str,
    pub(super) items: &'a [(PathBuf, Vec<String>)],
    pub(super) source_root: &'a Path,
    pub(super) repo_root: Option<&'a Path>,
    pub(super) work_root: Option<&'a Path>,
    pub(super) unhashed_flags: &'a [String],
    pub(super) hdr_fingerprint: &'a [u8; 32],
    pub(super) budget: &'a CoreBudget,
}

/// Compile a batch of C/C++/ObjC/Assembly files with local + optional global CAS lookup and
/// multi-file `clang -c` batching (up to 8 files with identical flags and unique stems per spawn)
/// for large targets such as 400-file C crypto libraries.
pub(super) fn compile_c_files_batched_direct(
    spec: &BatchedClangSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<PathBuf>> {
    let BatchedClangSpec {
        target_name,
        items,
        source_root,
        repo_root,
        work_root,
        unhashed_flags,
        hdr_fingerprint,
        budget,
    } = *spec;
    let tc_domain = ctx.tc_domain()?;
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let global_cache_dir = ctx.global_cache_dir;
    let stat_cache = ctx.stat_cache;
    let counters = ctx.counters;
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let batch_norm_roots = NormalizationRoots::from_roots(NormalizationRootPaths {
        source_root: Some(source_root),
        repo_root,
        work_root: work_root.or_else(|| ctx.work_root_from_mat_dir()),
        cache_dir: Some(cache_dir),
        global_cache_dir,
        mat_dir: ctx.mat_dir,
        shared_module_cache: Some(ctx.shared_module_cache),
    });
    let normalizer = DepPathNormalizer::new(
        source_root,
        repo_root,
        work_root,
        cache_dir,
        tc,
        ctx.shared_module_cache,
    )
    .with_global_cache_dir(ctx.global_cache_dir)
    .with_source_packages_dirs(ctx.source_packages_dirs);
    let pf_enabled = perfile_cas_enabled();
    type BatchedKeyedItem = (
        PathBuf,
        Vec<String>,
        String,
        Option<String>,
        Option<PathBuf>,
    );
    let keyed: Vec<BatchedKeyedItem> = items
        .par_iter()
        .map(|(src, flags)| -> Result<BatchedKeyedItem> {
            let pf_base = if pf_enabled && is_c_depfile_eligible_source(src) {
                compute_c_perfile_base_key(
                    src,
                    source_root,
                    repo_root,
                    Some(&normalizer),
                    flags,
                    unhashed_flags,
                    tc_domain,
                    stat_cache,
                    ctx.cocoapods_state_digest,
                )
                .ok()
            } else {
                None
            };
            if let Some(ref bk) = pf_base
                && let Some(hit_obj) = lookup_c_perfile_cas(
                    bk,
                    &normalizer,
                    cache_dir,
                    global_cache_dir,
                    stat_cache,
                    counters,
                )
            {
                return Ok((
                    src.clone(),
                    flags.clone(),
                    String::new(),
                    pf_base,
                    Some(hit_obj),
                ));
            }
            let key = compute_c_file_cache_key_with_cas_roots_and_pods(
                src,
                source_root,
                repo_root,
                Some(cache_dir),
                ctx.global_cache_dir,
                flags,
                tc_domain,
                hdr_fingerprint,
                Some(stat_cache),
                ctx.cocoapods_state_digest,
            )?;
            let cas_obj = cache_dir.join("clang").join(format!("{key}.o"));
            if cas_hit_file(&cas_obj) {
                counters.record_diagnostics(&read_cached_sidecar_diagnostics(&cas_obj));
                return Ok((src.clone(), flags.clone(), key, pf_base, Some(cas_obj)));
            }
            if let Some(gdir) = global_cache_dir {
                let g_obj = gdir.join("clang").join(format!("{key}.o"));
                if g_obj.is_file() {
                    counters.record_global_use("clang", &format!("{key}.o"));
                    let g_diag = cached_diag_sidecar_path(&g_obj);
                    if g_diag.is_file() {
                        let _ = atomic_commit_file_to_cas(
                            &g_diag,
                            &cached_diag_sidecar_path(&cas_obj),
                            PublishMeta::default(),
                        );
                    }
                    let _ = replicate_file_to_cas(&g_obj, &cas_obj);
                    let resolved = if cas_hit_file(&cas_obj) {
                        cas_obj
                    } else {
                        g_obj
                    };
                    counters.record_diagnostics(&read_cached_sidecar_diagnostics(&resolved));
                    return Ok((src.clone(), flags.clone(), key, pf_base, Some(resolved)));
                }
            }
            Ok((src.clone(), flags.clone(), key, pf_base, None))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut objs: Vec<PathBuf> = Vec::with_capacity(items.len());
    let mut misses: Vec<(PathBuf, Vec<String>, String, Option<String>)> = Vec::new();
    let mut total_by_flags: BTreeMap<Vec<String>, usize> = BTreeMap::new();
    for (src, flags, key, pf_base, hit) in keyed {
        *total_by_flags.entry(flags.clone()).or_insert(0) += 1;
        if let Some(p) = hit {
            counters.hit();
            record_clang_action_breakdown(
                ClangBreakdownRecordContext {
                    target_name,
                    src: &src,
                    source_root,
                    repo_root,
                    work_root,
                    flags: &flags,
                    hdr_fingerprint,
                    key: (!key.is_empty()).then_some(key.as_str()),
                    outcome: ActionCacheOutcome::Hit,
                    precomputed_roots: Some(&batch_norm_roots),
                },
                ctx,
                tc_domain,
            );
            objs.push(p);
        } else {
            record_clang_action_breakdown(
                ClangBreakdownRecordContext {
                    target_name,
                    src: &src,
                    source_root,
                    repo_root,
                    work_root,
                    flags: &flags,
                    hdr_fingerprint,
                    key: Some(key.as_str()),
                    outcome: ActionCacheOutcome::Miss,
                    precomputed_roots: Some(&batch_norm_roots),
                },
                ctx,
                tc_domain,
            );
            misses.push((src, flags, key, pf_base));
        }
    }
    if misses.is_empty() {
        objs.sort();
        return Ok(objs);
    }

    // Group misses by identical flag vector; chunk into batches of <= 8 unique-stem files when
    // all files in the same-flag group miss per-file CAS (>= 4 files) or >= 12 misses exist and
    // all `-I` include dirs are absolute.
    type ClangBatch = (Vec<String>, Vec<(PathBuf, String, String, Option<String>)>);
    type ClangMissGroup = Vec<(PathBuf, String, Option<String>)>;
    let mut batches: Vec<ClangBatch> = Vec::new();
    let mut by_flags: BTreeMap<Vec<String>, ClangMissGroup> = BTreeMap::new();
    for (src, flags, key, pf_base) in misses {
        by_flags.entry(flags).or_default().push((src, key, pf_base));
    }
    const MAX_BATCH: usize = 8;
    for (flags, group) in by_flags {
        let group_total = total_by_flags.get(&flags).copied().unwrap_or(group.len());
        let min_batch = clang_group_batch_threshold(group.len(), group_total);
        let can_batch = group.len() >= min_batch
            && clang_flags_all_include_dirs_absolute(&flags)
            && group.iter().all(|(p, _, _)| p.is_absolute());
        if !can_batch {
            for (src, key, pf_base) in group {
                let stem = src
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("obj")
                    .to_string();
                batches.push((flags.clone(), vec![(src, key, stem, pf_base)]));
            }
            continue;
        }
        let mut cur: Vec<(PathBuf, String, String, Option<String>)> = Vec::new();
        let mut stems: BTreeSet<String> = BTreeSet::new();
        for (src, key, pf_base) in group {
            let stem = src
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("obj")
                .to_string();
            if cur.len() >= MAX_BATCH || stems.contains(&stem) {
                batches.push((flags.clone(), std::mem::take(&mut cur)));
                stems.clear();
            }
            stems.insert(stem.clone());
            cur.push((src, key, stem, pf_base));
        }
        if !cur.is_empty() {
            batches.push((flags, cur));
        }
    }

    let next_idx = AtomicUsize::new(0);
    let worker_count = batches.len().min(effective_jobs());
    let results: Mutex<Vec<Result<Vec<PathBuf>>>> = Mutex::new(Vec::with_capacity(batches.len()));
    let c_failed = AtomicBool::new(false);
    let clang_cas_dir = cache_dir.join("clang");
    fs::create_dir_all(&clang_cas_dir)?;

    std::thread::scope(|s| {
        for _ in 0..worker_count {
            let next_ref = &next_idx;
            let res_ref = &results;
            let fail_ref = &c_failed;
            let batches_ref = &batches;
            let clang_dir_ref = &clang_cas_dir;
            let norm_ref = &normalizer;
            s.spawn(move || loop {
                if fail_ref.load(Ordering::Acquire) {
                    return;
                }
                let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                if idx >= batches_ref.len() {
                    return;
                }
                let (flags, files) = &batches_ref[idx];
                let _permit = budget.acquire_c_slot();
                let batch_res = (|| -> Result<Vec<PathBuf>> {
                    if files.len() == 1 {
                        let (src, key, _, pf_base) = &files[0];
                        let unit_name = src.file_name().and_then(|s| s.to_str()).unwrap_or("unit");
                        counters.miss_clang(format!("Clang/ObjC '{unit_name}'"));
                        if pf_base.is_some() {
                            counters.perfile_o_misses.fetch_add(1, Ordering::Relaxed);
                        }
                        let cas_obj = clang_dir_ref.join(format!("{key}.o"));
                        let tmp = unique_cache_tmp_path(clang_dir_ref, key, "o");
                        let tmp_dep = unique_cache_tmp_path(clang_dir_ref, key, "d");
                        let args = build_clang_single_file_argv_pure(
                            src,
                            &tmp,
                            pf_base.is_some().then_some(tmp_dep.as_path()),
                            flags,
                            unhashed_flags,
                            ctx.index_store_path,
                            is_c_depfile_eligible_source(src),
                        );
                        let t_compile = Instant::now();
                        let tool_out = match run_direct_tool_ctx_capture(
                            &tc.clang_bin,
                            &args,
                            Some(source_root),
                            ctx,
                            "clang -c",
                        ) {
                            Ok(out) => out,
                            Err(err) => {
                                let _ = fs::remove_file(&tmp);
                                let _ = fs::remove_file(&tmp_dep);
                                return Err(err);
                            }
                        };
                        let produced =
                            PublishMeta::measured(t_compile.elapsed().as_millis() as u64, 1);
                        let diags = parse_direct_compiler_warnings(
                            &tool_out,
                            repo_root.unwrap_or(source_root),
                            Some(source_root),
                        );
                        if !diags.is_empty() {
                            counters.record_diagnostics(&diags);
                            write_cached_sidecar_diagnostics(&tmp, &diags);
                        }
                        if let Some(bk) = pf_base {
                            let _ = record_c_perfile_cas(
                                bk,
                                &tmp_dep,
                                &tmp,
                                Some(source_root),
                                norm_ref,
                                cache_dir,
                                global_cache_dir,
                                stat_cache,
                                produced,
                            );
                        }
                        let _ = fs::remove_file(&tmp_dep);
                        let tmp_diag = cached_diag_sidecar_path(&tmp);
                        if tmp_diag.is_file() {
                            let _ = atomic_commit_file_to_cas(
                                &tmp_diag,
                                &cached_diag_sidecar_path(&cas_obj),
                                PublishMeta::default(),
                            );
                        }
                        atomic_commit_file_to_cas(&tmp, &cas_obj, produced)?;
                        if let Some(gdir) = global_cache_dir {
                            let g_obj = gdir.join("clang").join(format!("{key}.o"));
                            if tmp_diag.is_file() {
                                let _ = atomic_commit_file_to_cas(
                                    &tmp_diag,
                                    &cached_diag_sidecar_path(&g_obj),
                                    PublishMeta::default(),
                                );
                            }
                            let _ = atomic_commit_file_to_cas(&tmp, &g_obj, produced);
                        }
                        let _ = fs::remove_file(&tmp_diag);
                        let _ = fs::remove_file(&tmp);
                        return Ok(vec![cas_obj]);
                    }
                    let seq = NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
                    let batch_dir =
                        clang_dir_ref.join(format!(".batch-{}-{seq}", std::process::id()));
                    fs::create_dir_all(&batch_dir)?;
                    let emit_md = files.iter().all(|(_, _, _, pb)| pb.is_some());
                    let mut args = vec!["-c".to_string()];
                    if emit_md {
                        args.push("-MD".into());
                    }
                    args.extend(flags.iter().cloned());
                    args.extend(unhashed_flags.iter().cloned());
                    if files
                        .iter()
                        .all(|(src, _, _, _)| is_c_depfile_eligible_source(src))
                        && let Some(isp) = ctx.index_store_path
                        && !args.iter().any(|a| a == "-index-store-path")
                    {
                        args.push("-index-store-path".into());
                        args.push(isp.display().to_string());
                    }
                    for (src, _, _, _) in files {
                        args.push(src.display().to_string());
                    }
                    for (src, _, _, pb) in files {
                        let unit_name = src.file_name().and_then(|s| s.to_str()).unwrap_or("unit");
                        counters.miss_clang(format!("Clang/ObjC '{unit_name}'"));
                        if pb.is_some() {
                            counters.perfile_o_misses.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    let t_compile = Instant::now();
                    let batch_out = match run_direct_tool_ctx_capture(
                        &tc.clang_bin,
                        &args,
                        Some(&batch_dir),
                        ctx,
                        "clang -c (batch)",
                    ) {
                        Ok(out) => out,
                        Err(err) => {
                            let _ = fs::remove_dir_all(&batch_dir);
                            return Err(err);
                        }
                    };
                    // One clang process compiled the whole batch: its wall time is shared by the
                    // files it produced, and the reader divides it.
                    let produced =
                        PublishMeta::measured(t_compile.elapsed().as_millis() as u64, files.len());
                    let diag_root = repo_root.unwrap_or(source_root);
                    let batch_diags =
                        parse_direct_compiler_warnings(&batch_out, diag_root, Some(&batch_dir));
                    if !batch_diags.is_empty() {
                        counters.record_diagnostics(&batch_diags);
                    }
                    let mut matched_any = vec![false; batch_diags.len()];
                    let per_file_diags: Vec<Vec<xcloom_core::diagnostics::CompilerDiagnostic>> =
                        files
                            .iter()
                            .map(|(src, _, _, _)| {
                                if batch_diags.is_empty() {
                                    return Vec::new();
                                }
                                let rel_root = display_rel(src, diag_root);
                                let rel_pkg = display_rel(src, source_root);
                                let mut out = Vec::new();
                                for (di, d) in batch_diags.iter().enumerate() {
                                    if diagnostic_matches_source_rel(d, &rel_root)
                                        || diagnostic_matches_source_rel(d, &rel_pkg)
                                    {
                                        matched_any[di] = true;
                                        out.push(d.clone());
                                    }
                                }
                                out
                            })
                            .collect();
                    let unmatched_diags: Vec<xcloom_core::diagnostics::CompilerDiagnostic> =
                        batch_diags
                            .iter()
                            .enumerate()
                            .filter_map(|(i, d)| (!matched_any[i]).then_some(d.clone()))
                            .collect();
                    let mut out_objs = Vec::with_capacity(files.len());
                    for (file_idx, (_, key, stem, pf_base)) in files.iter().enumerate() {
                        let emitted = batch_dir.join(format!("{stem}.o"));
                        let emitted_d = batch_dir.join(format!("{stem}.d"));
                        let mut file_diags = per_file_diags[file_idx].clone();
                        if file_idx == 0 && !unmatched_diags.is_empty() {
                            file_diags.extend(unmatched_diags.iter().cloned());
                            dedup_compiler_diagnostics(&mut file_diags);
                        }
                        if !file_diags.is_empty() {
                            write_cached_sidecar_diagnostics(&emitted, &file_diags);
                        }
                        if emit_md && let Some(bk) = pf_base {
                            let _ = record_c_perfile_cas(
                                bk,
                                &emitted_d,
                                &emitted,
                                Some(&batch_dir),
                                norm_ref,
                                cache_dir,
                                global_cache_dir,
                                stat_cache,
                                produced,
                            );
                        }
                        let cas_obj = clang_dir_ref.join(format!("{key}.o"));
                        let emitted_diag = cached_diag_sidecar_path(&emitted);
                        if emitted_diag.is_file() {
                            let _ = atomic_commit_file_to_cas(
                                &emitted_diag,
                                &cached_diag_sidecar_path(&cas_obj),
                                PublishMeta::default(),
                            );
                        }
                        atomic_commit_file_to_cas(&emitted, &cas_obj, produced)?;
                        if let Some(gdir) = global_cache_dir {
                            let g_obj = gdir.join("clang").join(format!("{key}.o"));
                            if emitted_diag.is_file() {
                                let _ = atomic_commit_file_to_cas(
                                    &emitted_diag,
                                    &cached_diag_sidecar_path(&g_obj),
                                    PublishMeta::default(),
                                );
                            }
                            let _ = atomic_commit_file_to_cas(&emitted, &g_obj, produced);
                        }
                        out_objs.push(cas_obj);
                    }
                    let _ = fs::remove_dir_all(&batch_dir);
                    Ok(out_objs)
                })();
                drop(_permit);
                if batch_res.is_err() {
                    fail_ref.store(true, Ordering::Release);
                }
                res_ref.lock().unwrap().push(batch_res);
            });
        }
    });

    for r in results.into_inner().unwrap() {
        objs.extend(r?);
    }
    objs.sort();
    Ok(objs)
}

pub(super) fn normalize_c_std(raw: &str) -> String {
    raw.trim().replace("gnucxx", "gnu++").replace("cxx", "c++")
}

/// Normalize an Xcode `GCC_C_LANGUAGE_STANDARD` / `CLANG_CXX_LANGUAGE_STANDARD` value into a
/// Clang `-std=...` token, returning `None` for empty strings or `"compiler-default"`.
pub(super) fn normalize_clang_std_setting(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("compiler-default") {
        return None;
    }
    let normalized = normalize_c_std(trimmed);
    (!normalized.is_empty()).then_some(normalized)
}
