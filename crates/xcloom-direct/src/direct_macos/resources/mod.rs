//! Direct Engine resource compilers (`actool`, `ibtool`, `metal`, `xcstrings`, `momc`,
//! `mapc`), `dsymutil`, `lipo`, and shared directory-CAS staging primitives.

mod actool;
mod ibtool;
mod metal_xcstrings;
mod models_dsym;
mod png_copy;

#[cfg(feature = "oracle-tests")]
pub use actool::oracle_build_actool_compile_args;
#[cfg(test)]
pub(in crate::direct_macos) use actool::{
    build_actool_compile_args_for_options, build_actool_symbols_args_with_extra,
    catalogs_contain_any_app_icon, catalogs_contain_sticker_content,
    compute_effective_actool_cas_key, fold_alternate_icons_into_actool_key,
    fold_standalone_icon_behavior_into_actool_key, resolve_actool_backend_tag,
    resolve_catalog_app_icon, resolve_target_actool_icon_options,
    resolve_target_alternate_app_icons, try_compile_xcassets_with_rust_car,
    TargetActoolIconOptions,
};
pub(in crate::direct_macos) use actool::{
    compile_target_xcassets_actool_cached, compile_xcassets_actool_cached,
    materialize_actool_outputs, target_generates_string_catalog_symbols,
    target_generates_swift_asset_symbol_extensions, target_generates_swift_asset_symbols,
    target_xcstrings_files, ActoolRequest, ActoolResult,
};
pub(crate) use actool::{resolve_asset_catalog_optimization, resolve_target_app_icon_name};
pub(in crate::direct_macos) use ibtool::{
    compile_ibtool_entries_to_cas, compile_ibtool_to_cas, materialize_ibtool_cas,
};
#[cfg(test)]
use metal_xcstrings::metal_sdk_name;
pub(in crate::direct_macos) use metal_xcstrings::{
    build_spm_resource_bundle_info_plist_from_manifest, compile_metal_to_cas,
    compile_xcstrings_cached, compile_xcstrings_to_cas_entry,
    generate_xcstrings_swift_symbols_cached, materialize_metal_cas,
    materialize_xcstrings_cas_entry, spm_resource_bundle_id, sync_bundle_info_plist_if_changed,
    write_bundle_info_plist_file,
};
#[cfg(test)]
pub(in crate::direct_macos) use metal_xcstrings::{
    compute_xcstrings_symbols_cache_key, compute_xcstrings_symbols_cache_key_with_stat_cache,
};
#[cfg(test)]
pub(in crate::direct_macos) use models_dsym::momc_deployment_target_args;
pub(in crate::direct_macos) use models_dsym::{
    collect_generated_sources_from_dir, compile_mapc_cached, compile_mapc_to_cas,
    compile_momc_cached, compile_momc_to_cas, generate_dsym_cached, generate_momc_sources_cached,
    lipo_universal_cached, materialize_mapc_cas, materialize_momc_cas,
    target_effective_swift_version_for_codegen, DsymJob, GeneratedModelSources,
};
pub(in crate::direct_macos) use png_copy::{
    copy_bundle_resource_entry, is_png_path, CopyPngPolicy,
};

use super::keys::{atomic_commit_dir_to_cas, collect_dir_files_sorted};
use super::toolchain::run_direct_tool_ctx;
use super::toolchain::NEXT_STAGE_SEQ;
use super::DirectBuildCtx;
use crate::spm_graph::StatHashCache;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use xcloom_core::cas_entry::PublishMeta;

pub(in crate::direct_macos) fn hash_nul_parts(h: &mut Sha256, parts: &[&str]) {
    for part in parts {
        h.update(part.as_bytes());
        h.update(b"\0");
    }
}

pub(in crate::direct_macos) fn ensure_cas_dir_entry(
    ctx: &DirectBuildCtx<'_>,
    bucket: &str,
    key: &str,
    miss_label: &str,
    is_hit: impl FnOnce(&Path) -> bool,
    build: impl FnOnce(&Path) -> Result<()>,
) -> Result<PathBuf> {
    let cas_entry = ctx.cache_dir.join(bucket).join(key);
    if is_hit(&cas_entry) {
        ctx.counters.hit();
        if ctx.global_cache_dir == Some(ctx.cache_dir) {
            ctx.counters.record_global_use(bucket, key);
        }
    } else {
        ctx.counters.miss_resource(miss_label);
        commit_cas_dir_from_stage(
            ctx.cache_dir,
            bucket,
            &cas_entry,
            PublishMeta::default(),
            build,
        )?;
    }
    Ok(cas_entry)
}

pub(super) fn make_cas_stage_dir(cache_dir: &Path, bucket: &str) -> Result<PathBuf> {
    let dir = cache_dir.join(bucket).join(format!(
        ".work-{}-{}",
        std::process::id(),
        NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub(super) fn commit_cas_dir_from_stage(
    cache_dir: &Path,
    bucket: &str,
    cas_entry: &Path,
    meta: PublishMeta,
    f: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let stage = make_cas_stage_dir(cache_dir, bucket)?;
    let res = f(&stage).and_then(|()| atomic_commit_dir_to_cas(&stage, cas_entry, meta));
    let _ = fs::remove_dir_all(&stage);
    res
}

pub(super) fn ibtool_common_args(
    module_name: &str,
    min_os: &str,
    device_families: &[String],
) -> Vec<String> {
    let mut args = vec![
        "--errors".into(),
        "--warnings".into(),
        "--notices".into(),
        "--module".into(),
        module_name.to_string(),
        "--minimum-deployment-target".into(),
        min_os.to_string(),
        "--auto-activate-custom-fonts".into(),
    ];
    for dev in device_families {
        args.extend(["--target-device".into(), dev.clone()]);
    }
    args
}

pub(super) fn run_c_tool_ctx(
    bin: &Path,
    args: &[String],
    ctx: &DirectBuildCtx<'_>,
    label: &str,
) -> Result<()> {
    let _permit = ctx.budget.map(|b| b.acquire_c_slot());
    run_direct_tool_ctx(bin, args, None, ctx, label)
}

pub(super) fn hash_path_tree_into(
    h: &mut Sha256,
    root: &Path,
    rel: &str,
    stat_cache: &StatHashCache,
    label: &str,
) -> Result<()> {
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    if root.is_dir() {
        collect_dir_files_sorted(root, rel, &mut files)?;
    } else {
        files.push((rel.to_string(), root.to_path_buf()));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    for (f_rel, f_path) in &files {
        let (len, dig) = stat_cache
            .hash_file(f_path)
            .with_context(|| format!("reading {label} {}", f_path.display()))?;
        h.update(f_rel.as_bytes());
        h.update(b"\0");
        h.update(len.to_le_bytes());
        h.update(dig);
    }
    Ok(())
}

/// Helper running `f` over `items` concurrently via `std::thread::scope` (bounded by worker count)
/// while preserving exact input-order results and deterministic error reporting (lowest failing index).
pub(super) fn run_resource_items_parallel<T, R, F>(
    items: &[T],
    ctx: &DirectBuildCtx<'_>,
    f: F,
) -> Result<Vec<R>>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> Result<R> + Sync,
{
    if items.len() <= 1 {
        return items.iter().map(&f).collect();
    }
    let workers = ctx
        .budget
        .map(|b| b.total)
        .unwrap_or_else(super::toolchain::perf_core_jobs)
        .max(1)
        .min(items.len());
    if workers <= 1 {
        return items.iter().map(&f).collect();
    }
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Option<Result<R>>>> = (0..items.len())
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    std::thread::scope(|s| {
        for _ in 0..workers {
            let next_ref = &next_idx;
            let res_ref = &results;
            let f_ref = &f;
            s.spawn(move || loop {
                let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                if idx >= items.len() {
                    break;
                }
                let r = f_ref(&items[idx]);
                *res_ref[idx].lock().unwrap() = Some(r);
            });
        }
    });
    let mut out = Vec::with_capacity(items.len());
    for slot in results {
        let r = slot
            .into_inner()
            .unwrap()
            .ok_or_else(|| anyhow::anyhow!("resource compiler worker exited without result"))??;
        out.push(r);
    }
    Ok(out)
}

#[cfg(test)]
#[path = "../resources_tests.rs"]
mod resource_parity_tests;
