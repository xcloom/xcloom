//! Post-build app artifacts: dSYM generation and optional `.ipa` packing.

use super::*;
use crate::pbxproj_build::ResolvedPbxTarget;
use anyhow::Result;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_pack::zip_parallel::pack_directory_to_ipa_zip;

pub(in crate::direct_macos) fn generate_app_dsyms(
    target: &ResolvedPbxTarget,
    main_dsym_job: DsymJob,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
    built_watch_companions: &[BuiltWatchCompanion],
    products_dir: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<PathBuf>> {
    let mut dsym_jobs: Vec<DsymJob> = vec![main_dsym_job];
    for dep_id in &target.dependency_target_ids {
        if let Some(dep_art) = built_deps.get(dep_id) {
            let Some(ref unstripped) = dep_art.unstripped_macho_path else {
                continue;
            };
            if !unstripped.is_file() {
                continue;
            }
            let bname = if let Some(ref apx) = dep_art.appex_bundle {
                apx.file_name().map(|s| s.to_string_lossy().into_owned())
            } else if let Some(ref fwb) = dep_art.framework_bundle {
                fwb.file_name().map(|s| s.to_string_lossy().into_owned())
            } else if dep_art.product_type == "com.apple.product-type.library.dynamic" {
                dep_art
                    .link_path
                    .as_deref()
                    .and_then(|p| p.file_name())
                    .map(|s| s.to_string_lossy().into_owned())
            } else {
                None
            };
            if let Some(bn) = bname
                && !dsym_jobs.iter().any(|existing| existing.bundle_name == bn)
            {
                dsym_jobs.push(DsymJob {
                    bundle_name: bn,
                    exec_name: dep_art.product_name.clone(),
                    bundle_id: dep_art.bundle_id.clone(),
                    short_version: dep_art.short_version.clone(),
                    macho_path: unstripped.clone(),
                });
            }
        }
    }
    for bwc in built_watch_companions {
        for job in &bwc.dsym_jobs {
            if job.macho_path.is_file()
                && !dsym_jobs
                    .iter()
                    .any(|existing| existing.bundle_name == job.bundle_name)
            {
                dsym_jobs.push(job.clone());
            }
        }
    }
    let mut generated: Vec<PathBuf> = dsym_jobs
        .par_iter()
        .map(|job| generate_dsym_cached(job, products_dir, ctx))
        .collect::<Result<Vec<_>>>()?;
    generated.sort();
    Ok(generated)
}

pub(in crate::direct_macos) fn pack_optional_app_ipa(
    opts: &MacosDirectBuildOptions,
    app_dir: &Path,
    app_bundle_name: &str,
) -> Result<(Option<PathBuf>, Option<u64>)> {
    if let Some(ref out_ipa) = opts.output_ipa {
        if let Some(parent) = out_ipa.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let stage_tmp = tempfile::Builder::new()
            .prefix("xcloom-direct-ipa-")
            .tempdir_in(&opts.work_dir)?;
        let payload_app = stage_tmp.path().join("Payload").join(app_bundle_name);
        fs::create_dir_all(payload_app.parent().unwrap())?;
        clone_or_copy_entry(app_dir, &payload_app)?;
        let zip_info = pack_directory_to_ipa_zip(stage_tmp.path(), &["Payload"], out_ipa)?;
        Ok((Some(out_ipa.clone()), Some(zip_info.ipa_bytes)))
    } else {
        Ok((None, None))
    }
}
