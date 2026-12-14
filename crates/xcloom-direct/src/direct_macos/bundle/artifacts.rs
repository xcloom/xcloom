//! Post-build app artifacts: dSYM generation and optional `.ipa` packing.

use super::{
    generate_dsym_cached, BuiltDirectSpmTarget, BuiltDirectTarget, BuiltWatchCompanion,
    DirectBuildCtx, DsymJob, MacosDirectBuildOptions,
};
use crate::pbxproj_build::ResolvedPbxTarget;
use anyhow::Result;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_pack::zip_parallel::pack_directory_to_ipa_zip;

pub(in crate::direct_macos) fn dsym_job_for_dynamic_spm_framework(
    fw_dir: &Path,
    macho_path: PathBuf,
    exec_name: &str,
) -> Option<DsymJob> {
    if !macho_path.is_file() {
        return None;
    }
    let bundle_name = fw_dir.file_name()?.to_string_lossy().into_owned();
    let bundle_id =
        xcloom_core::plist_ext::read_plist_preserving_format(&fw_dir.join("Info.plist"))
            .ok()
            .and_then(|(d, _)| {
                d.get("CFBundleIdentifier")
                    .and_then(|v| v.as_string())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| exec_name.to_string());
    Some(DsymJob {
        bundle_name,
        exec_name: exec_name.to_string(),
        bundle_id,
        short_version: "1.0".into(),
        macho_path,
    })
}

pub(in crate::direct_macos) fn generate_app_dsyms(
    target: &ResolvedPbxTarget,
    main_dsym_job: DsymJob,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
    spm_deps: &[&BuiltDirectSpmTarget],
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
            for (exec_name, fw_dir) in &dep_art.embedded_dynamic_spm_frameworks {
                let Some(bn) = fw_dir.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !dsym_jobs.iter().any(|e| e.bundle_name == bn)
                    && let Some(job) = dsym_job_for_dynamic_spm_framework(
                        fw_dir,
                        fw_dir.join(exec_name),
                        exec_name,
                    )
                {
                    dsym_jobs.push(job);
                }
            }
        }
    }
    for spm_art in spm_deps {
        let Some(ref fw_dir) = spm_art.dynamic_framework_bundle else {
            continue;
        };
        let Some(bn) = fw_dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let exec_name = bn.trim_end_matches(".framework");
        if !dsym_jobs.iter().any(|e| e.bundle_name == bn)
            && let Some(job) =
                dsym_job_for_dynamic_spm_framework(fw_dir, fw_dir.join(exec_name), exec_name)
        {
            dsym_jobs.push(job);
        }
    }
    for bwc in built_watch_companions {
        merge_watch_companion_dsym_jobs(
            &mut dsym_jobs,
            bwc.dsym_jobs.iter().filter(|j| j.macho_path.is_file()),
        );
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

/// Insert a `-watchos` suffix before known bundle extensions (`Shared.framework` ->
/// `Shared-watchos.framework`) so a watchOS companion `.dSYM` does not collide with an identically
/// named iOS bundle while keeping `exec_name` intact for `dsymutil`.
fn disambiguate_watch_dsym_bundle_name(bundle_name: &str, existing: &[DsymJob]) -> String {
    let (stem, ext) = [".framework", ".dylib", ".appex", ".app"]
        .iter()
        .find_map(|s| bundle_name.strip_suffix(s).map(|base| (base, *s)))
        .unwrap_or((bundle_name, ""));
    for n in 1usize.. {
        let candidate = if n == 1 {
            format!("{stem}-watchos{ext}")
        } else {
            format!("{stem}-watchos{n}{ext}")
        };
        if !existing
            .iter()
            .any(|e| e.bundle_name.eq_ignore_ascii_case(&candidate))
        {
            return candidate;
        }
    }
    unreachable!()
}

fn merge_watch_companion_dsym_jobs<'a>(
    dsym_jobs: &mut Vec<DsymJob>,
    watch_jobs: impl IntoIterator<Item = &'a DsymJob>,
) {
    for job in watch_jobs {
        if dsym_jobs.iter().any(|e| e.macho_path == job.macho_path) {
            continue;
        }
        let mut merged = job.clone();
        if dsym_jobs
            .iter()
            .any(|e| e.bundle_name.eq_ignore_ascii_case(&merged.bundle_name))
        {
            merged.bundle_name =
                disambiguate_watch_dsym_bundle_name(&merged.bundle_name, dsym_jobs);
        }
        dsym_jobs.push(merged);
    }
}

#[cfg(test)]
#[path = "artifacts_tests.rs"]
mod tests;
