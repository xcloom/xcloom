//! Core Data (`momc` compilation and Swift/ObjC source codegen), mapping models (`mapc`),
//! debug symbol generation (`dsymutil`), and universal binary thinning/merging (`lipo`).

use super::super::keys::{
    atomic_commit_file_to_cas, cas_hit_file, collect_dir_files_sorted, materialize_cas_output,
};
use super::super::link::set_exec_permissions;
use super::super::toolchain::normalize_xcode_swift_language_mode;
use super::super::toolchain::run_direct_tool_ctx;
use super::super::DirectBuildCtx;
use super::{
    ensure_cas_dir_entry, hash_nul_parts, hash_path_tree_into, run_c_tool_ctx,
    run_resource_items_parallel,
};
use crate::pbxproj_build::{display_rel, ensure_safe_bundle_leaf_name, unique_cache_tmp_path};
use anyhow::{bail, Context, Result};
use plist::Value as PlistValue;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::plist_ext::read_plist_preserving_format;

/// Two-argument deployment-target flag pair for Xcode's `momc` (`--<platform>-deployment-target`
/// followed by `<min_os>` as a separate argv element; Apple's `momc` silently ignores the
/// single-token `=<min_os>` form).
pub(in crate::direct_macos) fn momc_deployment_target_args(
    platform: ApplePlatform,
    min_os: &str,
) -> [String; 2] {
    let flag = match platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator => "--iphoneos-deployment-target",
        ApplePlatform::MacOs => "--macosx-deployment-target",
        ApplePlatform::WatchOs => "--watchos-deployment-target",
        ApplePlatform::TvOs => "--appletvos-deployment-target",
        ApplePlatform::VisionOs => "--xros-deployment-target",
    };
    [flag.to_string(), min_os.to_string()]
}

/// Compile Core Data `.xcdatamodeld` / `.xcdatamodel` bundles into `.momd` / `.mom` via Xcode's
/// `momc`, cached content-addressed under `<cache_dir>/momc/<sha256>/`.
pub(in crate::direct_macos) fn compile_momc_to_cas(
    models: &[PathBuf],
    source_root: &Path,
    module_name: &str,
    min_os: &str,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<(String, PathBuf, String)>> {
    let tc = ctx.tc;
    if models.is_empty() {
        return Ok(Vec::new());
    }
    let momc = tc
        .momc_bin
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("momc not found in Xcode DEVELOPER_DIR"))?;
    run_resource_items_parallel(models, ctx, |model| -> Result<(String, PathBuf, String)> {
        if !model.exists() {
            bail!("Core Data model does not exist: {}", model.display());
        }
        let stem = model
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("invalid Core Data model name: {}", model.display()))?;
        let ext = model
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let out_name = if ext == "xcdatamodeld" {
            format!("{stem}.momd")
        } else {
            format!("{stem}.mom")
        };

        let rel = display_rel(model, source_root);
        let mut h = Sha256::new();
        hash_nul_parts(
            &mut h,
            &[
                "xcloom-direct-momc-v2",
                &rel,
                module_name,
                tc.sdk_target().sdk_platform_name(),
                min_os,
                &tc.xcode_product_build,
            ],
        );
        hash_path_tree_into(&mut h, model, &rel, ctx.stat_cache, "Core Data model file")?;
        let key = hex::encode(h.finalize());
        let cas_entry = ensure_cas_dir_entry(
            ctx,
            "momc",
            &key,
            "CoreData model (momc)",
            |d| d.join(&out_name).exists(),
            |stage| {
                let out_target = stage.join(&out_name);
                let [dt_flag, dt_ver] = momc_deployment_target_args(tc.platform, min_os);
                let args = vec![
                    format!("--sdkroot={}", tc.sdk_path.display()),
                    dt_flag,
                    dt_ver,
                    "--action".into(),
                    "compile".into(),
                    "--module".into(),
                    module_name.to_string(),
                    model.display().to_string(),
                    out_target.display().to_string(),
                ];
                run_c_tool_ctx(momc, &args, ctx, &format!("momc ({stem})"))?;
                if !out_target.exists() {
                    bail!(
                        "momc succeeded for {} but did not produce {}",
                        model.display(),
                        out_target.display()
                    );
                }
                Ok(())
            },
        )?;

        Ok((key, cas_entry, out_name))
    })
}

pub(in crate::direct_macos) fn materialize_momc_cas(
    compiled: &[(String, PathBuf, String)],
    dest_bundle_dir: &Path,
) -> Result<()> {
    if compiled.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dest_bundle_dir)?;
    for (_, cas_entry, out_name) in compiled {
        clone_or_copy_entry(&cas_entry.join(out_name), &dest_bundle_dir.join(out_name))?;
    }
    Ok(())
}

/// Compile Core Data `.xcdatamodeld` / `.xcdatamodel` bundles into `.momd` / `.mom` via Xcode's
/// `momc`, cached content-addressed under `<cache_dir>/momc/<sha256>/`.
pub(in crate::direct_macos) fn compile_momc_cached(
    models: &[PathBuf],
    source_root: &Path,
    dest_bundle_dir: &Path,
    module_name: &str,
    min_os: &str,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<String>> {
    let compiled = compile_momc_to_cas(models, source_root, module_name, min_os, ctx)?;
    materialize_momc_cas(&compiled, dest_bundle_dir)?;
    Ok(compiled.into_iter().map(|(k, _, _)| k).collect())
}

/// Generated Swift/ObjC source files produced by `momc --action generate`, `coremlc generate`, or
/// `intentbuilderc generate`.
#[derive(Debug, Clone, Default)]
pub(in crate::direct_macos) struct GeneratedModelSources {
    pub(in crate::direct_macos) swift_files: Vec<PathBuf>,
    pub(in crate::direct_macos) objc_m_files: Vec<PathBuf>,
    pub(in crate::direct_macos) objc_header_dirs: Vec<PathBuf>,
}

impl GeneratedModelSources {
    /// The same sources cloned out of the cache roots (see [`materialize_cas_output`]).
    pub(in crate::direct_macos) fn materialized(self, ctx: &DirectBuildCtx<'_>) -> Result<Self> {
        let map = |v: Vec<PathBuf>| -> Result<Vec<PathBuf>> {
            v.iter().map(|p| materialize_cas_output(ctx, p)).collect()
        };
        Ok(Self {
            swift_files: map(self.swift_files)?,
            objc_m_files: map(self.objc_m_files)?,
            objc_header_dirs: map(self.objc_header_dirs)?,
        })
    }

    pub(in crate::direct_macos) fn extend(&mut self, other: Self) {
        for (dst, src) in [
            (&mut self.swift_files, other.swift_files),
            (&mut self.objc_m_files, other.objc_m_files),
            (&mut self.objc_header_dirs, other.objc_header_dirs),
        ] {
            for p in src {
                if !dst.contains(&p) {
                    dst.push(p);
                }
            }
        }
    }

    pub(in crate::direct_macos) fn objc_pbx_sources(
        &self,
    ) -> Vec<crate::pbxproj_build::PbxSourceFile> {
        self.objc_m_files
            .iter()
            .filter_map(|p| {
                let lang = crate::pbxproj_build::SourceLanguage::from_path(p)?;
                Some(crate::pbxproj_build::PbxSourceFile {
                    path: p.clone(),
                    language: lang,
                    compiler_flags: Vec::new(),
                })
            })
            .collect()
    }
}

fn normalize_codegen_swift_version(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim).filter(|s| !s.is_empty()).map(|s| {
        let norm = normalize_xcode_swift_language_mode(s);
        if norm.contains('.') {
            norm
        } else {
            format!("{norm}.0")
        }
    })
}

pub(in crate::direct_macos) fn target_effective_swift_version_for_codegen(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
) -> Option<String> {
    normalize_codegen_swift_version(
        target
            .build_settings
            .get("SWIFT_VERSION")
            .map(String::as_str),
    )
}

pub(in crate::direct_macos) fn collect_generated_sources_from_dir(
    dir: &Path,
    out: &mut GeneratedModelSources,
) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    collect_dir_files_sorted(dir, "", &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, p) in files {
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let target_vec = match ext.as_str() {
            "swift" => &mut out.swift_files,
            "m" | "mm" | "c" | "cpp" | "cc" | "cxx" => &mut out.objc_m_files,
            "h" | "hh" | "hpp" | "hxx" => {
                if let Some(pb) = p.parent().map(Path::to_path_buf)
                    && !out.objc_header_dirs.contains(&pb)
                {
                    out.objc_header_dirs.push(pb);
                }
                continue;
            }
            _ => continue,
        };
        if !target_vec.contains(&p) {
            target_vec.push(p);
        }
    }
    Ok(())
}

/// Generate Swift / Objective-C NSManagedObject subclass & property sources from Core Data
/// `.xcdatamodeld` / `.xcdatamodel` bundles (`codeGenerationType="class"` / `"category"`) via
/// Xcode's `momc --action generate`, cached content-addressed under `<cache_dir>/momc-gen/<sha256>/`.
pub(in crate::direct_macos) fn generate_momc_sources_cached(
    models: &[PathBuf],
    source_root: &Path,
    module_name: &str,
    min_os: &str,
    swift_version: Option<&str>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<GeneratedModelSources> {
    let mut out = GeneratedModelSources::default();
    if models.is_empty() {
        return Ok(out);
    }
    let tc = ctx.tc;
    let momc = tc
        .momc_bin
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("momc not found in Xcode DEVELOPER_DIR"))?;

    let swift_ver_flag = normalize_codegen_swift_version(swift_version);

    for model in models {
        if !model.exists() {
            bail!("Core Data model does not exist: {}", model.display());
        }
        let stem = model
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("invalid Core Data model name: {}", model.display()))?;
        let rel = display_rel(model, source_root);
        let mut h = Sha256::new();
        hash_nul_parts(
            &mut h,
            &[
                "xcloom-direct-momc-gen-v2",
                &rel,
                module_name,
                tc.sdk_target().sdk_platform_name(),
                min_os,
                swift_ver_flag.as_deref().unwrap_or(""),
                &tc.xcode_product_build,
            ],
        );
        hash_path_tree_into(&mut h, model, &rel, ctx.stat_cache, "Core Data model file")?;
        let key = hex::encode(h.finalize());
        let cas_entry = ensure_cas_dir_entry(
            ctx,
            "momc-gen",
            &key,
            "CoreData codegen (momc)",
            |d| d.join(".done").is_file(),
            |stage| {
                let [dt_flag, dt_ver] = momc_deployment_target_args(tc.platform, min_os);
                let mut args = vec![
                    format!("--sdkroot={}", tc.sdk_path.display()),
                    dt_flag,
                    dt_ver,
                    "--action".into(),
                    "generate".into(),
                    "--module".into(),
                    module_name.to_string(),
                ];
                if let Some(ref sv) = swift_ver_flag {
                    args.extend(["--swift-version".into(), sv.clone()]);
                }
                args.extend([model.display().to_string(), stage.display().to_string()]);
                run_direct_tool_ctx(
                    momc,
                    &args,
                    None,
                    ctx,
                    &format!("momc --action generate ({stem})"),
                )?;
                fs::write(stage.join(".done"), b"ok")?;
                Ok(())
            },
        )?;

        collect_generated_sources_from_dir(&cas_entry, &mut out)?;
    }

    out.swift_files.sort();
    out.objc_m_files.sort();
    out.objc_header_dirs.sort();
    out.materialized(ctx)
}

/// Compile Core Data `.xcmappingmodel` bundles into `.cdm` via Xcode's `mapc`, cached
/// content-addressed under `<cache_dir>/mapc/<sha256>/`.
pub(in crate::direct_macos) fn compile_mapc_to_cas(
    mapping_models: &[PathBuf],
    source_root: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<(PathBuf, String)>> {
    let tc = ctx.tc;
    if mapping_models.is_empty() {
        return Ok(Vec::new());
    }
    let mapc = tc
        .mapc_bin
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("mapc not found in Xcode DEVELOPER_DIR"))?;
    run_resource_items_parallel(mapping_models, ctx, |model| -> Result<(PathBuf, String)> {
        if !model.exists() {
            bail!(
                "Core Data mapping model does not exist: {}",
                model.display()
            );
        }
        let stem = model
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("invalid Core Data mapping model name: {}", model.display())
            })?;
        ensure_safe_bundle_leaf_name(stem, "Core Data mapping model name")?;
        let out_name = format!("{stem}.cdm");

        let rel = display_rel(model, source_root);
        let mut h = Sha256::new();
        hash_nul_parts(
            &mut h,
            &[
                "xcloom-direct-mapc-v1",
                &rel,
                tc.sdk_target().sdk_platform_name(),
                &tc.xcode_product_build,
            ],
        );
        hash_path_tree_into(
            &mut h,
            model,
            &rel,
            ctx.stat_cache,
            "Core Data mapping model file",
        )?;
        let key = hex::encode(h.finalize());
        let cas_entry = ensure_cas_dir_entry(
            ctx,
            "mapc",
            &key,
            "CoreData mapping model (mapc)",
            |d| d.join(&out_name).exists(),
            |stage| {
                let out_target = stage.join(&out_name);
                let args = vec![
                    model.display().to_string(),
                    out_target.display().to_string(),
                    "--mapc-no-warnings".into(),
                ];
                run_c_tool_ctx(mapc, &args, ctx, &format!("mapc ({stem})"))?;
                if !out_target.exists() {
                    bail!(
                        "mapc succeeded for {} but did not produce {}",
                        model.display(),
                        out_target.display()
                    );
                }
                Ok(())
            },
        )?;

        Ok((cas_entry, out_name))
    })
}

pub(in crate::direct_macos) fn materialize_mapc_cas(
    compiled: &[(PathBuf, String)],
    dest_bundle_dir: &Path,
) -> Result<()> {
    if compiled.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dest_bundle_dir)?;
    for (cas_entry, out_name) in compiled {
        clone_or_copy_entry(&cas_entry.join(out_name), &dest_bundle_dir.join(out_name))?;
    }
    Ok(())
}

/// Compile Core Data `.xcmappingmodel` bundles into `.cdm` via Xcode's `mapc`, cached
/// content-addressed under `<cache_dir>/mapc/<sha256>/`.
pub(in crate::direct_macos) fn compile_mapc_cached(
    mapping_models: &[PathBuf],
    source_root: &Path,
    dest_bundle_dir: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<()> {
    let compiled = compile_mapc_to_cas(mapping_models, source_root, ctx)?;
    materialize_mapc_cas(&compiled, dest_bundle_dir)
}

#[derive(Debug, Clone)]
pub(in crate::direct_macos) struct DsymJob {
    pub(in crate::direct_macos) bundle_name: String,
    pub(in crate::direct_macos) exec_name: String,
    pub(in crate::direct_macos) bundle_id: String,
    pub(in crate::direct_macos) short_version: String,
    pub(in crate::direct_macos) macho_path: PathBuf,
}

/// Generate a `<bundle_name>.dSYM` bundle for an unstripped Mach-O executable using `dsymutil`,
/// preserving Apple's exact `Contents/Resources/DWARF/<exec_name>` + `Info.plist` layout and
/// caching content-addressed in `<cache_dir>/dsym/<key>/<bundle_name>.dSYM` by input Mach-O SHA-256.
pub(in crate::direct_macos) fn generate_dsym_cached(
    job: &DsymJob,
    dest_products_dir: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<PathBuf> {
    let tc = ctx.tc;
    let dsymutil = tc
        .dsymutil_bin
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("dsymutil not found in Xcode toolchain or /usr/bin"))?;
    let (_, macho_sha256) = ctx.stat_cache.hash_file(&job.macho_path).with_context(|| {
        format!(
            "reading unstripped Mach-O for dSYM: {}",
            job.macho_path.display()
        )
    })?;
    let dsym_leaf = format!("{}.dSYM", job.bundle_name);
    let safe_exec_name = if job.exec_name.trim().is_empty() {
        job.bundle_name
            .split('.')
            .next()
            .unwrap_or("bin")
            .to_string()
    } else {
        job.exec_name.clone()
    };

    let mut h = Sha256::new();
    hash_nul_parts(
        &mut h,
        &[
            "xcloom-direct-dsym-v2",
            &tc.xcode_product_build,
            &dsym_leaf,
            &safe_exec_name,
            &job.bundle_id,
            &job.short_version,
        ],
    );
    h.update(macho_sha256);
    let key = hex::encode(h.finalize());

    let cas_entry = ensure_cas_dir_entry(
        ctx,
        "dsym",
        &key,
        "dSYM generation (dsymutil)",
        |d| d.join(&dsym_leaf).join("Contents/Resources/DWARF").is_dir(),
        |stage| {
            let stage_in_dir = stage.join(".in");
            fs::create_dir_all(&stage_in_dir)?;
            let staged_in_bin = stage_in_dir.join(&safe_exec_name);
            clone_or_copy_entry(&job.macho_path, &staged_in_bin)?;
            let staged_dsym = stage.join(&dsym_leaf);
            let args = vec![
                staged_in_bin.display().to_string(),
                "-o".into(),
                staged_dsym.display().to_string(),
            ];
            let res = run_direct_tool_ctx(
                dsymutil,
                &args,
                None,
                ctx,
                &format!("dsymutil ({})", job.bundle_name),
            );
            let _ = fs::remove_dir_all(&stage_in_dir);
            res?;
            if !staged_dsym.join("Contents/Resources/DWARF").is_dir() {
                bail!(
                    "dsymutil completed for {} without emitting DWARF payload in {}",
                    job.macho_path.display(),
                    staged_dsym.display()
                );
            }
            let dsym_plist = staged_dsym.join("Contents/Info.plist");
            if dsym_plist.is_file()
                && let Ok((mut dict, fmt)) = read_plist_preserving_format(&dsym_plist)
            {
                let mut changed = false;
                if !job.bundle_id.is_empty() {
                    dict.insert(
                        "CFBundleIdentifier".into(),
                        PlistValue::String(format!("com.apple.xcode.dsym.{}", job.bundle_id)),
                    );
                    changed = true;
                }
                if !job.short_version.is_empty() {
                    dict.insert(
                        "CFBundleShortVersionString".into(),
                        PlistValue::String(job.short_version.clone()),
                    );
                    changed = true;
                }
                if changed {
                    let _ =
                        xcloom_core::plist_ext::write_plist_with_format(&dsym_plist, &dict, fmt);
                }
            }
            Ok(())
        },
    )?;
    let cas_dsym = cas_entry.join(&dsym_leaf);

    fs::create_dir_all(dest_products_dir)?;
    let dst_dsym = dest_products_dir.join(&dsym_leaf);
    clone_or_copy_entry(&cas_dsym, &dst_dsym)?;
    Ok(dst_dsym)
}

/// Combine multiple single-architecture Mach-O slices (e.g. `arm64` + `arm64_32` for watchOS)
/// into a universal fat Mach-O executable using `lipo -create`, cached in CAS by input digests.
pub(in crate::direct_macos) fn lipo_universal_cached(
    slices: &[(&str, &Path)],
    out_path: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(String, PathBuf)> {
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    if slices.is_empty() {
        bail!("lipo_universal_cached called with zero architecture slices");
    }
    if slices.len() == 1 {
        let (_, sha) = ctx.stat_cache.hash_file(slices[0].1)?;
        let key = hex::encode(sha);
        clone_or_copy_entry(slices[0].1, out_path)?;
        set_exec_permissions(out_path)?;
        return Ok((key, slices[0].1.to_path_buf()));
    }
    let lipo_bin = tc
        .lipo_bin
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("lipo not found in Xcode toolchain or /usr/bin"))?;
    let mut h = Sha256::new();
    h.update(b"xcloom-direct-lipo-v2\0");
    let mut sorted: Vec<(&str, &Path, u64, [u8; 32])> = Vec::with_capacity(slices.len());
    for &(arch, path) in slices {
        let (len, d) = ctx.stat_cache.hash_file(path)?;
        sorted.push((arch, path, len, d));
    }
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    for (arch, _, len, d) in &sorted {
        h.update(arch.as_bytes());
        h.update(b"\0");
        h.update(len.to_le_bytes());
        h.update(d);
    }
    let key = hex::encode(h.finalize());
    let cas_bin = cache_dir.join("lipo").join(&key).join("bin");
    if cas_hit_file(&cas_bin) {
        counters.hit();
        if ctx.global_cache_dir == Some(cache_dir) {
            counters.record_global_use("lipo", &key);
        }
    } else {
        counters.miss_link("universal binary (lipo)");
        let tmp_out = unique_cache_tmp_path(&cache_dir.join("lipo"), &key, "bin");
        if let Some(parent) = tmp_out.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut args: Vec<String> = vec!["-create".into()];
        for (_, p, _, _) in &sorted {
            args.push(p.display().to_string());
        }
        args.push("-output".into());
        args.push(tmp_out.display().to_string());
        if let Err(e) = run_direct_tool_ctx(lipo_bin, &args, None, ctx, "lipo -create") {
            let _ = fs::remove_file(&tmp_out);
            return Err(e);
        }
        set_exec_permissions(&tmp_out)?;
        atomic_commit_file_to_cas(&tmp_out, &cas_bin, PublishMeta::default())?;
        let _ = fs::remove_file(&tmp_out);
    }
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    clone_or_copy_entry(&cas_bin, out_path)?;
    set_exec_permissions(out_path)?;
    Ok((key, cas_bin))
}
