use super::*;
use crate::pbxproj_build::{
    build_resolved_appex_info_plist_with_manifest, c99_ext_identifier,
    compute_object_cache_toolchain_digest, display_rel, require_target_bundle_id,
    split_shell_words, substitute_build_variables, validate_compiler_flags, PbxProject,
    PbxScriptStage, PbxSourceFile, ResolvedPbxTarget, SourceLanguage, PRODUCT_TYPE_RESOURCE_BUNDLE,
};
use crate::spm_macros::CompiledHostMacroPlugin;
use crate::xcframework::{resolve_xcframework_slice_for_target, ResolvedXcFrameworkSlice};
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value as PlistValue};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};
use xcloom_car::merge_partial_info_plist;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_sign::{write_entitlements_plist_file, ProvisioningProfileMeta, SigningMaterial};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct DirTreeStatSig {
    pub(super) count: usize,
    pub(super) max_ns: u128,
    #[serde(with = "super::receipt::hex32")]
    pub(super) tree_sha256: [u8; 32],
}

pub(super) fn dir_tree_stat_signature(root: &Path) -> DirTreeStatSig {
    dir_tree_stat_signature_excluding(root, &[])
}

pub(super) fn dir_tree_stat_signature_excluding(
    root: &Path,
    skip_top_names: &[&str],
) -> DirTreeStatSig {
    type StatEntry = (String, u8, u64, i64, u32, u64);
    fn walk(
        p: &Path,
        prefix: &str,
        is_root: bool,
        skip_top: &[&str],
        max_ns: &mut u128,
        entries: &mut Vec<StatEntry>,
    ) {
        let Ok(meta) = fs::symlink_metadata(p) else {
            return;
        };
        let ft = meta.file_type();
        if !is_root {
            let ns = meta
                .modified()
                .ok()
                .and_then(|mt| mt.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            if ns > *max_ns {
                *max_ns = ns;
            }
            let kind: u8 = if ft.is_symlink() {
                b'L'
            } else if ft.is_dir() {
                b'D'
            } else {
                b'F'
            };
            #[cfg(unix)]
            let (mtime_sec, mtime_nsec, ino) = {
                use std::os::unix::fs::MetadataExt;
                (meta.mtime(), meta.mtime_nsec() as u32, meta.ino())
            };
            #[cfg(not(unix))]
            let (mtime_sec, mtime_nsec, ino) = {
                let (sec, nsec) = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
                    .unwrap_or((0, 0));
                (sec, nsec, 0u64)
            };
            entries.push((
                prefix.to_string(),
                kind,
                meta.len(),
                mtime_sec,
                mtime_nsec,
                ino,
            ));
        }
        if ft.is_dir()
            && let Ok(rd) = fs::read_dir(p)
        {
            for ent in rd.flatten() {
                let child = ent.path();
                let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if is_root && skip_top.contains(&name) {
                    continue;
                }
                let rel = if prefix.is_empty() {
                    name.to_string()
                } else {
                    format!("{prefix}/{name}")
                };
                walk(&child, &rel, false, skip_top, max_ns, entries);
            }
        }
    }
    let mut max_ns = 0u128;
    let mut entries: Vec<StatEntry> = Vec::new();
    walk(root, "", true, skip_top_names, &mut max_ns, &mut entries);
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = sha2::Sha256::new();
    h.update(b"xcloom-dir-tree-stat-v1\0");
    for (rel, kind, len, mtime_sec, mtime_nsec, ino) in &entries {
        h.update([*kind]);
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(len.to_le_bytes());
        h.update(mtime_sec.to_le_bytes());
        h.update(mtime_nsec.to_le_bytes());
        h.update(ino.to_le_bytes());
    }
    DirTreeStatSig {
        count: entries.len(),
        max_ns,
        tree_sha256: h.finalize().into(),
    }
}

/// Stat signature for a single signable code item returned by `xcloom_sign::code_items`:
/// recurses for bundle directories and hashes the file's own metadata for standalone Mach-O files
/// (e.g. `Frameworks/libfoo.dylib`, `Contents/Helpers/tool`, `Contents/MacOS/extra-bin`).
fn stat_sig_for_code_item(item: &Path) -> DirTreeStatSig {
    let Ok(meta) = fs::symlink_metadata(item) else {
        return DirTreeStatSig::default();
    };
    if meta.file_type().is_dir() {
        return dir_tree_stat_signature(item);
    }
    let ns = meta
        .modified()
        .ok()
        .and_then(|mt| mt.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let kind: u8 = if meta.file_type().is_symlink() {
        b'L'
    } else {
        b'F'
    };
    #[cfg(unix)]
    let (mtime_sec, mtime_nsec, ino) = {
        use std::os::unix::fs::MetadataExt;
        (meta.mtime(), meta.mtime_nsec() as u32, meta.ino())
    };
    #[cfg(not(unix))]
    let (mtime_sec, mtime_nsec, ino) = {
        let (sec, nsec) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
            .unwrap_or((0, 0));
        (sec, nsec, 0u64)
    };
    let mut h = Sha256::new();
    h.update(b"xcloom-code-item-stat-v1\0");
    h.update([kind]);
    h.update(meta.len().to_le_bytes());
    h.update(mtime_sec.to_le_bytes());
    h.update(mtime_nsec.to_le_bytes());
    h.update(ino.to_le_bytes());
    DirTreeStatSig {
        count: 1,
        max_ns: ns,
        tree_sha256: h.finalize().into(),
    }
}

/// Snapshot all nested signable code items inside `app_dir` (excluding `app_dir` itself) using
/// `xcloom_sign::code_items`, covering `Frameworks`, `SharedFrameworks`, `PlugIns`, `Extensions`,
/// `XPCServices`, `Helpers`, `Library`, `AppClips`, `Watch`, and standalone Mach-O executables.
pub(super) fn snapshot_nested_code_items(app_dir: &Path) -> BTreeMap<PathBuf, DirTreeStatSig> {
    xcloom_sign::code_items(app_dir)
        .into_iter()
        .filter(|p| p != app_dir)
        .map(|p| {
            let sig = stat_sig_for_code_item(&p);
            (p, sig)
        })
        .collect()
}

/// Resolved dependency & compiler-flag inputs shared by app and non-app Xcode targets.
pub(super) struct TargetCompileInputs {
    pub(super) target_spm_deps: Vec<BuiltDirectSpmTarget>,
    /// SwiftPM products owned by transitive non-appex Xcode target dependencies (e.g. a dynamic
    /// framework like `WMF.framework` depending on `WMFComponents`/`WMFData`), exposed for
    /// compile-time module/header lookup and host app resource-bundle embedding without duplicating
    /// static archives into downstream binaries.
    pub(super) transitive_dep_spm_deps: Vec<BuiltDirectSpmTarget>,
    pub(super) resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(super) target_macro_plugins: Vec<CompiledHostMacroPlugin>,
    pub(super) effective_header_dirs: Vec<PathBuf>,
    pub(super) extra_c_defs: Vec<String>,
    pub(super) extra_cflags: Vec<String>,
    pub(super) extra_cxxflags: Vec<String>,
    pub(super) dep_swiftmodules: Vec<(String, PathBuf, Option<[u8; 32]>)>,
    pub(super) has_recompiled_abi_pruned_dep: bool,
    pub(super) dep_modulemaps: Vec<PathBuf>,
    pub(super) dep_framework_dirs: Vec<PathBuf>,
    pub(super) dev_lang: String,
    pub(super) device_families: Vec<String>,
}

pub(super) struct TargetCompileInputsRequest<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) proj: &'a PbxProject,
    pub(super) built_deps: &'a BTreeMap<String, BuiltDirectTarget>,
    pub(super) spm_compiled: &'a CompiledSpmGraphOut,
    pub(super) tc: &'a MacosDirectToolchain,
    pub(super) arch: &'a str,
    pub(super) flag_policy: Option<&'a crate::flag_policy::FlagPathPolicy>,
    pub(super) source_packages_dirs: &'a [PathBuf],
}

pub(super) fn collect_target_compile_inputs(
    req: &TargetCompileInputsRequest<'_>,
) -> Result<TargetCompileInputs> {
    let TargetCompileInputsRequest {
        target,
        proj,
        built_deps,
        spm_compiled,
        tc,
        arch,
        flag_policy,
        source_packages_dirs,
    } = *req;
    let target_spm_deps =
        resolve_direct_spm_artifacts(&target.swift_package_products, spm_compiled)?;
    // Collect SwiftPM products from transitive non-appex Xcode target dependencies (e.g. an app
    // extension or app target importing SwiftPM modules exposed through a dynamic framework
    // dependency), mirroring Xcode's shared `BUILT_PRODUCTS_DIR` module search visibility.
    let mut transitive_spm_prods: Vec<crate::pbxproj_build::PbxSwiftPackageProductDep> = Vec::new();
    {
        let targets_by_id: BTreeMap<&str, &ResolvedPbxTarget> =
            proj.targets.iter().map(|t| (t.id.as_str(), t)).collect();
        let mut visited: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        let mut stack: Vec<&str> = target
            .dependency_target_ids
            .iter()
            .map(String::as_str)
            .collect();
        while let Some(did) = stack.pop() {
            if !visited.insert(did) {
                continue;
            }
            if let Some(dep_t) = targets_by_id.get(did).copied() {
                if dep_t.is_app_extension()
                    || dep_t.product_type == "com.apple.product-type.application"
                {
                    continue;
                }
                for prod in &dep_t.swift_package_products {
                    if !target.swift_package_products.contains(prod)
                        && !transitive_spm_prods.contains(prod)
                    {
                        transitive_spm_prods.push(prod.clone());
                    }
                }
                for next_id in &dep_t.dependency_target_ids {
                    stack.push(next_id.as_str());
                }
            }
        }
    }
    let transitive_dep_spm_deps: Vec<BuiltDirectSpmTarget> = if transitive_spm_prods.is_empty() {
        Vec::new()
    } else {
        let direct_keys: std::collections::BTreeSet<&str> =
            target_spm_deps.iter().map(|a| a.key.as_str()).collect();
        resolve_direct_spm_artifacts(&transitive_spm_prods, spm_compiled)?
            .into_iter()
            .filter(|a| !direct_keys.contains(a.key.as_str()))
            .collect()
    };

    let mut implicit_compile_spm_deps: Vec<BuiltDirectSpmTarget> = {
        let mut all_prods = target.swift_package_products.clone();
        for p in &transitive_spm_prods {
            if !all_prods.contains(p) {
                all_prods.push(p.clone());
            }
        }
        let declared_keys: std::collections::BTreeSet<&str> = target_spm_deps
            .iter()
            .chain(transitive_dep_spm_deps.iter())
            .map(|a| a.key.as_str())
            .collect();
        resolve_direct_spm_compile_only_artifacts(&all_prods, spm_compiled)
            .into_iter()
            .filter(|a| !declared_keys.contains(a.key.as_str()))
            .collect()
    };
    let mut shared_graph_imported_spm_deps: Vec<BuiltDirectSpmTarget> = Vec::new();
    {
        let already_keys: std::collections::BTreeSet<String> = target_spm_deps
            .iter()
            .chain(transitive_dep_spm_deps.iter())
            .chain(implicit_compile_spm_deps.iter())
            .map(|a| a.key.clone())
            .collect();
        let needed_keys: std::collections::BTreeSet<String> =
            spm_compiled.built_targets.keys().cloned().collect();
        let matched = discover_shared_spm_import_keys_for_xcode_target(
            &target.sources,
            &proj.source_root,
            &spm_compiled.graph,
            &needed_keys,
            &already_keys,
            tc.platform,
        );
        let mut seen = already_keys;
        let mut stack = matched;
        while let Some(tk) = stack.pop() {
            if !seen.insert(tk.clone()) {
                continue;
            }
            if let Some(spec) = spm_compiled.graph.targets.get(&tk)
                && spec.target_type != crate::spm_graph::SpmTargetType::Macro
            {
                for dk in spm_compiled.graph.compile_dep_keys(&tk) {
                    if !seen.contains(dk) {
                        stack.push(dk.to_string());
                    }
                }
            }
            if let Some(art) = spm_compiled.built_targets.get(&tk) {
                shared_graph_imported_spm_deps.push(art.clone());
            }
        }
    }
    implicit_compile_spm_deps.extend(shared_graph_imported_spm_deps.iter().cloned());

    let mut resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice> = Vec::new();
    for xcf_path in &target.xcframeworks {
        resolved_xcframeworks.push(resolve_xcframework_slice_for_target(
            xcf_path,
            tc.sdk_target(),
            arch,
        )?);
    }
    for spm_art in target_spm_deps
        .iter()
        .chain(transitive_dep_spm_deps.iter())
        .chain(shared_graph_imported_spm_deps.iter())
    {
        for xcf_slice in &spm_art.xcframeworks {
            if !resolved_xcframeworks
                .iter()
                .any(|x| x.xcframework_dir == xcf_slice.xcframework_dir)
            {
                resolved_xcframeworks.push(xcf_slice.clone());
            }
        }
    }

    let mut target_macro_plugins: Vec<CompiledHostMacroPlugin> = Vec::new();
    for spm_art in target_spm_deps
        .iter()
        .chain(transitive_dep_spm_deps.iter())
        .chain(implicit_compile_spm_deps.iter())
    {
        for mp in &spm_art.macro_plugins {
            if !target_macro_plugins
                .iter()
                .any(|x| x.module_name == mp.module_name)
            {
                target_macro_plugins.push(mp.clone());
            }
        }
    }

    let mut effective_header_dirs: Vec<PathBuf> = target
        .header_search_dirs
        .iter()
        .filter_map(|hd| {
            crate::pbxproj_build::remap_header_search_dir(
                hd,
                &tc.sdk_path,
                &proj.source_root,
                source_packages_dirs,
            )
        })
        .collect();
    for spm_art in target_spm_deps
        .iter()
        .chain(transitive_dep_spm_deps.iter())
        .chain(implicit_compile_spm_deps.iter())
    {
        if let Some(ref pub_hdr) = spm_art.public_headers_dir
            && !effective_header_dirs.contains(pub_hdr)
        {
            effective_header_dirs.push(pub_hdr.clone());
        }
    }

    let extra_c_defs: Vec<String> = target
        .build_settings
        .get("GCC_PREPROCESSOR_DEFINITIONS")
        .map(|s| split_shell_words(s))
        .unwrap_or_default()
        .into_iter()
        .filter(|t| !t.is_empty() && t != "$(inherited)")
        .map(|d| {
            if d.starts_with("-D") {
                d
            } else {
                format!("-D{d}")
            }
        })
        .collect();
    let extra_cflags: Vec<String> = target
        .build_settings
        .get("OTHER_CFLAGS")
        .map(|s| split_shell_words(s))
        .unwrap_or_default()
        .into_iter()
        .filter(|t| !t.is_empty() && t != "$(inherited)")
        .collect();
    validate_compiler_flags(&extra_cflags)?;
    validate_direct_flags_with_policy(
        &extra_cflags,
        crate::flag_policy::FlagDialect::Clang,
        &proj.source_root,
        flag_policy,
        "OTHER_CFLAGS",
    )?;
    let extra_cxxflags: Vec<String> = target
        .build_settings
        .get("OTHER_CPLUSPLUSFLAGS")
        .map(|s| split_shell_words(s))
        .unwrap_or_default()
        .into_iter()
        .filter(|t| !t.is_empty() && t != "$(inherited)")
        .collect();
    validate_compiler_flags(&extra_cxxflags)?;
    validate_direct_flags_with_policy(
        &extra_cxxflags,
        crate::flag_policy::FlagDialect::Clang,
        &proj.source_root,
        flag_policy,
        "OTHER_CPLUSPLUSFLAGS",
    )?;
    for src in &target.sources {
        if !src.compiler_flags.is_empty() {
            let dialect = if src.language == SourceLanguage::Swift {
                crate::flag_policy::FlagDialect::Swift
            } else {
                crate::flag_policy::FlagDialect::Clang
            };
            validate_direct_flags_with_policy(
                &src.compiler_flags,
                dialect,
                &proj.source_root,
                flag_policy,
                "per-file COMPILER_FLAGS",
            )?;
        }
    }

    let mut dep_swiftmodules: Vec<(String, PathBuf, Option<[u8; 32]>)> = Vec::new();
    let mut dep_modulemaps: Vec<PathBuf> = Vec::new();
    let mut dep_framework_dirs: Vec<PathBuf> = Vec::new();
    let mut has_recompiled_abi_pruned_dep = collect_built_dep_compile_inputs(
        target,
        proj,
        built_deps,
        &mut dep_swiftmodules,
        &mut dep_modulemaps,
        &mut dep_framework_dirs,
        &mut effective_header_dirs,
    );
    for spm_art in target_spm_deps
        .iter()
        .chain(transitive_dep_spm_deps.iter())
        .chain(implicit_compile_spm_deps.iter())
    {
        if spm_art.recompiled_this_build && spm_art.abi_pruned {
            has_recompiled_abi_pruned_dep = true;
        }
        if let Some(ref sm) = spm_art.swiftmodule_dir
            && !dep_swiftmodules
                .iter()
                .any(|(m, d, _)| m == &spm_art.module_name && d == sm)
        {
            dep_swiftmodules.push((
                spm_art.module_name.clone(),
                sm.clone(),
                spm_art.swiftmodule_digest,
            ));
        }
        if let Some(ref mm) = spm_art.modulemap_path
            && !dep_modulemaps.contains(mm)
        {
            dep_modulemaps.push(mm.clone());
        }
    }
    for spm_art in &implicit_compile_spm_deps {
        for xcf in &spm_art.xcframeworks {
            if xcf.framework_name.is_some() && !dep_framework_dirs.contains(&xcf.slice_dir) {
                dep_framework_dirs.push(xcf.slice_dir.clone());
            }
            if let Some(ref hd) = xcf.headers_dir
                && !effective_header_dirs.contains(hd)
            {
                effective_header_dirs.push(hd.clone());
            }
            if xcf.framework_name.is_none()
                && let Some(ref mm) = xcf.modulemap_path
                && !dep_modulemaps.contains(mm)
            {
                dep_modulemaps.push(mm.clone());
            }
        }
    }
    let provided_dep_mods = collect_provided_dep_module_names(&dep_framework_dirs, &dep_modulemaps);
    let extra_cflags =
        filter_duplicate_pod_modulemap_flags(&extra_cflags, &provided_dep_mods, false);
    let extra_cxxflags =
        filter_duplicate_pod_modulemap_flags(&extra_cxxflags, &provided_dep_mods, false);

    let dev_lang = target
        .build_settings
        .get("DEVELOPMENT_LANGUAGE")
        .cloned()
        .unwrap_or_else(|| "en".to_string());
    let device_families = resolve_target_devices(
        tc.platform,
        target
            .build_settings
            .get("TARGETED_DEVICE_FAMILY")
            .map(String::as_str),
    );

    Ok(TargetCompileInputs {
        target_spm_deps,
        transitive_dep_spm_deps,
        resolved_xcframeworks,
        target_macro_plugins,
        effective_header_dirs,
        extra_c_defs,
        extra_cflags,
        extra_cxxflags,
        dep_swiftmodules,
        has_recompiled_abi_pruned_dep,
        dep_modulemaps,
        dep_framework_dirs,
        dev_lang,
        device_families,
    })
}

#[derive(Clone, Copy)]
pub(super) struct NonAppTargetBuildSpec<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) proj: &'a PbxProject,
    pub(super) resolved_project_path: &'a Path,
    pub(super) built_deps: &'a BTreeMap<String, BuiltDirectTarget>,
    pub(super) spm_compiled: &'a CompiledSpmGraphOut,
    pub(super) opts: &'a MacosDirectBuildOptions,
    pub(super) signing_material: &'a SigningMaterial,
    pub(super) effective_team_hint: &'a str,
    pub(super) candidate_profiles: &'a [ProvisioningProfileMeta],
    pub(super) repo_min_dt: Option<&'a str>,
    pub(super) is_debug: bool,
    pub(super) state_root: &'a Path,
    pub(super) host_plugin_flags: &'a [String],
    pub(super) jobs_override: Option<usize>,
}

/// Whether a dependency target of an app or test build is built by
/// [`build_dependency_target`]: a product type the engine builds, an aggregate or legacy target,
/// or a target Layer 2 delegates to `xcodebuild`.
pub(super) fn builds_as_dependency(
    target: &ResolvedPbxTarget,
    delegated_ids: &std::collections::BTreeSet<String>,
) -> bool {
    is_direct_macos_supported_dep_product_type(&target.product_type)
        || target.product_type == crate::unsupported::PRODUCT_TYPE_AGGREGATE
        || target.product_type == crate::pbxproj_build::PRODUCT_TYPE_LEGACY
        || delegated_ids.contains(&target.id)
}

/// Build one dependency target the way its kind requires: delegated to `xcodebuild`, an aggregate
/// or legacy target's scripts, or compiled by the engine. App builds (in their dependency DAG)
/// and test builds share this dispatcher.
pub(super) fn build_dependency_target(
    spec: &NonAppTargetBuildSpec<'_>,
    delegated: bool,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let t = spec.target;
    let aggregate = t.product_type == crate::unsupported::PRODUCT_TYPE_AGGREGATE;
    let legacy = t.product_type == crate::pbxproj_build::PRODUCT_TYPE_LEGACY;
    if !(delegated || aggregate || legacy) {
        return build_non_app_target_direct(spec, ctx);
    }
    ctx.counters.set_active_target(Some(&t.name));
    let out = if delegated {
        delegate_target_via_xcodebuild_cached(
            t,
            spec.proj,
            spec.built_deps,
            spec.opts,
            spec.repo_min_dt,
            ctx,
        )?
    } else if aggregate {
        build_aggregate_target_direct(t, spec.proj, spec.resolved_project_path, spec.opts, ctx)?
    } else {
        build_legacy_target_direct(t, spec.proj, spec.resolved_project_path, spec.opts, ctx)?
    };
    ctx.counters.record_target_completed(Some(&t.name));
    Ok(out)
}

/// Execute a `PBXAggregateTarget` directly (running its trusted shell script phases in stage order
/// without compiling or linking any binary).
pub(super) fn build_aggregate_target_direct(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    resolved_project_path: &Path,
    opts: &MacosDirectBuildOptions,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let tc = ctx.tc;
    let mut timings = MacosDirectPhaseTimingsMs::default();
    let config_scope = opts.platform.products_dir_name(&opts.configuration);
    let target_work_dir = opts
        .work_dir
        .join("targets")
        .join(&config_scope)
        .join(&target.module_name);
    fs::create_dir_all(&target_work_dir)?;
    let trusted_scripts = opts.allow_untrusted_plugins && opts.allow_run_scripts;
    let products_dir = opts.work_dir.join("Products").join(&config_scope);
    fs::create_dir_all(&products_dir)?;
    let script_bundle_id = target.bundle_id.trim().to_string();
    if trusted_scripts && !target.shell_script_phases.is_empty() {
        let t_scripts = Instant::now();
        let env = ScriptPhaseEnv {
            target,
            source_root: &proj.source_root,
            project_path: Some(resolved_project_path),
            target_work_dir: &target_work_dir,
            products_dir: &products_dir,
            bundle_dir: &target_work_dir,
            bundle_rel_name: "",
            bundle_id: &script_bundle_id,
            configuration: &opts.configuration,
            is_archive: opts.generate_dsyms,
            tc,
            script_env: &opts.script_env,
        };
        for stage in [
            PbxScriptStage::PreCompile,
            PbxScriptStage::PostCompile,
            PbxScriptStage::PreResources,
            PbxScriptStage::PostLink,
        ] {
            let _ = run_trusted_shell_script_phases(&target.shell_script_phases, stage, &env, ctx)?;
        }
        timings.scripts_ms += t_scripts.elapsed().as_millis() as u64;
    }
    Ok((
        BuiltDirectTarget {
            module_name: target.module_name.clone(),
            product_name: target.product_name.clone(),
            bundle_id: target.bundle_id.clone(),
            short_version: target.marketing_version.clone(),
            product_type: target.product_type.clone(),
            ..Default::default()
        },
        timings,
    ))
}

pub(super) struct CompiledNonAppObjects {
    pub(super) extra_generated_swift: Vec<PathBuf>,
    pub(super) object_files: Vec<PathBuf>,
    pub(super) const_values_files: Vec<PathBuf>,
    pub(super) compiled_swift_sources: Vec<PathBuf>,
    pub(super) swift_compile_cwd: Option<PathBuf>,
    pub(super) swiftmodule_dir: Option<PathBuf>,
    pub(super) swiftmodule_abi_digest: Option<[u8; 32]>,
    pub(super) swiftmodule_abi_pruned: bool,
    pub(super) swift_recompiled_this_build: bool,
    pub(super) generated_hdr_dir: Option<PathBuf>,
    pub(super) compile_framework_dir: Option<PathBuf>,
    pub(super) modulemap_path: Option<PathBuf>,
    pub(super) swift_base_flags: Option<Vec<String>>,
    pub(super) swift_inc_dir: Option<PathBuf>,
    pub(super) swift_dep_search_args: Vec<String>,
    pub(super) swift_header_and_bridge_args: Vec<String>,
}

pub(super) struct NonAppPhaseEnv<'a> {
    pub(super) spec: &'a NonAppTargetBuildSpec<'a>,
    pub(super) target_ctx: &'a DirectBuildCtx<'a>,
    pub(super) inputs: &'a TargetCompileInputs,
    pub(super) min_os: &'a str,
    pub(super) triple: &'a str,
    pub(super) is_appex: bool,
    pub(super) trusted_scripts: bool,
    pub(super) target_work_dir: &'a Path,
    pub(super) products_dir: &'a Path,
    pub(super) script_bundle_rel: &'a str,
    pub(super) script_bundle_dir: &'a Path,
    pub(super) script_bundle_id: &'a str,
    pub(super) bundle_state_path: &'a Path,
    pub(super) prev_bstate: &'a BundleIncrementalState,
    pub(super) swift_files: &'a [&'a PbxSourceFile],
    pub(super) target_has_cxx: bool,
}

pub(super) fn compile_non_app_target_objects(
    env: &NonAppPhaseEnv<'_>,
    timings: &mut MacosDirectPhaseTimingsMs,
) -> Result<CompiledNonAppObjects> {
    let spec = env.spec;
    let target = spec.target;
    let proj = spec.proj;
    let tc = env.target_ctx.tc;
    let inputs = env.inputs;

    if let Some(precomp) = spec.spm_compiled.precompiled_pbx.get(&target.id) {
        // Phase-2 sweep-line attribution already accounted for precompiled targets; do not double-count.
        return Ok(CompiledNonAppObjects {
            extra_generated_swift: precomp.extra_generated_swift.clone(),
            object_files: precomp.object_files.clone(),
            const_values_files: precomp.const_values_files.clone(),
            compiled_swift_sources: precomp.swift_source_files.clone(),
            swift_compile_cwd: precomp.swift_compile_cwd.clone(),
            swiftmodule_dir: precomp.swiftmodule_dir.clone(),
            swiftmodule_abi_digest: precomp.swiftmodule_abi_digest,
            swiftmodule_abi_pruned: precomp.swiftmodule_abi_pruned,
            swift_recompiled_this_build: precomp.swift_recompiled_this_build,
            generated_hdr_dir: precomp.generated_hdr_dir.clone(),
            compile_framework_dir: precomp.compile_framework_dir.clone(),
            modulemap_path: precomp.modulemap_path.clone(),
            swift_base_flags: precomp.swift_base_flags.clone(),
            swift_inc_dir: precomp.swift_inc_dir.clone(),
            swift_dep_search_args: precomp.swift_dep_search_args.clone(),
            swift_header_and_bridge_args: precomp.swift_header_and_bridge_args.clone(),
        });
    }

    let mut extra_generated_swift: Vec<PathBuf> = Vec::new();
    let mut extra_generated_objc: Vec<PbxSourceFile> = Vec::new();
    let mut effective_header_dirs = inputs.effective_header_dirs.clone();
    let mut object_files: Vec<PathBuf> = Vec::new();
    let mut const_values_files: Vec<PathBuf> = Vec::new();
    let mut compiled_swift_sources: Vec<PathBuf> = Vec::new();
    let mut swift_compile_cwd: Option<PathBuf> = None;
    let mut swiftmodule_dir: Option<PathBuf> = None;
    let mut swiftmodule_abi_digest: Option<[u8; 32]> = None;
    let mut swiftmodule_abi_pruned = false;
    let mut swift_recompiled_this_build = false;
    let mut generated_hdr_dir: Option<PathBuf> = None;
    let mut compile_framework_dir: Option<PathBuf> = None;
    let mut modulemap_path: Option<PathBuf> = None;
    let mut swift_base_flags: Option<Vec<String>> = None;
    let mut swift_inc_dir: Option<PathBuf> = None;
    let mut swift_dep_search_args: Vec<String> = Vec::new();
    let mut swift_header_and_bridge_args: Vec<String> = Vec::new();

    if env.trusted_scripts && !target.shell_script_phases.is_empty() {
        let t_pre_scripts = Instant::now();
        let pre_out = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            PbxScriptStage::PreCompile,
            &ScriptPhaseEnv {
                target,
                source_root: &proj.source_root,
                project_path: Some(spec.resolved_project_path),
                target_work_dir: env.target_work_dir,
                products_dir: env.products_dir,
                bundle_dir: env.script_bundle_dir,
                bundle_rel_name: env.script_bundle_rel,
                bundle_id: env.script_bundle_id,
                configuration: &spec.opts.configuration,
                is_archive: spec.opts.generate_dsyms,
                tc,
                script_env: &spec.opts.script_env,
            },
            env.target_ctx,
        )?;
        timings.scripts_ms += t_pre_scripts.elapsed().as_millis() as u64;
        for gen_sf in pre_out.output_swift_files {
            if !env.swift_files.iter().any(|s| s.path == gen_sf)
                && !extra_generated_swift.contains(&gen_sf)
            {
                extra_generated_swift.push(gen_sf);
            }
        }
    }

    let catalogs = target_asset_catalogs(target);
    if !catalogs.is_empty() {
        let t_assets = Instant::now();
        let app_icon = resolve_target_app_icon_name(target, &catalogs);
        let accent = target
            .build_settings
            .get("ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let widget_bg = target
            .build_settings
            .get("ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let asset_optimization = resolve_asset_catalog_optimization(&target.build_settings);
        let act = compile_target_xcassets_actool_cached(
            target,
            &ActoolRequest {
                catalogs: &catalogs,
                source_root: &proj.source_root,
                dest_bundle_dir: None,
                min_os: env.min_os,
                app_icon_name: app_icon.as_deref(),
                accent_color_name: accent,
                widget_bg_color_name: widget_bg,
                device_families: &inputs.device_families,
                dev_lang: &inputs.dev_lang,
                generate_swift_asset_symbols: target_generates_swift_asset_symbols(target),
                generate_swift_asset_symbol_extensions:
                    target_generates_swift_asset_symbol_extensions(target),
                asset_optimization,
            },
            env.target_ctx,
        )?;
        if let Some(sym) = act.generated_symbols_swift {
            extra_generated_swift.push(sym);
        }
        timings.assets_ms += t_assets.elapsed().as_millis() as u64;
    }

    if target_generates_string_catalog_symbols(target) {
        let xcstrings_files = target_xcstrings_files(target);
        if !xcstrings_files.is_empty() {
            let t_xs = Instant::now();
            let gen_xs = generate_xcstrings_swift_symbols_cached(
                &xcstrings_files,
                &proj.source_root,
                env.target_ctx,
            )?;
            for sym in gen_xs {
                if !extra_generated_swift.contains(&sym) {
                    extra_generated_swift.push(sym);
                }
            }
            timings.assets_ms += t_xs.elapsed().as_millis() as u64;
        }
    }

    let mut model_gen = GeneratedModelSources::default();
    if !target.core_data_models.is_empty()
        || !target.intent_definitions.is_empty()
        || !target.ml_models.is_empty()
    {
        let t_cd = Instant::now();
        if !target.core_data_models.is_empty() {
            let sw_ver = target_effective_swift_version_for_codegen(target);
            model_gen.extend(generate_momc_sources_cached(
                &target.core_data_models,
                &proj.source_root,
                &target.module_name,
                env.min_os,
                sw_ver.as_deref(),
                env.target_ctx,
            )?);
        }
        if !target.intent_definitions.is_empty() {
            model_gen.extend(compile_intentdefinitions_cached(
                target,
                &proj.source_root,
                env.min_os,
                None,
                env.target_ctx,
            )?);
        }
        if !target.ml_models.is_empty() {
            model_gen.extend(compile_coreml_models_cached(
                target,
                &proj.source_root,
                env.min_os,
                None,
                env.target_ctx,
            )?);
        }
        let objc_srcs = model_gen.objc_pbx_sources();
        for sf in &model_gen.swift_files {
            if !extra_generated_swift.contains(sf) {
                extra_generated_swift.push(sf.clone());
            }
        }
        for hd in &model_gen.objc_header_dirs {
            if !effective_header_dirs.contains(hd) {
                effective_header_dirs.push(hd.clone());
            }
        }
        extra_generated_objc.extend(objc_srcs);
        timings.assets_ms += t_cd.elapsed().as_millis() as u64;
    }

    let mut own_gen_hdr_dirs = model_gen.objc_header_dirs.clone();
    if env.trusted_scripts && !target.build_rules.is_empty() {
        let t_rules = Instant::now();
        let rule_out = run_custom_pbx_build_rules_cached(
            &ScriptPhaseEnv {
                target,
                source_root: &proj.source_root,
                project_path: Some(spec.resolved_project_path),
                target_work_dir: env.target_work_dir,
                products_dir: env.products_dir,
                bundle_dir: env.script_bundle_dir,
                bundle_rel_name: env.script_bundle_rel,
                bundle_id: env.script_bundle_id,
                configuration: &spec.opts.configuration,
                is_archive: spec.opts.generate_dsyms,
                tc,
                script_env: &spec.opts.script_env,
            },
            env.target_ctx,
        )?;
        timings.scripts_ms += t_rules.elapsed().as_millis() as u64;
        for sf in rule_out.swift_files {
            if !extra_generated_swift.contains(&sf) {
                extra_generated_swift.push(sf);
            }
        }
        for hd in rule_out.header_dirs {
            if !own_gen_hdr_dirs.contains(&hd) {
                own_gen_hdr_dirs.push(hd.clone());
            }
            if !effective_header_dirs.contains(&hd) {
                effective_header_dirs.push(hd);
            }
        }
        extra_generated_objc.extend(rule_out.c_family_sources);
    }

    if let Some(own_proj_hdr_dir) =
        stage_own_project_headers(target, env.target_work_dir, &own_gen_hdr_dirs)?
        && !effective_header_dirs.contains(&own_proj_hdr_dir)
    {
        effective_header_dirs.insert(0, own_proj_hdr_dir);
    }

    let (emit_debug_info, _want_dsym) =
        crate::pbxproj_build::debug_info_mode(target, spec.is_debug);
    let is_lib = !env.is_appex
        && target.product_type != "com.apple.product-type.application"
        && !target.is_watch_app();

    let objc_header_name = resolve_swift_objc_header_name(
        target,
        target.product_type == "com.apple.product-type.framework",
    )?;

    let needs_fw_staging = target_needs_framework_module_staging(target);
    let staged_underlying = if needs_fw_staging {
        Some(stage_framework_underlying(target, env.target_work_dir)?)
    } else {
        None
    };
    let underlying_fw_dir = staged_underlying
        .as_ref()
        .filter(|s| s.has_modulemap)
        .map(|s| s.fw_parent_dir.as_path());

    let t_compile = Instant::now();

    if !env.swift_files.is_empty() || !extra_generated_swift.is_empty() {
        apply_pbx_resource_hot_routing(
            ResourceHotGateInputs {
                is_debug: spec.is_debug,
                explicit_hot_ready: spec.opts.hot_ready,
                generate_dsyms: spec.opts.generate_dsyms,
                is_appex: env.is_appex,
                is_test_bundle: is_pbx_test_product_type(&target.product_type),
                is_external_pkg: false,
                disabled_by_env: resource_hot_disabled_from_process_env(),
                swift_at_least_6_2: swift_version_at_least(&tc.swift_version, 6, 2),
                platform: tc.platform,
            },
            env.min_os,
            env.script_bundle_id,
            env.target_ctx.cache_dir,
            env.swift_files,
            &mut extra_generated_swift,
        )?;
        let swift_out = compile_swift_target_direct(
            &SwiftTargetCompileSpec {
                target,
                swift_files: env.swift_files,
                extra_generated_swift: &extra_generated_swift,
                source_root: &proj.source_root,
                target_work_dir: env.target_work_dir,
                triple: env.triple,
                is_debug: spec.is_debug,
                is_appex: env.is_appex,
                emit_debug_info,
                emit_module: is_lib,
                objc_header_name: objc_header_name.as_deref(),
                effective_header_dirs: &effective_header_dirs,
                dep_swiftmodules: &inputs.dep_swiftmodules,
                dep_modulemaps: &inputs.dep_modulemaps,
                dep_framework_dirs: &inputs.dep_framework_dirs,
                underlying_framework_dir: underlying_fw_dir,
                resolved_xcframeworks: &inputs.resolved_xcframeworks,
                host_plugin_flags: spec.host_plugin_flags,
                target_macro_plugins: &inputs.target_macro_plugins,
                extra_c_defs: &inputs.extra_c_defs,
                jobs_override: spec.jobs_override,
                budget_tier: 1,
                has_recompiled_abi_pruned_dep: inputs.has_recompiled_abi_pruned_dep,
            },
            env.target_ctx,
        )?;
        object_files.extend(swift_out.object_files);
        const_values_files = swift_out.const_values_files;
        compiled_swift_sources = swift_out.swift_source_files;
        swift_compile_cwd = Some(swift_out.compile_cwd);
        swiftmodule_dir = swift_out.swiftmodule_dir;
        swiftmodule_abi_digest = swift_out.swiftmodule_abi_digest;
        swiftmodule_abi_pruned = swift_out.swiftmodule_abi_pruned;
        swift_recompiled_this_build = swift_out.recompiled_this_build;
        generated_hdr_dir = swift_out.generated_header_dir;
        swift_base_flags = Some(swift_out.base_flags);
        swift_inc_dir = Some(swift_out.inc_dir);
        swift_dep_search_args = swift_out.dep_search_args;
        swift_header_and_bridge_args = swift_out.header_and_bridge_args;
    }

    let staged_export = if needs_fw_staging {
        let st = stage_framework_export(
            target,
            env.target_work_dir,
            generated_hdr_dir.as_deref(),
            objc_header_name.as_deref(),
        )?;
        compile_framework_dir = Some(st.fw_parent_dir.clone());
        Some(st)
    } else {
        if target_needs_static_module_staging(target) {
            modulemap_path = stage_static_library_module(
                target,
                env.target_work_dir,
                generated_hdr_dir.as_deref(),
                objc_header_name.as_deref(),
            )?;
        }
        None
    };

    let mut c_family: Vec<&PbxSourceFile> = target
        .sources
        .iter()
        .filter(|s| s.language != SourceLanguage::Swift)
        .collect();
    c_family.extend(extra_generated_objc.iter());
    if !c_family.is_empty() {
        let mut c_framework_dirs = Vec::new();
        if let Some(ref own_fw_export) = compile_framework_dir {
            c_framework_dirs.push(own_fw_export.clone());
        }
        for fw_dir in &inputs.dep_framework_dirs {
            if !c_framework_dirs.contains(fw_dir) {
                c_framework_dirs.push(fw_dir.clone());
            }
        }
        let own_fw_module_name = staged_export
            .as_ref()
            .filter(|s| s.has_modulemap)
            .map(|_| target.module_name.as_str());
        let hdr_fps = compute_c_target_hdr_fingerprints(
            &effective_header_dirs,
            generated_hdr_dir.as_deref(),
            &c_framework_dirs,
            &inputs.dep_modulemaps,
            &inputs.resolved_xcframeworks,
            target.prefix_header.as_deref(),
            &proj.source_root,
            env.target_ctx.hdr_dir_cache,
            env.target_ctx.stat_cache,
        )?;
        let mut xcf_clang_flags = Vec::new();
        for xcf in &inputs.resolved_xcframeworks {
            xcf_clang_flags.extend(xcf.compiler_flags_clang());
        }
        let shared_c_norm = build_shared_c_dep_normalizer(
            &proj.source_root,
            Some(&spec.opts.work_dir),
            env.target_ctx,
        );
        let c_objs: Vec<PathBuf> = c_family
            .par_iter()
            .map(|src| -> Result<PathBuf> {
                let (flags, unhashed, hdr_fp) =
                    build_c_source_compile_args(&CSourceCompileArgsSpec {
                        target,
                        src,
                        triple: env.triple,
                        sdk_path: &tc.sdk_path,
                        developer_dir: Some(tc.developer_dir.as_path()),
                        is_debug: spec.is_debug,
                        is_appex: env.is_appex,
                        emit_debug_info,
                        source_root: &proj.source_root,
                        shared_module_cache: env.target_ctx.shared_module_cache,
                        generated_hdr_dir: generated_hdr_dir.as_deref(),
                        effective_header_dirs: &effective_header_dirs,
                        framework_dirs: &c_framework_dirs,
                        dep_modulemaps: &inputs.dep_modulemaps,
                        own_framework_module_name: own_fw_module_name,
                        extra_c_defs: &inputs.extra_c_defs,
                        extra_cflags: &inputs.extra_cflags,
                        extra_cxxflags: &inputs.extra_cxxflags,
                        xcf_clang_flags: &xcf_clang_flags,
                        extra_pre_flags: &[],
                        hdr_fps: &hdr_fps,
                    });
                compile_c_file_cached_direct_for_target(
                    &target.name,
                    &CCompileSpec {
                        src: &src.path,
                        source_root: &proj.source_root,
                        work_root: Some(&spec.opts.work_dir),
                        flags: &flags,
                        unhashed_flags: &unhashed,
                        hdr_fingerprint: &hdr_fp,
                        use_global_cache: false,
                        normalizer: shared_c_norm.clone(),
                    },
                    env.target_ctx,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        object_files.extend(c_objs);
    }
    if env.swift_files.is_empty() && extra_generated_swift.is_empty() {
        env.target_ctx
            .counters
            .record_target_completed(Some(&target.name));
    }
    timings.compile_ms += t_compile.elapsed().as_millis() as u64;

    if env.trusted_scripts && !target.shell_script_phases.is_empty() {
        let t_post_scripts = Instant::now();
        let _ = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            PbxScriptStage::PostCompile,
            &ScriptPhaseEnv {
                target,
                source_root: &proj.source_root,
                project_path: Some(spec.resolved_project_path),
                target_work_dir: env.target_work_dir,
                products_dir: env.products_dir,
                bundle_dir: env.script_bundle_dir,
                bundle_rel_name: env.script_bundle_rel,
                bundle_id: env.script_bundle_id,
                configuration: &spec.opts.configuration,
                is_archive: spec.opts.generate_dsyms,
                tc,
                script_env: &spec.opts.script_env,
            },
            env.target_ctx,
        )?;
        timings.scripts_ms += t_post_scripts.elapsed().as_millis() as u64;
    }

    Ok(CompiledNonAppObjects {
        extra_generated_swift,
        object_files,
        const_values_files,
        compiled_swift_sources,
        swift_compile_cwd,
        swiftmodule_dir,
        swiftmodule_abi_digest,
        swiftmodule_abi_pruned,
        swift_recompiled_this_build,
        generated_hdr_dir,
        compile_framework_dir,
        modulemap_path,
        swift_base_flags,
        swift_inc_dir,
        swift_dep_search_args,
        swift_header_and_bridge_args,
    })
}

fn make_non_app_hot_entry(
    env: &NonAppPhaseEnv<'_>,
    compiled: &CompiledNonAppObjects,
    target_kind: HotTargetKind,
    bundle_p: PathBuf,
    exec_p: PathBuf,
) -> Option<DirectHotTargetEntry> {
    let spec = env.spec;
    if !spec.is_debug {
        return None;
    }
    let bf = compiled.swift_base_flags.clone()?;
    let target = spec.target;
    let enable_testability =
        super::swift_settings::swift_enable_testability(&target.build_settings, spec.is_debug);
    let mut src_dirs: Vec<PathBuf> = Vec::new();
    for sf in env.swift_files {
        if let Some(parent) = sf.path.parent() {
            let pb = parent.to_path_buf();
            if !src_dirs.contains(&pb) {
                src_dirs.push(pb);
            }
        }
    }
    let mut swift_rels: Vec<String> = env
        .swift_files
        .iter()
        .map(|s| display_rel(&s.path, &spec.proj.source_root))
        .collect();
    swift_rels.sort();
    Some(build_hot_target_entry(DirectHotTargetBuildSpec {
        target_name: &target.name,
        module_name: &target.module_name,
        triple: env.triple,
        tc: env.target_ctx.tc,
        min_os: env.min_os,
        is_appex: env.is_appex,
        application_extension_api_only: target_application_extension_api_only(target, env.is_appex),
        is_local_spm: false,
        target_kind,
        enable_testability,
        source_root: &spec.proj.source_root,
        target_source_dirs: src_dirs,
        swift_files_rel: swift_rels,
        extra_generated_swift: compiled.extra_generated_swift.clone(),
        base_flags: bf,
        header_dirs: env.inputs.effective_header_dirs.clone(),
        bridging_header: target.bridging_header.clone(),
        dep_swiftmodule_dirs: env
            .inputs
            .dep_swiftmodules
            .iter()
            .map(|(_, d, _)| d.clone())
            .collect(),
        dep_modulemaps: env.inputs.dep_modulemaps.clone(),
        app_bundle_path: bundle_p,
        executable_path: exec_p,
        inc_dir: compiled.swift_inc_dir.clone(),
        dep_search_args: compiled.swift_dep_search_args.clone(),
        header_and_bridge_args: compiled.swift_header_and_bridge_args.clone(),
        stat_cache: Some(env.target_ctx.stat_cache),
    }))
}

fn build_static_library_product(
    env: &NonAppPhaseEnv<'_>,
    compiled: CompiledNonAppObjects,
    exported_header_dirs: Vec<PathBuf>,
    mut timings: MacosDirectPhaseTimingsMs,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let spec = env.spec;
    let target = spec.target;
    let tc = env.target_ctx.tc;

    let t_link = Instant::now();
    let archive_path = env
        .target_work_dir
        .join(format!("lib{}.a", target.product_name));
    let mut ar_hasher = sha2::Sha256::new();
    ar_hasher.update(b"xcloom-static-ar-v1\0");
    for o in &compiled.object_files {
        let (len, d) = env.target_ctx.stat_cache.hash_file(o)?;
        ar_hasher.update(len.to_le_bytes());
        ar_hasher.update(d);
    }
    let archive_key = hex::encode(ar_hasher.finalize());
    if env.prev_bstate.link_key != archive_key || !archive_path.is_file() {
        let cas_archive = env
            .target_ctx
            .cache_dir
            .join("ar")
            .join(format!("{archive_key}.a"));
        if cas_hit_file(&cas_archive) {
            env.target_ctx.counters.hit();
            clone_or_copy_entry(&cas_archive, &archive_path)?;
        } else {
            env.target_ctx
                .counters
                .miss_link(format!("archive 'lib{}.a'", target.product_name));
            if archive_path.exists() {
                fs::remove_file(&archive_path)?;
            }
            let mut ar_args = vec!["rcs".to_string(), archive_path.display().to_string()];
            for o in &compiled.object_files {
                ar_args.push(o.display().to_string());
            }
            run_direct_tool_ctx(&tc.ar_bin, &ar_args, None, env.target_ctx, "ar rcs")?;
            let _ = atomic_commit_file_to_cas(&archive_path, &cas_archive, PublishMeta::default());
        }
        save_bundle_state(
            env.bundle_state_path,
            &BundleIncrementalState {
                link_key: archive_key,
                resources_key: String::new(),
                info_plist_hash: String::new(),
                embedded_digests: BTreeMap::new(),
                signed_bundle_digest: String::new(),
                strip_tag: String::new(),
                has_assets_car: false,
                ..Default::default()
            },
        )?;
    } else {
        env.target_ctx.counters.hit();
    }
    timings.link_ms += t_link.elapsed().as_millis() as u64;

    if env.trusted_scripts && !target.shell_script_phases.is_empty() {
        let t_post_scripts = Instant::now();
        let _ = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            PbxScriptStage::PostLink,
            &ScriptPhaseEnv {
                target,
                source_root: &spec.proj.source_root,
                project_path: Some(spec.resolved_project_path),
                target_work_dir: env.target_work_dir,
                products_dir: env.products_dir,
                bundle_dir: env.target_work_dir,
                bundle_rel_name: "",
                bundle_id: env.script_bundle_id,
                configuration: &spec.opts.configuration,
                is_archive: spec.opts.generate_dsyms,
                tc,
                script_env: &spec.opts.script_env,
            },
            env.target_ctx,
        )?;
        timings.scripts_ms += t_post_scripts.elapsed().as_millis() as u64;
    }

    let hot_entry = make_non_app_hot_entry(
        env,
        &compiled,
        HotTargetKind::StaticLibrary,
        PathBuf::new(),
        archive_path.clone(),
    );
    Ok((
        BuiltDirectTarget {
            module_name: target.module_name.clone(),
            product_name: target.product_name.clone(),
            bundle_id: target.bundle_id.clone(),
            short_version: target.marketing_version.clone(),
            product_type: target.product_type.clone(),
            link_path: Some(archive_path),
            swiftmodule_dir: compiled.swiftmodule_dir,
            swiftmodule_abi_digest: compiled.swiftmodule_abi_digest,
            swiftmodule_abi_pruned: compiled.swiftmodule_abi_pruned,
            swift_recompiled_this_build: compiled.swift_recompiled_this_build,
            public_header_dirs: exported_header_dirs,
            compile_framework_dir: compiled.compile_framework_dir,
            modulemap_path: compiled.modulemap_path,
            resolved_xcframeworks: env.inputs.resolved_xcframeworks.clone(),
            has_cxx: env.target_has_cxx,
            hot_entry,
            ..Default::default()
        },
        timings,
    ))
}

pub(super) fn resolve_target_plist_bundle_id(target: &ResolvedPbxTarget) -> Option<String> {
    let trimmed = target.bundle_id.trim();
    if !trimmed.is_empty() {
        return Some(trimmed.to_string());
    }
    let plist_path = target.infoplist_file.as_deref()?;
    let (dict, _) = read_plist_preserving_format(plist_path).ok()?;
    let raw = dict.get("CFBundleIdentifier")?.as_string()?;
    let expanded = substitute_build_variables(raw, &target.build_settings);
    let cleaned = expanded.trim();
    if !cleaned.is_empty() && !cleaned.contains("$(") && !cleaned.contains("${") {
        Some(cleaned.to_string())
    } else {
        None
    }
}

fn build_resource_bundle_product(
    env: &NonAppPhaseEnv<'_>,
    mut timings: MacosDirectPhaseTimingsMs,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let spec = env.spec;
    let target = spec.target;
    let proj = spec.proj;
    let tc = env.target_ctx.tc;

    let bundle_leaf = format!("{}.bundle", target.product_name);
    let bundle_dir = env.target_work_dir.join(&bundle_leaf);
    let is_macos = tc.platform == xcloom_core::config::ApplePlatform::MacOs;
    let res_root = if is_macos {
        let r = bundle_dir.join("Contents/Resources");
        fs::create_dir_all(&r)?;
        r
    } else {
        fs::create_dir_all(&bundle_dir)?;
        bundle_dir.clone()
    };
    let info_plist_path = if is_macos {
        bundle_dir.join("Contents/Info.plist")
    } else {
        bundle_dir.join("Info.plist")
    };

    let t_assets = Instant::now();
    let res_key = compute_bundle_resources_digest_with_stat_cache(
        target,
        &proj.source_root,
        env.min_os,
        tc,
        &env.inputs.device_families,
        &env.inputs.dev_lang,
        Some(env.target_ctx.stat_cache),
    )?;
    let mut bundle_info = target
        .infoplist_file
        .as_deref()
        .and_then(|p| read_plist_preserving_format(p).ok().map(|(d, _)| d))
        .unwrap_or_default();
    let resolved_bid = resolve_target_plist_bundle_id(target)
        .unwrap_or_else(|| format!("org.cocoapods.{}", c99_ext_identifier(&target.product_name)));
    bundle_info.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String(resolved_bid.clone()),
    );
    if !bundle_info.contains_key("CFBundleName") {
        bundle_info.insert(
            "CFBundleName".into(),
            PlistValue::String(target.product_name.clone()),
        );
    }
    bundle_info.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("BNDL".into()),
    );
    if !bundle_info.contains_key("CFBundleInfoDictionaryVersion") {
        bundle_info.insert(
            "CFBundleInfoDictionaryVersion".into(),
            PlistValue::String("6.0".into()),
        );
    }
    let short_ver = if target.marketing_version.is_empty() {
        "1.0".to_string()
    } else {
        target.marketing_version.clone()
    };
    if !bundle_info.contains_key("CFBundleShortVersionString") {
        bundle_info.insert(
            "CFBundleShortVersionString".into(),
            PlistValue::String(short_ver.clone()),
        );
    }
    let build_ver = if target.current_project_version.is_empty() {
        "1".to_string()
    } else {
        target.current_project_version.clone()
    };
    if !bundle_info.contains_key("CFBundleVersion") {
        bundle_info.insert("CFBundleVersion".into(), PlistValue::String(build_ver));
    }
    // Resource bundles carry no executable binary; strip stale CFBundleExecutable if a template had one.
    bundle_info.remove("CFBundleExecutable");

    let mut plist_buf = Vec::new();
    plist::to_writer_xml(&mut plist_buf, &PlistValue::Dictionary(bundle_info.clone()))?;
    let base_info_hash = hash_bytes_hex(&plist_buf);

    let expect_assets_car =
        !target_asset_catalogs(target).is_empty() && env.prev_bstate.has_assets_car;
    if env.prev_bstate.resources_key != res_key
        || env.prev_bstate.info_plist_hash != base_info_hash
        || !info_plist_path.is_file()
        || !bundle_resource_outputs_present(target, &res_root, expect_assets_car)
    {
        let (partial, _) = populate_direct_bundle_resources(
            target,
            &proj.source_root,
            &res_root,
            env.min_os,
            &env.inputs.device_families,
            &env.inputs.dev_lang,
            env.target_ctx,
        )?;
        merge_partial_info_plist(&mut bundle_info, &partial);
        let fmt = target
            .build_settings
            .get("INFOPLIST_OUTPUT_FORMAT")
            .map(String::as_str);
        write_bundle_info_plist_file(&info_plist_path, &bundle_info, tc.platform, fmt)?;
    }
    let has_assets_car = res_root.join("Assets.car").is_file();
    timings.assets_ms += t_assets.elapsed().as_millis() as u64;

    let bundle_digest = hash_bytes_hex(format!("res-bundle:{res_key}:{base_info_hash}").as_bytes());
    save_bundle_state(
        env.bundle_state_path,
        &BundleIncrementalState {
            link_key: String::new(),
            resources_key: res_key,
            info_plist_hash: base_info_hash,
            embedded_digests: BTreeMap::new(),
            signed_bundle_digest: bundle_digest.clone(),
            strip_tag: String::new(),
            has_assets_car,
            ..Default::default()
        },
    )?;

    Ok((
        BuiltDirectTarget {
            module_name: target.module_name.clone(),
            product_name: target.product_name.clone(),
            bundle_id: resolved_bid,
            short_version: short_ver,
            product_type: target.product_type.clone(),
            resource_bundle: Some(bundle_dir),
            bundle_digest,
            resolved_xcframeworks: env.inputs.resolved_xcframeworks.clone(),
            ..Default::default()
        },
        timings,
    ))
}

fn build_framework_or_dylib_product(
    env: &NonAppPhaseEnv<'_>,
    compiled: CompiledNonAppObjects,
    exported_header_dirs: Vec<PathBuf>,
    mut timings: MacosDirectPhaseTimingsMs,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let spec = env.spec;
    let target = spec.target;
    let proj = spec.proj;
    let tc = env.target_ctx.tc;
    let is_fw = target.product_type == "com.apple.product-type.framework";

    let (out_bin, install_name, fw_bundle, res_key, fw_embedded_digests, fw_has_assets_car) =
        if is_fw {
            let fwb = env
                .target_work_dir
                .join(format!("{}.framework", target.product_name));
            fs::create_dir_all(&fwb)?;
            if env.trusted_scripts
                && target
                    .shell_script_phases
                    .iter()
                    .any(|p| p.stage == PbxScriptStage::PreResources)
            {
                let t_pre_res = Instant::now();
                ensure_tree_owner_writable(&fwb);
                let _ = run_trusted_shell_script_phases(
                    &target.shell_script_phases,
                    PbxScriptStage::PreResources,
                    &ScriptPhaseEnv {
                        target,
                        source_root: &proj.source_root,
                        project_path: Some(spec.resolved_project_path),
                        target_work_dir: env.target_work_dir,
                        products_dir: env.products_dir,
                        bundle_dir: &fwb,
                        bundle_rel_name: env.script_bundle_rel,
                        bundle_id: env.script_bundle_id,
                        configuration: &spec.opts.configuration,
                        is_archive: spec.opts.generate_dsyms,
                        tc,
                        script_env: &spec.opts.script_env,
                    },
                    env.target_ctx,
                )?;
                timings.scripts_ms += t_pre_res.elapsed().as_millis() as u64;
            }
            let t_assets = Instant::now();
            let rk = compute_bundle_resources_digest_with_stat_cache(
                target,
                &proj.source_root,
                env.min_os,
                tc,
                &env.inputs.device_families,
                &env.inputs.dev_lang,
                Some(env.target_ctx.stat_cache),
            )?;
            let fw_expect_assets_car =
                !target_asset_catalogs(target).is_empty() && env.prev_bstate.has_assets_car;
            if env.prev_bstate.resources_key != rk
                || !fwb.join("Info.plist").is_file()
                || !bundle_resource_outputs_present(target, &fwb, fw_expect_assets_car)
            {
                let (partial, _) = populate_direct_bundle_resources(
                    target,
                    &proj.source_root,
                    &fwb,
                    env.min_os,
                    &env.inputs.device_families,
                    &env.inputs.dev_lang,
                    env.target_ctx,
                )?;
                let fw_bundle_id = match resolve_target_plist_bundle_id(target) {
                    Some(bid) => bid,
                    None => require_target_bundle_id(target, None)?,
                };
                let mut fw_info = build_framework_info_plist(
                    target,
                    &fw_bundle_id,
                    env.min_os,
                    &tc.sdk_version,
                    Some(&tc.sdk_manifest),
                )?;
                merge_partial_info_plist(&mut fw_info, &partial);
                let fmt = target
                    .build_settings
                    .get("INFOPLIST_OUTPUT_FORMAT")
                    .map(String::as_str);
                write_bundle_info_plist_file(&fwb.join("Info.plist"), &fw_info, tc.platform, fmt)?;
            }
            let mut fw_embedded_digests: BTreeMap<String, String> = BTreeMap::new();
            for spm_art in &env.inputs.target_spm_deps {
                if let Some(ref bpath) = spm_art.resource_bundle
                    && let Some(fname) = bpath.file_name().and_then(|s| s.to_str())
                {
                    let d = spm_art.resource_bundle_digest.clone();
                    let dst = fwb.join(fname);
                    if env
                        .prev_bstate
                        .embedded_digests
                        .get(fname)
                        .map(String::as_str)
                        != Some(d.as_str())
                        || !dst.is_dir()
                    {
                        if dst.exists() {
                            let _ = fs::remove_dir_all(&dst);
                        }
                        clone_or_copy_entry(bpath, &dst)?;
                        ensure_tree_owner_writable(&dst);
                    }
                    fw_embedded_digests.insert(fname.to_string(), d);
                }
            }
            let fw_has_assets_car = fwb.join("Assets.car").is_file();
            timings.assets_ms += t_assets.elapsed().as_millis() as u64;
            (
                fwb.join(&target.product_name),
                super::link_settings::dylib_install_name(
                    &target.build_settings,
                    &format!("{0}.framework/{0}", target.product_name),
                )
                .map_err(|(k, v)| {
                    anyhow::anyhow!("{} = {v} names a build setting the engine does not know", k)
                })?,
                Some(fwb),
                rk,
                fw_embedded_digests,
                fw_has_assets_car,
            )
        } else {
            let dylib = env
                .target_work_dir
                .join(format!("lib{}.dylib", target.product_name));
            (
                dylib,
                super::link_settings::dylib_install_name(
                    &target.build_settings,
                    &format!("lib{}.dylib", target.product_name),
                )
                .map_err(|(k, v)| {
                    anyhow::anyhow!("{} = {v} names a build setting the engine does not know", k)
                })?,
                None,
                String::new(),
                BTreeMap::new(),
                false,
            )
        };

    let force_load_spm_keys = collect_dylib_force_load_spm_keys(
        target,
        proj,
        &env.inputs.target_spm_deps,
        spec.spm_compiled,
    );
    let t_link = Instant::now();
    let (link_key, link_changed, fw_unstripped_macho) = link_target_cached_direct(
        &LinkTargetSpec {
            target,
            is_dylib: true,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: spec.is_debug,
            install_name: Some(&install_name),
            triple: env.triple,
            source_root: &proj.source_root,
            object_files: &compiled.object_files,
            built_deps: spec.built_deps,
            dep_graph: Some(proj),
            spm_deps: &env.inputs.target_spm_deps,
            force_load_spm_keys: Some(&force_load_spm_keys),
            xcframeworks: &env.inputs.resolved_xcframeworks,
            out_path: &out_bin,
            prev_link_key: Some(&env.prev_bstate.link_key),
            simulator_entitlements: None,
        },
        env.target_ctx,
    )?;
    timings.link_ms += t_link.elapsed().as_millis() as u64;

    let strip_installed =
        should_strip_installed_product(target, spec.is_debug, spec.opts.generate_dsyms);
    let strip_style = resolve_strip_style(target);
    let strip_swift_symbols = should_strip_swift_symbols(target);
    let strip_tag = format_strip_tag(strip_installed, strip_style, strip_swift_symbols);
    let strip_mode_changed = env.prev_bstate.strip_tag != strip_tag;
    if strip_mode_changed
        && !link_changed
        && fw_unstripped_macho != out_bin
        && fw_unstripped_macho.is_file()
    {
        clone_or_copy_entry(&fw_unstripped_macho, &out_bin)?;
        set_exec_permissions(&out_bin)?;
    }
    if strip_installed
        && (link_changed || strip_mode_changed || env.prev_bstate.signed_bundle_digest.is_empty())
    {
        strip_installed_macho_in_place(
            &out_bin,
            strip_style,
            true,
            strip_swift_symbols,
            tc,
            env.target_ctx.sandbox,
        )?;
    }

    let mut intents_key = String::new();
    if let Some(ref fwb_dir) = fw_bundle {
        let fw_bid = resolve_target_plist_bundle_id(target);
        if let Some(ik) = extract_appintents_metadata_cached(
            &AppIntentsExtractSpec {
                target_name: &target.name,
                module_name: &target.module_name,
                bundle_id: fw_bid.as_deref(),
                info_plist_path: None,
                is_debug: spec.is_debug,
                min_os: env.min_os,
                triple: env.triple,
                source_root: &proj.source_root,
                compile_cwd: compiled
                    .swift_compile_cwd
                    .as_deref()
                    .unwrap_or(&proj.source_root),
                swift_sources: &compiled.compiled_swift_sources,
                const_values_files: &compiled.const_values_files,
                binary_file: &fw_unstripped_macho,
                dest_resources_dir: fwb_dir,
            },
            env.target_ctx,
        )? {
            intents_key = ik;
        }
    }

    let mut post_link_nonce = String::new();
    let has_post_link = env.trusted_scripts
        && target
            .shell_script_phases
            .iter()
            .any(|p| p.stage == PbxScriptStage::PostLink);
    if has_post_link {
        let t_post_link = Instant::now();
        let bdir = fw_bundle.as_deref().unwrap_or(env.target_work_dir);
        let brel = if fw_bundle.is_some() {
            env.script_bundle_rel
        } else {
            ""
        };
        let _pl = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            PbxScriptStage::PostLink,
            &ScriptPhaseEnv {
                target,
                source_root: &proj.source_root,
                project_path: Some(spec.resolved_project_path),
                target_work_dir: env.target_work_dir,
                products_dir: env.products_dir,
                bundle_dir: bdir,
                bundle_rel_name: brel,
                bundle_id: env.script_bundle_id,
                configuration: &spec.opts.configuration,
                is_archive: spec.opts.generate_dsyms,
                tc,
                script_env: &spec.opts.script_env,
            },
            env.target_ctx,
        )?;
        // Hash the deterministic post-script bundle tree content instead of a monotonic sequence
        // counter so unchanged framework outputs preserve `bundle_digest` across builds & worktrees.
        post_link_nonce =
            dir_tree_content_digest_excluding(bdir, &["_CodeSignature"], env.target_ctx.stat_cache);
        timings.scripts_ms += t_post_link.elapsed().as_millis() as u64;
    }

    // SWIFT_EMIT_MODULE_INTERFACE (BUILD_LIBRARY_FOR_DISTRIBUTION): the framework carries the
    // module's interfaces in Modules/<Module>.swiftmodule/, as Xcode lays them out.
    let iface_key = match (&fw_bundle, &compiled.swiftmodule_dir) {
        (Some(fwb), Some(smd))
            if super::swift_settings::swift_emit_module_interface(&target.build_settings) =>
        {
            stage_module_interfaces(fwb, smd, &target.module_name, env.triple)?
        }
        _ => String::new(),
    };
    let bundle_digest = hash_bytes_hex(
        format!(
            "{link_key}:{res_key}:{fw_embedded_digests:?}:{intents_key}:{strip_tag}:{post_link_nonce}:{iface_key}"
        )
        .as_bytes(),
    );
    save_bundle_state(
        env.bundle_state_path,
        &BundleIncrementalState {
            link_key,
            resources_key: res_key,
            info_plist_hash: String::new(),
            embedded_digests: fw_embedded_digests,
            signed_bundle_digest: bundle_digest.clone(),
            strip_tag,
            has_assets_car: fw_has_assets_car,
            ..Default::default()
        },
    )?;

    let dynamic_export_digest = compute_macho_dynamic_export_digest(&fw_unstripped_macho);
    let is_mergeable = target_is_mergeable_library(target);
    let hot_entry = make_non_app_hot_entry(
        env,
        &compiled,
        HotTargetKind::DynamicFramework,
        fw_bundle.clone().unwrap_or_default(),
        out_bin.clone(),
    );
    Ok((
        BuiltDirectTarget {
            module_name: target.module_name.clone(),
            product_name: target.product_name.clone(),
            bundle_id: target.bundle_id.clone(),
            short_version: target.marketing_version.clone(),
            product_type: target.product_type.clone(),
            link_path: Some(out_bin),
            unstripped_macho_path: Some(fw_unstripped_macho),
            swiftmodule_dir: compiled.swiftmodule_dir,
            swiftmodule_abi_digest: compiled.swiftmodule_abi_digest,
            swiftmodule_abi_pruned: compiled.swiftmodule_abi_pruned,
            swift_recompiled_this_build: compiled.swift_recompiled_this_build,
            dynamic_export_digest,
            is_mergeable,
            public_header_dirs: exported_header_dirs,
            compile_framework_dir: compiled.compile_framework_dir,
            modulemap_path: compiled.modulemap_path,
            framework_bundle: fw_bundle,
            bundle_digest,
            resolved_xcframeworks: env.inputs.resolved_xcframeworks.clone(),
            has_cxx: env.target_has_cxx,
            hot_entry,
            ..Default::default()
        },
        timings,
    ))
}

/// Xcode's name for a module's per-platform files: the target triple without the OS version
/// (`arm64-apple-ios17.0-simulator` -> `arm64-apple-ios-simulator`).
fn module_triple_name(triple: &str) -> String {
    triple
        .split('-')
        .enumerate()
        .map(|(i, part)| {
            if i == 2 {
                part.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
            } else {
                part
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// Synthesize a framework's `Info.plist` dictionary (matching app synthesis plus
/// `CFBundlePackageType = FMWK` and stripping app-only `LSRequiresIPhoneOS` unless set via
/// `INFOPLIST_KEY_LSRequiresIPhoneOS`). Shared by `non_app.rs` and `watch.rs`.
pub(super) fn build_framework_info_plist(
    target: &ResolvedPbxTarget,
    bundle_id: &str,
    min_os: &str,
    sdk_version: &str,
    sdk_manifest: Option<&xcloom_core::toolchain::SdkManifest>,
) -> Result<Dictionary> {
    let mut info = crate::pbxproj_build::build_resolved_app_info_plist_with_manifest(
        target,
        bundle_id,
        &target.marketing_version,
        &target.current_project_version,
        min_os,
        sdk_version,
        sdk_manifest,
    )?;
    info.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("FMWK".into()),
    );
    if !target
        .build_settings
        .contains_key("INFOPLIST_KEY_LSRequiresIPhoneOS")
    {
        info.remove("LSRequiresIPhoneOS");
    }
    Ok(info)
}

/// Copy `<Module>.swiftinterface` and `<Module>.private.swiftinterface` from the compile's
/// module directory into `Modules/<Module>.swiftmodule/<triple>.(private.)swiftinterface` of the
/// framework. Returns a digest of what was staged; fails when the compile wrote no interface.
pub(super) fn stage_module_interfaces(
    fw_bundle: &Path,
    swiftmodule_dir: &Path,
    module_name: &str,
    triple: &str,
) -> Result<String> {
    let dest = fw_bundle
        .join("Modules")
        .join(format!("{module_name}.swiftmodule"));
    fs::create_dir_all(&dest)?;
    let triple_name = module_triple_name(triple);
    let mut h = Sha256::new();
    for suffix in ["swiftinterface", "private.swiftinterface"] {
        let src = swiftmodule_dir.join(format!("{module_name}.{suffix}"));
        let bytes = fs::read(&src).with_context(|| {
            format!(
                "SWIFT_EMIT_MODULE_INTERFACE is on but {} was not written",
                src.display()
            )
        })?;
        let dst = dest.join(format!("{triple_name}.{suffix}"));
        if fs::read(&dst).ok().as_deref() != Some(bytes.as_slice()) {
            fs::write(&dst, &bytes)?;
        }
        h.update(suffix.as_bytes());
        h.update(Sha256::digest(&bytes));
    }
    Ok(hex::encode(h.finalize()))
}

fn build_appex_product(
    env: &NonAppPhaseEnv<'_>,
    compiled: CompiledNonAppObjects,
    mut timings: MacosDirectPhaseTimingsMs,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let spec = env.spec;
    let target = spec.target;
    let proj = spec.proj;
    let tc = env.target_ctx.tc;

    // App Extension (`.appex`), XPC Service (`.xpc`), embedded App Clip / Messages (`.app`), or
    // UI Test bundle (`.xctest`) with pre-signed CAS (`<cache_dir>/signed-appex/<key>/`).
    let is_ui_test = target.is_ui_test();
    let is_embedded_app = target.is_app_clip() || target.is_messages_app();
    let bundle_ext = if target.is_xpc_service() {
        "xpc"
    } else if is_embedded_app {
        "app"
    } else if is_ui_test {
        "xctest"
    } else {
        "appex"
    };
    let appex_leaf = format!("{}.{bundle_ext}", target.product_name);
    let appex_dir = env.target_work_dir.join(&appex_leaf);
    let is_macos_contents_bundle =
        tc.platform == ApplePlatform::MacOs && (target.is_xpc_service() || is_ui_test);
    let (appex_exec_path, appex_res_dir, appex_info_plist_path) = if is_macos_contents_bundle {
        let mac_dir = appex_dir.join("Contents/MacOS");
        let res_dir = appex_dir.join("Contents/Resources");
        fs::create_dir_all(&mac_dir)?;
        fs::create_dir_all(&res_dir)?;
        (
            mac_dir.join(&target.product_name),
            res_dir,
            appex_dir.join("Contents/Info.plist"),
        )
    } else {
        fs::create_dir_all(&appex_dir)?;
        (
            appex_dir.join(&target.product_name),
            appex_dir.clone(),
            appex_dir.join("Info.plist"),
        )
    };

    let ext_bundle_id = require_target_bundle_id(target, None)?;
    let target_dev_team = target
        .build_settings
        .get("DEVELOPMENT_TEAM")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let initial_team = resolve_effective_team(
        if !spec.opts.team_id.is_empty() {
            &spec.opts.team_id
        } else if let Some(tdt) = target_dev_team {
            tdt
        } else {
            spec.effective_team_hint
        },
        spec.signing_material,
        None,
        target_dev_team,
    );
    let sim_embedded_ent = resolve_simulator_embedded_entitlements(
        target,
        &initial_team,
        &ext_bundle_id,
        tc.platform,
    )?;

    let appex_cas_root = env.target_ctx.effective_signed_cas_root();
    let appex_cas_ctx = env.target_ctx.with_cache_dir(appex_cas_root);
    let t_link = Instant::now();
    // Sticker packs and Messages apps ship Xcode's stub executable
    // (`PRODUCT_TYPE_HAS_STUB_BINARY`); their product types allow no Sources phase, so anything
    // compiled for them (generated asset symbols, for instance) is not linked.
    let is_empty_sticker_pack = product_ships_stub_binary(target, tc.platform);
    let (link_key, appex_bin_changed, appex_unstripped_macho) = if is_empty_sticker_pack {
        // Path from the product type's `MESSAGES_APPLICATION_EXTENSION_PRODUCT_BINARY_SOURCE_PATH`
        // (`$(PLATFORM_DIR)/Library/Application Support/...`), not a hand-written guess.
        let stub_cand = resolve_product_stub_binary(target, tc)?;
        if !stub_cand.is_file() {
            bail!(
                "target '{}' has zero source files and its Xcode stub executable was not found at {}",
                target.name,
                stub_cand.display()
            );
        }
        let (_, stub_dig) = env.target_ctx.stat_cache.hash_file(&stub_cand)?;
        let lk = format!("sticker-stub-{}", hex::encode(stub_dig));
        let changed = env.prev_bstate.link_key != lk || !appex_exec_path.is_file();
        if changed {
            clone_or_copy_entry(&stub_cand, &appex_exec_path)?;
            set_exec_permissions(&appex_exec_path)?;
        }
        (lk, changed, stub_cand)
    } else {
        link_target_cached_direct(
            &LinkTargetSpec {
                target,
                is_dylib: false,
                is_appex: target.is_app_extension(),
                is_unit_test: is_ui_test,
                export_dynamic: false,
                bundle_loader: None,
                is_debug: spec.is_debug,
                install_name: None,
                triple: env.triple,
                source_root: &proj.source_root,
                object_files: &compiled.object_files,
                built_deps: spec.built_deps,
                dep_graph: Some(proj),
                spm_deps: &env.inputs.target_spm_deps,
                force_load_spm_keys: None,
                xcframeworks: &env.inputs.resolved_xcframeworks,
                out_path: &appex_exec_path,
                prev_link_key: Some(&env.prev_bstate.link_key),
                simulator_entitlements: sim_embedded_ent.as_ref(),
            },
            &appex_cas_ctx,
        )?
    };
    timings.link_ms += t_link.elapsed().as_millis() as u64;

    let strip_appex =
        should_strip_installed_product(target, spec.is_debug, spec.opts.generate_dsyms);
    let strip_style = resolve_strip_style(target);
    let strip_swift_symbols = should_strip_swift_symbols(target);
    let strip_tag = format_strip_tag(strip_appex, strip_style, strip_swift_symbols);
    let strip_mode_changed = env.prev_bstate.strip_tag != strip_tag;
    let mut appex_mutated = appex_bin_changed;
    if strip_mode_changed
        && !appex_bin_changed
        && appex_unstripped_macho != appex_exec_path
        && appex_unstripped_macho.is_file()
    {
        clone_or_copy_entry(&appex_unstripped_macho, &appex_exec_path)?;
        set_exec_permissions(&appex_exec_path)?;
        appex_mutated = true;
    }
    if strip_appex
        && (appex_bin_changed
            || strip_mode_changed
            || env.prev_bstate.signed_bundle_digest.is_empty())
    {
        strip_installed_macho_in_place(
            &appex_exec_path,
            strip_style,
            is_ui_test,
            strip_swift_symbols,
            tc,
            env.target_ctx.sandbox,
        )?;
        appex_mutated = true;
    }

    let mut appex_pre_res_ran = false;
    if env.trusted_scripts
        && target
            .shell_script_phases
            .iter()
            .any(|p| p.stage == PbxScriptStage::PreResources)
    {
        let t_pre_res = Instant::now();
        ensure_tree_owner_writable(&appex_dir);
        let pr = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            PbxScriptStage::PreResources,
            &ScriptPhaseEnv {
                target,
                source_root: &proj.source_root,
                project_path: Some(spec.resolved_project_path),
                target_work_dir: env.target_work_dir,
                products_dir: env.products_dir,
                bundle_dir: &appex_dir,
                bundle_rel_name: &appex_leaf,
                bundle_id: env.script_bundle_id,
                configuration: &spec.opts.configuration,
                is_archive: spec.opts.generate_dsyms,
                tc,
                script_env: &spec.opts.script_env,
            },
            &appex_cas_ctx,
        )?;
        timings.scripts_ms += t_pre_res.elapsed().as_millis() as u64;
        appex_pre_res_ran = pr.any_executed;
        appex_mutated |= appex_pre_res_ran;
    }

    let t_assets = Instant::now();
    let res_key = compute_bundle_resources_digest_with_stat_cache(
        target,
        &proj.source_root,
        env.min_os,
        tc,
        &env.inputs.device_families,
        &env.inputs.dev_lang,
        Some(env.target_ctx.stat_cache),
    )?;
    let mut partial_assets_info = Dictionary::new();
    let partial_cache_file = spec
        .state_root
        .join(format!("{}.partial.plist", target.module_name));
    let appex_expect_assets_car =
        !target_asset_catalogs(target).is_empty() && env.prev_bstate.has_assets_car;
    if env.prev_bstate.resources_key != res_key
        || !partial_cache_file.is_file()
        || !bundle_resource_outputs_present(target, &appex_res_dir, appex_expect_assets_car)
    {
        let (p, _) = populate_direct_bundle_resources(
            target,
            &proj.source_root,
            &appex_res_dir,
            env.min_os,
            &env.inputs.device_families,
            &env.inputs.dev_lang,
            &appex_cas_ctx,
        )?;
        partial_assets_info = p;
        write_entitlements_plist_file(&partial_cache_file, &partial_assets_info)?;
        appex_mutated = true;
    } else if let Ok((d, _)) = read_plist_preserving_format(&partial_cache_file) {
        partial_assets_info = d;
    }
    let appex_has_assets_car = appex_res_dir.join("Assets.car").is_file();
    timings.assets_ms += t_assets.elapsed().as_millis() as u64;

    let t_bundle = Instant::now();
    let mut embedded_digests = BTreeMap::new();
    let (appex_fw_dir, appex_fw_prefix) = if is_macos_contents_bundle {
        (appex_dir.join("Contents/Frameworks"), "Contents/Frameworks")
    } else {
        (appex_dir.join("Frameworks"), "Frameworks")
    };
    for spm_art in &env.inputs.target_spm_deps {
        if let Some(ref bpath) = spm_art.resource_bundle
            && let Some(fname) = bpath.file_name().and_then(|s| s.to_str())
        {
            let d = spm_art.resource_bundle_digest.clone();
            let dst = appex_res_dir.join(fname);
            if env
                .prev_bstate
                .embedded_digests
                .get(fname)
                .map(String::as_str)
                != Some(d.as_str())
                || !dst.is_dir()
            {
                if dst.exists() {
                    let _ = fs::remove_dir_all(&dst);
                }
                clone_or_copy_entry(bpath, &dst)?;
                appex_mutated = true;
            }
            embedded_digests.insert(fname.to_string(), d);
        }
    }
    let appex_spm_refs: Vec<&BuiltDirectSpmTarget> = env.inputs.target_spm_deps.iter().collect();
    if super::app_bundle::embed_spm_dynamic_frameworks(
        &super::app_bundle::SpmDynFwEmbedSpec {
            frameworks_dir: &appex_fw_dir,
            frameworks_key_prefix: appex_fw_prefix,
            spm_deps: &appex_spm_refs,
            policy: super::app_bundle::SpmDynFwEmbedPolicy::Listed(&target.embedded_spm_products),
            code_sign: spec.opts.code_sign,
            prev_digests: &env.prev_bstate.embedded_digests,
        },
        &mut embedded_digests,
        None,
    )? {
        appex_mutated = true;
    }

    let mut ext_info = if is_embedded_app {
        crate::pbxproj_build::build_resolved_app_info_plist_with_manifest(
            target,
            &ext_bundle_id,
            &target.marketing_version,
            &target.current_project_version,
            env.min_os,
            &tc.sdk_version,
            Some(&tc.sdk_manifest),
        )?
    } else if is_ui_test {
        crate::pbxproj_build::build_resolved_xctest_info_plist_with_manifest(
            target,
            &ext_bundle_id,
            &target.marketing_version,
            &target.current_project_version,
            env.min_os,
            &tc.sdk_version,
            Some(&tc.sdk_manifest),
        )?
    } else {
        build_resolved_appex_info_plist_with_manifest(
            target,
            &ext_bundle_id,
            &target.marketing_version,
            &target.current_project_version,
            env.min_os,
            &tc.sdk_version,
            Some(&tc.sdk_manifest),
        )?
    };
    merge_partial_info_plist(&mut ext_info, &partial_assets_info);
    let ext_info_fmt = target
        .build_settings
        .get("INFOPLIST_OUTPUT_FORMAT")
        .map(String::as_str);
    let mut plist_buf = Vec::new();
    plist_buf.push(u8::from(should_write_binary_info_plist(
        tc.platform,
        ext_info_fmt,
    )));
    plist::to_writer_xml(&mut plist_buf, &PlistValue::Dictionary(ext_info.clone()))?;
    let info_hash = hash_bytes_hex(&plist_buf);
    if env.prev_bstate.info_plist_hash != info_hash || !appex_info_plist_path.is_file() {
        write_bundle_info_plist_file(&appex_info_plist_path, &ext_info, tc.platform, ext_info_fmt)?;
        appex_mutated = true;
    }
    // Embedded applications (App Clips) carry `PkgInfo` like any application bundle.
    if is_embedded_app {
        let pkg_info = appex_dir.join("PkgInfo");
        if fs::read(&pkg_info).ok().as_deref() != Some(b"APPL????".as_slice()) {
            fs::write(&pkg_info, b"APPL????")?;
            appex_mutated = true;
        }
    }

    let ext_staged = stage_bundle_profile_and_entitlements(&BundleProfileStageSpec {
        target,
        bundle_dir: &appex_dir,
        bundle_id: &ext_bundle_id,
        platform: tc.platform,
        signing_material: spec.signing_material,
        explicit_profile: None,
        candidate_profiles: spec.candidate_profiles,
        initial_team_id: &initial_team,
        prev_embedded_profile_digest: env
            .prev_bstate
            .embedded_digests
            .get("embedded.mobileprovision")
            .map(String::as_str),
        remove_stale_when_unmatched: true,
    })?;
    appex_mutated |= ext_staged.profile_changed;
    let mut ext_profile_uuids = BTreeMap::new();
    if ext_staged.profile_matched {
        embedded_digests.insert(
            "embedded.mobileprovision".to_string(),
            ext_staged.profile_digest.clone(),
        );
        ext_profile_uuids.insert(ext_bundle_id.clone(), ext_staged.profile_uuid.clone());
    }
    if super::app_bundle::prune_stale_embedded_bundles(
        &appex_dir,
        &appex_res_dir,
        &env.prev_bstate.embedded_digests,
        &embedded_digests,
    ) {
        appex_mutated = true;
    }
    let appex_intents_key = extract_appintents_metadata_cached(
        &AppIntentsExtractSpec {
            target_name: &target.name,
            module_name: &target.module_name,
            bundle_id: Some(&ext_bundle_id),
            info_plist_path: Some(&appex_info_plist_path),
            is_debug: spec.is_debug,
            min_os: env.min_os,
            triple: env.triple,
            source_root: &proj.source_root,
            compile_cwd: compiled
                .swift_compile_cwd
                .as_deref()
                .unwrap_or(&proj.source_root),
            swift_sources: &compiled.compiled_swift_sources,
            const_values_files: &compiled.const_values_files,
            binary_file: &appex_unstripped_macho,
            dest_resources_dir: &appex_res_dir,
        },
        &appex_cas_ctx,
    )?
    .unwrap_or_default();

    let has_appex_bundle_scripts = env.trusted_scripts
        && target.shell_script_phases.iter().any(|p| {
            matches!(
                p.stage,
                PbxScriptStage::PreResources | PbxScriptStage::PostLink
            )
        });
    let mut appex_post_link_ran = appex_pre_res_ran;
    let mut appex_post_link_scripts_ms = 0u64;
    if env.trusted_scripts
        && target
            .shell_script_phases
            .iter()
            .any(|p| p.stage == PbxScriptStage::PostLink)
    {
        let t_post_link = Instant::now();
        ensure_tree_owner_writable(&appex_dir);
        let pl = run_trusted_shell_script_phases(
            &target.shell_script_phases,
            PbxScriptStage::PostLink,
            &ScriptPhaseEnv {
                target,
                source_root: &proj.source_root,
                project_path: Some(spec.resolved_project_path),
                target_work_dir: env.target_work_dir,
                products_dir: env.products_dir,
                bundle_dir: &appex_dir,
                bundle_rel_name: &appex_leaf,
                bundle_id: &ext_bundle_id,
                configuration: &spec.opts.configuration,
                is_archive: spec.opts.generate_dsyms,
                tc,
                script_env: &spec.opts.script_env,
            },
            &appex_cas_ctx,
        )?;
        appex_post_link_scripts_ms = t_post_link.elapsed().as_millis() as u64;
        timings.scripts_ms += appex_post_link_scripts_ms;
        appex_post_link_ran |= pl.any_executed;
    }
    appex_mutated |= appex_post_link_ran;

    let effective_team = ext_staged.effective_team;
    let ext_ent = ext_staged.entitlements;
    let ent_hash = hash_optional_entitlements(ext_ent.as_ref());
    // ENABLE_HARDENED_RUNTIME applies to extensions and XPC services as to the app.
    let appex_sign_settings =
        target_sign_settings(&target.build_settings, tc.platform, spec.signing_material);
    let sign_id_dig = format!(
        "{}{}",
        signing_identity_digest(spec.signing_material, &effective_team, &ext_profile_uuids),
        if appex_sign_settings.hardened_runtime {
            ":hardened-runtime"
        } else {
            ""
        }
    );
    let post_link_tag = if has_appex_bundle_scripts {
        format!(
            "script-tree:{}",
            dir_tree_content_digest_excluding(
                &appex_dir,
                &["_CodeSignature"],
                env.target_ctx.stat_cache
            )
        )
    } else {
        String::new()
    };
    let bundle_digest = hash_bytes_hex(
        format!(
            "signed-appex-v3:{link_key}:{res_key}:{info_hash}:{ent_hash}:{}:{embedded_digests:?}:{sign_id_dig}:{appex_intents_key}:{strip_tag}:{post_link_tag}",
            ext_staged.profile_digest
        )
        .as_bytes(),
    );

    let mut ext_emap = BTreeMap::new();
    if let Some(ref e) = ext_ent {
        ext_emap.insert(appex_dir.clone(), e.clone());
    }
    let appex_exec_rel = if is_macos_contents_bundle {
        format!("Contents/MacOS/{}", target.product_name)
    } else {
        target.product_name.clone()
    };
    let sign_out = sign_bundle(
        &appex_dir,
        spec.opts.code_sign,
        &effective_team,
        spec.signing_material,
        &appex_sign_settings,
        BundleSignMode::CasTree {
            cas_root: appex_cas_root,
            cas_subdir: "signed-appex",
            bundle_digest: &bundle_digest,
            bundle_leaf: &appex_leaf,
            expected_exec_rel: Some(&appex_exec_rel),
            prev_signed_digest: (!appex_mutated)
                .then_some(env.prev_bstate.signed_bundle_digest.as_str()),
            entitlements_map: &ext_emap,
            counters: env.target_ctx.counters,
            force_in_place: appex_post_link_ran && !has_appex_bundle_scripts,
        },
    )?;
    if !appex_exec_path.is_file() {
        bail!(
            "app extension target '{}' finished signing without expected executable at {}",
            target.name,
            appex_exec_path.display()
        );
    }
    let pre_signed = sign_out.signed;

    save_bundle_state(
        env.bundle_state_path,
        &BundleIncrementalState {
            link_key,
            resources_key: res_key,
            info_plist_hash: info_hash,
            embedded_digests,
            signed_bundle_digest: if pre_signed {
                bundle_digest.clone()
            } else {
                String::new()
            },
            strip_tag,
            has_assets_car: appex_has_assets_car,
            ..Default::default()
        },
    )?;
    timings.bundle_sign_ms +=
        (t_bundle.elapsed().as_millis() as u64).saturating_sub(appex_post_link_scripts_ms);

    let embedded_dynamic_spm_frameworks: Vec<(String, PathBuf)> = if is_ui_test {
        Vec::new()
    } else {
        env.inputs
            .target_spm_deps
            .iter()
            .filter_map(|spm_art| {
                let fw_dir = spm_art.dynamic_framework_bundle.as_ref()?;
                let prod_name = spm_art.dynamic_framework_product_name.as_deref()?;
                target
                    .embedded_spm_products
                    .iter()
                    .any(|p| p == prod_name)
                    .then(|| (prod_name.to_string(), fw_dir.clone()))
            })
            .collect()
    };
    let hot_entry = make_non_app_hot_entry(
        env,
        &compiled,
        HotTargetKind::AppExtension,
        appex_dir.clone(),
        appex_exec_path.clone(),
    );
    Ok((
        BuiltDirectTarget {
            module_name: target.module_name.clone(),
            product_name: target.product_name.clone(),
            bundle_id: ext_bundle_id.clone(),
            short_version: target.marketing_version.clone(),
            product_type: target.product_type.clone(),
            link_path: Some(appex_exec_path),
            unstripped_macho_path: Some(appex_unstripped_macho),
            swiftmodule_dir: compiled.swiftmodule_dir,
            swiftmodule_abi_digest: compiled.swiftmodule_abi_digest,
            swiftmodule_abi_pruned: compiled.swiftmodule_abi_pruned,
            swift_recompiled_this_build: compiled.swift_recompiled_this_build,
            // Never embed UI test bundles (`bundle.ui-testing`) inside the host application.
            appex_bundle: (!is_ui_test).then_some(appex_dir),
            bundle_digest,
            explicit_entitlements: ext_ent,
            resolved_xcframeworks: env.inputs.resolved_xcframeworks.clone(),
            has_cxx: env.target_has_cxx,
            pre_signed,
            embedded_profile_bundle_id: ext_staged.profile_matched.then_some(ext_bundle_id),
            embedded_dynamic_spm_frameworks,
            hot_entry,
            ..Default::default()
        },
        timings,
    ))
}

pub(super) fn build_non_app_target_direct(
    spec: &NonAppTargetBuildSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let target = spec.target;
    let proj = spec.proj;
    let tc = ctx.tc;
    if target.product_type == crate::unsupported::PRODUCT_TYPE_AGGREGATE {
        return build_aggregate_target_direct(
            target,
            proj,
            spec.resolved_project_path,
            spec.opts,
            ctx,
        );
    }
    if target.product_type == crate::pbxproj_build::PRODUCT_TYPE_LEGACY {
        return build_legacy_target_direct(
            target,
            proj,
            spec.resolved_project_path,
            spec.opts,
            ctx,
        );
    }

    let mut timings = MacosDirectPhaseTimingsMs::default();
    let target_arch = macos_direct_target_arch(tc.platform, &spec.opts.extra_build_settings);
    let min_os = resolve_target_min_os(target, tc, spec.repo_min_dt)?;
    let triple = macos_direct_target_triple_for_arch(tc.platform, &target_arch, &min_os);
    let tc_domain = compute_object_cache_toolchain_digest(
        &tc.swift_version,
        &tc.clang_version,
        &tc.sdk_version,
        &tc.sdk_build_version,
        &triple,
    );
    let target_ctx = DirectBuildCtx {
        tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &spec.opts.cache_dir,
        global_cache_dir: spec.opts.global_cache_dir.as_deref(),
        shared_module_cache: ctx.shared_module_cache,
        session_file: ctx.session_file,
        sandbox: ctx.sandbox,
        flag_policy: ctx.flag_policy,
        stat_cache: ctx.stat_cache,
        hdr_dir_cache: ctx.hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: ctx.counters,
        cocoapods_state_digest: ctx.cocoapods_state_digest,
        source_packages_dirs: ctx.source_packages_dirs,
        index_store_path: ctx.index_store_path,
        mat_dir: ctx.mat_dir,
    };

    let is_appex = target.is_app_extension();
    let is_res_bundle = target.product_type == PRODUCT_TYPE_RESOURCE_BUNDLE;
    let work_key = if is_res_bundle {
        format!("bundle_{}", c99_ext_identifier(&target.name))
    } else {
        target.module_name.clone()
    };
    let target_work_dir = spec
        .opts
        .work_dir
        .join("targets")
        .join(
            spec.opts
                .platform
                .products_dir_name(&spec.opts.configuration),
        )
        .join(&work_key);
    fs::create_dir_all(&target_work_dir)?;

    let inputs = collect_target_compile_inputs(&TargetCompileInputsRequest {
        target,
        proj,
        built_deps: spec.built_deps,
        spm_compiled: spec.spm_compiled,
        tc,
        arch: &target_arch,
        flag_policy: target_ctx.flag_policy,
        source_packages_dirs: target_ctx.source_packages_dirs,
    })?;
    let bundle_state_path = spec.state_root.join(format!("{work_key}.json"));
    let prev_bstate = load_bundle_state(&bundle_state_path);
    let target_has_cxx = target
        .sources
        .iter()
        .any(|s| matches!(s.language, SourceLanguage::Cpp | SourceLanguage::ObjCpp))
        || super::toolchain::target_enables_swift_cxx_interop(&target.build_settings)
        || inputs.target_spm_deps.iter().any(|s| s.has_cxx)
        || inputs.transitive_dep_spm_deps.iter().any(|s| s.has_cxx)
        || target
            .dependency_target_ids
            .iter()
            .any(|id| spec.built_deps.get(id).is_some_and(|d| d.has_cxx));

    let swift_files: Vec<&PbxSourceFile> = target
        .sources
        .iter()
        .filter(|s| s.language == SourceLanguage::Swift)
        .collect();
    let trusted_scripts = spec.opts.allow_untrusted_plugins && spec.opts.allow_run_scripts;
    let products_dir = spec.opts.work_dir.join("Products").join(
        spec.opts
            .platform
            .products_dir_name(&spec.opts.configuration),
    );
    fs::create_dir_all(&products_dir)?;
    let script_bundle_rel = if is_appex {
        format!("{}.appex", target.product_name)
    } else if target.product_type == "com.apple.product-type.framework" {
        format!("{}.framework", target.product_name)
    } else {
        String::new()
    };
    let script_bundle_dir = if script_bundle_rel.is_empty() {
        target_work_dir.clone()
    } else {
        target_work_dir.join(&script_bundle_rel)
    };
    let script_bundle_id = target.bundle_id.trim().to_string();

    let env = NonAppPhaseEnv {
        spec,
        target_ctx: &target_ctx,
        inputs: &inputs,
        min_os: &min_os,
        triple: &triple,
        is_appex,
        trusted_scripts,
        target_work_dir: &target_work_dir,
        products_dir: &products_dir,
        script_bundle_rel: &script_bundle_rel,
        script_bundle_dir: &script_bundle_dir,
        script_bundle_id: &script_bundle_id,
        bundle_state_path: &bundle_state_path,
        prev_bstate: &prev_bstate,
        swift_files: &swift_files,
        target_has_cxx,
    };

    if is_res_bundle {
        return build_resource_bundle_product(&env, timings);
    }

    let compiled = compile_non_app_target_objects(&env, &mut timings)?;
    let mut exported_header_dirs = inputs.effective_header_dirs.clone();
    if let Some(ref gh) = compiled.generated_hdr_dir
        && !exported_header_dirs.contains(gh)
    {
        exported_header_dirs.push(gh.clone());
    }

    if compiled.object_files.is_empty() && !product_ships_stub_binary(target, tc.platform) {
        let is_empty_pods_wrapper = (target.product_type
            == "com.apple.product-type.library.static"
            || target.product_type == "com.apple.product-type.framework")
            && (!target.dependency_target_ids.is_empty()
                || !target.xcframeworks.is_empty()
                || target.name.starts_with("Pods-")
                || target.name.starts_with("Pods_"));
        if is_empty_pods_wrapper {
            return Ok((
                BuiltDirectTarget {
                    module_name: target.module_name.clone(),
                    product_name: target.product_name.clone(),
                    bundle_id: target.bundle_id.clone(),
                    short_version: target.marketing_version.clone(),
                    product_type: target.product_type.clone(),
                    swiftmodule_dir: compiled.swiftmodule_dir,
                    swiftmodule_abi_digest: compiled.swiftmodule_abi_digest,
                    swiftmodule_abi_pruned: compiled.swiftmodule_abi_pruned,
                    swift_recompiled_this_build: compiled.swift_recompiled_this_build,
                    public_header_dirs: exported_header_dirs,
                    compile_framework_dir: compiled.compile_framework_dir,
                    modulemap_path: compiled.modulemap_path,
                    resolved_xcframeworks: env.inputs.resolved_xcframeworks.clone(),
                    has_cxx: env.target_has_cxx,
                    ..Default::default()
                },
                timings,
            ));
        }
        bail!(
            "target '{}' in {} contains zero compilable source files",
            target.name,
            proj.pbxproj_path.display()
        );
    }

    if target.product_type == "com.apple.product-type.library.static"
        || is_static_framework_target(target)
    {
        build_static_library_product(&env, compiled, exported_header_dirs, timings)
    } else if target.product_type == "com.apple.product-type.framework"
        || target.product_type == "com.apple.product-type.library.dynamic"
    {
        build_framework_or_dylib_product(&env, compiled, exported_header_dirs, timings)
    } else {
        build_appex_product(&env, compiled, timings)
    }
}

/// Stub executable a product type ships instead of compiled code (Messages apps and sticker
/// packs), from Xcode's product-type specification with `$(PLATFORM_DIR)` expanded to
/// `<DEVELOPER_DIR>/Platforms/<Platform>.platform`.
pub(super) fn resolve_product_stub_binary(
    target: &ResolvedPbxTarget,
    tc: &MacosDirectToolchain,
) -> Result<PathBuf> {
    let spec = crate::product_spec::resolve(&target.product_type, tc.platform);
    let Some(raw) = spec.as_ref().and_then(|s| s.stub_binary_source()) else {
        bail!(
            "product type {} of target '{}' has no stub binary in Xcode's product-type specifications",
            target.product_type,
            target.name
        );
    };
    let platform_dir = tc
        .platform_dev_dir
        .parent()
        .unwrap_or(&tc.platform_dev_dir)
        .display()
        .to_string();
    Ok(PathBuf::from(raw.replace("$(PLATFORM_DIR)", &platform_dir)))
}

/// Whether `target`'s product type ships a stub executable when it has no sources.
pub(super) fn product_ships_stub_binary(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> bool {
    crate::product_spec::resolve(&target.product_type, platform)
        .is_some_and(|s| s.stub_binary_source().is_some())
}
