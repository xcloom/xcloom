//! Directory tree stat signatures, nested code-item snapshots, and transitive
//! compile-input collection for Xcode targets.

use super::super::cocoapods::{
    collect_provided_dep_module_names, filter_duplicate_pod_modulemap_flags,
};
use super::super::link::BuiltDirectTarget;
use super::super::objc_fw::collect_built_dep_compile_inputs;
use super::super::spm_build::{
    discover_shared_spm_import_keys_for_xcode_target, resolve_direct_spm_artifacts,
    resolve_direct_spm_compile_only_artifacts, BuiltDirectSpmTarget, CompiledSpmGraphOut,
};
use super::super::toolchain::{validate_direct_flags_with_policy, MacosDirectToolchain};
use crate::local_stamp::LocalStamp;
use crate::pbxproj_build::{PbxProject, ResolvedPbxTarget, SourceLanguage};
use crate::spm_macros::CompiledHostMacroPlugin;
use crate::xcframework::ResolvedXcFrameworkSlice;
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub(in crate::direct_macos) struct DirTreeStatSig {
    pub(in crate::direct_macos) count: usize,
    pub(in crate::direct_macos) max_ns: u128,
    #[serde(with = "super::super::receipt::hex32")]
    pub(in crate::direct_macos) tree_sha256: [u8; 32],
}

pub(in crate::direct_macos) fn dir_tree_stat_signature(root: &Path) -> DirTreeStatSig {
    dir_tree_stat_signature_excluding(root, &[])
}

pub(in crate::direct_macos) fn dir_tree_stat_signature_excluding(
    root: &Path,
    skip_top_names: &[&str],
) -> DirTreeStatSig {
    type StatEntry = (String, u8, LocalStamp);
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
            entries.push((prefix.to_string(), kind, LocalStamp::new(&meta)));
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
    h.update(b"xcloom-dir-tree-stat-v2\0");
    for (rel, kind, stamp) in &entries {
        h.update([*kind]);
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(stamp.bytes());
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
    let mut h = Sha256::new();
    h.update(b"xcloom-code-item-stat-v2\0");
    h.update([kind]);
    h.update(LocalStamp::new(&meta).bytes());
    DirTreeStatSig {
        count: 1,
        max_ns: ns,
        tree_sha256: h.finalize().into(),
    }
}

/// Snapshot all nested signable code items inside `app_dir` (excluding `app_dir` itself) using
/// `xcloom_sign::code_items`, covering `Frameworks`, `SharedFrameworks`, `PlugIns`, `Extensions`,
/// `XPCServices`, `Helpers`, `Library`, `AppClips`, `Watch`, and standalone Mach-O executables.
pub(in crate::direct_macos) fn snapshot_nested_code_items(
    app_dir: &Path,
) -> BTreeMap<PathBuf, DirTreeStatSig> {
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
pub(in crate::direct_macos) struct TargetCompileInputs {
    pub(in crate::direct_macos) target_spm_deps: Vec<BuiltDirectSpmTarget>,
    /// SwiftPM products owned by transitive non-appex Xcode target dependencies (e.g. a dynamic
    /// framework like `WMF.framework` depending on `WMFComponents`/`WMFData`), exposed for
    /// compile-time module/header lookup and host app resource-bundle embedding without duplicating
    /// static archives into downstream binaries.
    pub(in crate::direct_macos) transitive_dep_spm_deps: Vec<BuiltDirectSpmTarget>,
    /// Promoted dynamic SwiftPM frameworks reached solely via embedded `.appex` targets of a
    /// host application (for example an extension + extension-only framework diamond). Embedded
    /// into host `.app/Frameworks/` so `@executable_path/../../Frameworks` resolves at runtime
    /// without polluting the host app's compile search paths, link flags, or resource bundles.
    pub(in crate::direct_macos) appex_promoted_spm_deps: Vec<BuiltDirectSpmTarget>,
    pub(in crate::direct_macos) resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(in crate::direct_macos) target_macro_plugins: Vec<CompiledHostMacroPlugin>,
    pub(in crate::direct_macos) effective_header_dirs: Vec<PathBuf>,
    pub(in crate::direct_macos) extra_c_defs: Vec<String>,
    pub(in crate::direct_macos) extra_cflags: Vec<String>,
    pub(in crate::direct_macos) extra_cxxflags: Vec<String>,
    pub(in crate::direct_macos) dep_swiftmodules: Vec<(String, PathBuf, Option<[u8; 32]>)>,
    pub(in crate::direct_macos) has_recompiled_abi_pruned_dep: bool,
    pub(in crate::direct_macos) dep_modulemaps: Vec<PathBuf>,
    pub(in crate::direct_macos) dep_framework_dirs: Vec<PathBuf>,
    pub(in crate::direct_macos) dev_lang: String,
    pub(in crate::direct_macos) device_families: Vec<String>,
}

pub(in crate::direct_macos) struct TargetCompileInputsRequest<'a> {
    pub(in crate::direct_macos) target: &'a ResolvedPbxTarget,
    pub(in crate::direct_macos) proj: &'a PbxProject,
    pub(in crate::direct_macos) built_deps: &'a BTreeMap<String, BuiltDirectTarget>,
    pub(in crate::direct_macos) spm_compiled: &'a CompiledSpmGraphOut,
    pub(in crate::direct_macos) tc: &'a MacosDirectToolchain,
    pub(in crate::direct_macos) arch: &'a str,
    pub(in crate::direct_macos) flag_policy: Option<&'a crate::flag_policy::FlagPathPolicy>,
    pub(in crate::direct_macos) source_packages_dirs: &'a [PathBuf],
}

pub(in crate::direct_macos) fn collect_target_compile_inputs(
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
    let transitive_spm_prods =
        super::super::pbx_compile::collect_transitive_pbx_spm_products(target, proj, None, true);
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
    let appex_promoted_spm_deps: Vec<BuiltDirectSpmTarget> =
        if target.product_type == "com.apple.product-type.application" {
            let all_with_appex = super::super::pbx_compile::collect_transitive_pbx_spm_products(
                target, proj, None, false,
            );
            let extra_prods: Vec<crate::pbxproj_build::PbxSwiftPackageProductDep> = all_with_appex
                .into_iter()
                .filter(|p| !transitive_spm_prods.contains(p))
                .collect();
            if extra_prods.is_empty() {
                Vec::new()
            } else {
                let known_keys: std::collections::BTreeSet<&str> = target_spm_deps
                    .iter()
                    .chain(transitive_dep_spm_deps.iter())
                    .map(|a| a.key.as_str())
                    .collect();
                resolve_direct_spm_artifacts(&extra_prods, spm_compiled)?
                    .into_iter()
                    .filter(|a| {
                        a.dynamic_framework_is_promoted
                            && a.dynamic_framework_bundle.is_some()
                            && !known_keys.contains(a.key.as_str())
                    })
                    .collect()
            }
        } else {
            Vec::new()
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

    let resolved_xcframeworks = super::super::pbx_compile::resolve_pbx_and_spm_xcframeworks(
        target,
        target_spm_deps
            .iter()
            .chain(transitive_dep_spm_deps.iter())
            .chain(shared_graph_imported_spm_deps.iter()),
        tc.sdk_target(),
        arch,
    )?;
    let target_macro_plugins = super::super::pbx_compile::collect_spm_macro_plugins(
        target_spm_deps
            .iter()
            .chain(transitive_dep_spm_deps.iter())
            .chain(implicit_compile_spm_deps.iter()),
        false,
    );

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

    let super::super::pbx_compile::ValidatedCFlags {
        extra_c_defs,
        extra_cflags,
        extra_cxxflags,
    } = super::super::pbx_compile::extract_validated_c_flags(
        target,
        &proj.source_root,
        flag_policy,
        true,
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
    has_recompiled_abi_pruned_dep |= super::super::pbx_compile::merge_spm_compile_search_inputs(
        target_spm_deps
            .iter()
            .chain(transitive_dep_spm_deps.iter())
            .chain(implicit_compile_spm_deps.iter()),
        &implicit_compile_spm_deps,
        &mut dep_swiftmodules,
        &mut dep_modulemaps,
        &mut dep_framework_dirs,
        &mut effective_header_dirs,
    );
    let provided_dep_mods = collect_provided_dep_module_names(&dep_framework_dirs, &dep_modulemaps);
    let extra_cflags =
        filter_duplicate_pod_modulemap_flags(&extra_cflags, &provided_dep_mods, false);
    let extra_cxxflags =
        filter_duplicate_pod_modulemap_flags(&extra_cxxflags, &provided_dep_mods, false);

    let (dev_lang, device_families) =
        super::super::toolchain::resolve_target_lang_and_devices(target, tc.platform);

    Ok(TargetCompileInputs {
        target_spm_deps,
        transitive_dep_spm_deps,
        appex_promoted_spm_deps,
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

/// Build the `LinkTargetSpec::spm_deps` slice for an Xcode target by keeping all direct
/// `target_spm_deps` intact and appending search-path-only (`dynamic_framework_transitive_only`)
/// entries for any dynamic SwiftPM frameworks reached via `transitive_dep_spm_deps`.
///
/// This exposes `-F <work_root>/PackageFrameworks` (and hashes the framework digest into the link
/// cache key) so Swift autolinking (`LC_LINKER_OPTION: -framework <Mod>`, emitted when a consumer
/// imports a promoted internal module through a linked native framework like
/// `WatchApp -> Shared.framework -> HAKit.framework`) resolves cleanly without passing spurious
/// explicit `-framework` flags when the module is not imported.
pub(in crate::direct_macos) fn effective_link_spm_deps(
    direct: &[BuiltDirectSpmTarget],
    transitive: &[BuiltDirectSpmTarget],
) -> Vec<BuiltDirectSpmTarget> {
    let mut out = direct.to_vec();
    let mut seen_fw_dirs: std::collections::BTreeSet<PathBuf> = direct
        .iter()
        .filter_map(|a| a.dynamic_framework_bundle.clone())
        .collect();
    for art in transitive {
        if let Some(ref fw_dir) = art.dynamic_framework_bundle
            && seen_fw_dirs.insert(fw_dir.clone())
        {
            out.push(BuiltDirectSpmTarget {
                key: format!("transitive-dyn-fw::{}", art.key),
                module_name: art.module_name.clone(),
                dynamic_framework_bundle: Some(fw_dir.clone()),
                dynamic_framework_product_name: art.dynamic_framework_product_name.clone(),
                dynamic_framework_digest: art.dynamic_framework_digest,
                dynamic_framework_transitive_only: true,
                dynamic_framework_is_promoted: art.dynamic_framework_is_promoted,
                ..Default::default()
            });
        }
    }
    out
}
