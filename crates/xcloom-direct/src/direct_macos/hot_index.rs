//! Host-image attribution for static/SwiftPM targets and `hot-index.json` persistence.

use super::{
    save_hot_index_for_build, BaselineHostImage, DirectHotIndex, DirectHotResourceTargetMeta,
    DirectHotTargetEntry, HotTargetKind, HOT_INDEX_SCHEMA_VERSION,
};
use crate::direct_macos::bundle::target_asset_catalogs;
use crate::direct_macos::cocoapods;
use crate::direct_macos::hot_layout_binary::{
    resolve_target_baseline_code_image, AcceptedPatchAbiOverlay,
};
use crate::direct_macos::link::BuiltDirectTarget;
use crate::direct_macos::resources::{
    resolve_target_app_icon_name, spm_resource_bundle_id, target_generates_string_catalog_symbols,
    target_xcstrings_files,
};
use crate::direct_macos::spm_build::{resolve_direct_spm_artifacts, CompiledSpmGraphOut};
use crate::direct_macos::{DirectBuildCtx, MacosDirectBuildOptions};
use crate::pbxproj_build::{PbxProject, ResolvedPbxTarget};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use xcloom_core::fs_safe::read_bounded_regular_bytes;
use xcloom_pack::resource_patch::extract_bundle_baseline_locales;

const MAX_HOT_INDEX_BYTES: u64 = 64 * 1024 * 1024;

/// Read and parse `hot-index.json` using bounded non-symlink regular-file I/O (64 MiB cap).
pub fn read_hot_index_json(path: &Path) -> Result<DirectHotIndex> {
    read_hot_index_json_confined(path, None)
}

pub(in crate::direct_macos) fn read_hot_index_json_confined(
    path: &Path,
    confined_root: Option<&Path>,
) -> Result<DirectHotIndex> {
    let raw = read_bounded_regular_bytes(path, MAX_HOT_INDEX_BYTES, confined_root)
        .map_err(|e| e.into_anyhow("hot-index.json", path, None, None))?;
    serde_json::from_slice(&raw).with_context(|| format!("parsing {}", path.display()))
}

fn is_static_built_target(art: &BuiltDirectTarget) -> bool {
    art.product_type == "com.apple.product-type.library.static"
        || (art.product_type == "com.apple.product-type.framework"
            && art.framework_bundle.is_none())
}

fn push_unique_host_image(hosts: &mut Vec<BaselineHostImage>, img: BaselineHostImage) {
    if !hosts.contains(&img) {
        hosts.push(img);
    }
}

pub(super) fn resolve_entry_baseline_code_images(
    entry: &DirectHotTargetEntry,
) -> std::result::Result<Vec<PathBuf>, String> {
    if !entry.baseline_host_images.is_empty() {
        let mut out = Vec::with_capacity(entry.baseline_host_images.len());
        for host in &entry.baseline_host_images {
            match resolve_target_baseline_code_image(&host.app_bundle_path, &host.executable_path) {
                Some(Ok(path)) => {
                    if !out.contains(&path) {
                        out.push(path);
                    }
                }
                Some(Err(err)) => {
                    return Err(format!(
                        "XCLOOM-HOT-ABI-CHANGED: baseline host code image for target '{}' could not be resolved (app_bundle='{}', executable='{}'): {err:#}; a full rebuild/OTA is required",
                        entry.target_name,
                        host.app_bundle_path.display(),
                        host.executable_path.display()
                    ));
                }
                None => {
                    return Err(format!(
                        "XCLOOM-HOT-ABI-CHANGED: empty baseline host code image recorded for target '{}' in hot-index.json; a full rebuild/OTA is required",
                        entry.target_name
                    ));
                }
            }
        }
        return Ok(out);
    }

    let kind = entry.effective_target_kind();
    if matches!(kind, HotTargetKind::StaticLibrary | HotTargetKind::LocalSpm)
        && entry.app_bundle_path.as_os_str().is_empty()
        && (entry.executable_path.as_os_str().is_empty()
            || entry
                .executable_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("a")))
    {
        return Err(format!(
            "XCLOOM-HOT-ABI-CHANGED: no baseline code image recorded for static/SPM target '{}' in hot-index.json; a full rebuild/OTA is required",
            entry.target_name
        ));
    }

    match resolve_target_baseline_code_image(&entry.app_bundle_path, &entry.executable_path) {
        Some(Ok(path)) => Ok(vec![path]),
        Some(Err(err)) => Err(format!(
            "XCLOOM-HOT-ABI-CHANGED: baseline code image for target '{}' could not be resolved (app_bundle='{}', executable='{}'): {err:#}; a full rebuild/OTA is required",
            entry.target_name,
            entry.app_bundle_path.display(),
            entry.executable_path.display()
        )),
        None => Err(format!(
            "XCLOOM-HOT-ABI-CHANGED: no baseline code image recorded for target '{}' in hot-index.json; a full rebuild/OTA is required",
            entry.target_name
        )),
    }
}

/// Attribute static libraries, static frameworks, and local SwiftPM targets to the exact linked
/// Mach-O host image(s) (app, dynamic frameworks, dynamic libraries, app extensions) that link
/// them in the build graph.
pub(super) fn compute_static_and_spm_host_images(
    proj_and_app: Option<(&PbxProject, &ResolvedPbxTarget)>,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
    spm_compiled: &CompiledSpmGraphOut,
    app_host: &BaselineHostImage,
) -> (
    BTreeMap<String, Vec<BaselineHostImage>>,
    BTreeMap<String, Vec<BaselineHostImage>>,
) {
    let mut static_dep_hosts: BTreeMap<String, Vec<BaselineHostImage>> = BTreeMap::new();
    let mut spm_hosts: BTreeMap<String, Vec<BaselineHostImage>> = BTreeMap::new();

    let Some((proj, app_target)) = proj_and_app else {
        for (dep_id, dep_art) in built_deps {
            if is_static_built_target(dep_art) {
                push_unique_host_image(
                    static_dep_hosts.entry(dep_id.clone()).or_default(),
                    app_host.clone(),
                );
            }
        }
        for spm_key in spm_compiled.built_targets.keys() {
            push_unique_host_image(
                spm_hosts.entry(spm_key.clone()).or_default(),
                app_host.clone(),
            );
        }
        return (static_dep_hosts, spm_hosts);
    };

    let targets_by_id: BTreeMap<&str, &ResolvedPbxTarget> =
        proj.targets.iter().map(|t| (t.id.as_str(), t)).collect();

    let mut host_consumers: Vec<(&ResolvedPbxTarget, BaselineHostImage)> =
        vec![(app_target, app_host.clone())];
    for (dep_id, dep_art) in built_deps {
        if is_static_built_target(dep_art) {
            continue;
        }
        let Some(ref exec_path) = dep_art.link_path else {
            continue;
        };
        let Some(pbx_t) = targets_by_id.get(dep_id.as_str()).copied() else {
            continue;
        };
        let bundle_path = dep_art
            .framework_bundle
            .clone()
            .or_else(|| dep_art.appex_bundle.clone())
            .unwrap_or_default();
        host_consumers.push((
            pbx_t,
            BaselineHostImage {
                app_bundle_path: bundle_path,
                executable_path: exec_path.clone(),
            },
        ));
    }

    for (host_target, host_img) in &host_consumers {
        let linked_dep_ids = cocoapods::collect_transitive_built_dep_ids_for_link(
            host_target,
            Some(proj),
            built_deps,
        );
        let mut host_spm_prods = host_target.swift_package_products.clone();
        for dep_id in &linked_dep_ids {
            if let Some(dep_art) = built_deps.get(dep_id)
                && is_static_built_target(dep_art)
            {
                push_unique_host_image(
                    static_dep_hosts.entry(dep_id.clone()).or_default(),
                    host_img.clone(),
                );
                if let Some(dep_pbx) = targets_by_id.get(dep_id.as_str()) {
                    for prod in &dep_pbx.swift_package_products {
                        if !host_spm_prods.contains(prod) {
                            host_spm_prods.push(prod.clone());
                        }
                    }
                }
            }
        }
        if !host_spm_prods.is_empty() {
            match resolve_direct_spm_artifacts(&host_spm_prods, spm_compiled) {
                Ok(resolved_spms) => {
                    for spm_art in resolved_spms {
                        push_unique_host_image(
                            spm_hosts.entry(spm_art.key).or_default(),
                            host_img.clone(),
                        );
                    }
                }
                Err(err) => {
                    eprintln!(
                        "[xcloom-hot] failed to attribute SwiftPM artifacts to host target '{}': {err:#}",
                        host_target.name
                    );
                }
            }
        }
    }

    (static_dep_hosts, spm_hosts)
}

pub(in crate::direct_macos) struct PersistAppHotIndexSpec<'a> {
    pub(in crate::direct_macos) opts: &'a MacosDirectBuildOptions,
    pub(in crate::direct_macos) source_root: &'a Path,
    pub(in crate::direct_macos) ctx: &'a DirectBuildCtx<'a>,
    pub(in crate::direct_macos) proj_and_app: Option<(&'a PbxProject, &'a ResolvedPbxTarget)>,
    pub(in crate::direct_macos) main_hot_entry: Option<DirectHotTargetEntry>,
    pub(in crate::direct_macos) built_deps: &'a BTreeMap<String, BuiltDirectTarget>,
    pub(in crate::direct_macos) spm_compiled: &'a CompiledSpmGraphOut,
    pub(in crate::direct_macos) app_paths: (&'a Path, &'a Path),
}

fn build_pbx_resource_meta(
    target: &ResolvedPbxTarget,
    bundle_dir: Option<&Path>,
    fallback_bundle_id: &str,
) -> DirectHotResourceTargetMeta {
    let catalogs = target_asset_catalogs(target);
    let setting = |key: &str| {
        target
            .build_settings
            .get(key)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let mut companion_strings_tables = Vec::new();
    for p in target
        .interface_builder_files
        .iter()
        .chain(&target.intent_definitions)
    {
        if let Some(stem) = p.file_stem().and_then(|s| s.to_str())
            && !companion_strings_tables.iter().any(|t| t == stem)
        {
            companion_strings_tables.push(stem.to_string());
        }
    }
    let trimmed_bid = target.bundle_id.trim();
    DirectHotResourceTargetMeta {
        source_bundle_id: if trimmed_bid.is_empty() {
            fallback_bundle_id.to_string()
        } else {
            trimmed_bid.to_string()
        },
        app_icon_name: resolve_target_app_icon_name(target, &catalogs),
        asset_catalogs: catalogs,
        xcstrings_files: target_xcstrings_files(target),
        string_catalog_generate_symbols: target_generates_string_catalog_symbols(target),
        global_accent_color_name: setting("ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME"),
        widget_background_color_name: setting("ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME"),
        launch_storyboard_name: setting("INFOPLIST_KEY_UILaunchStoryboardName"),
        companion_strings_tables,
        baseline_locales: bundle_dir
            .filter(|d| d.is_dir())
            .and_then(|d| extract_bundle_baseline_locales(d).ok())
            .unwrap_or_default(),
        development_region: setting("DEVELOPMENT_LANGUAGE").unwrap_or_else(|| "en".to_string()),
    }
}

fn read_bundle_id_from_dir(dir: &Path) -> Option<String> {
    let raw = read_bounded_regular_bytes(&dir.join("Info.plist"), 1024 * 1024, Some(dir)).ok()?;
    let val = plist::Value::from_reader(std::io::Cursor::new(&raw)).ok()?;
    val.as_dictionary()?
        .get("CFBundleIdentifier")?
        .as_string()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

pub(in crate::direct_macos) fn persist_app_hot_index(spec: PersistAppHotIndexSpec<'_>) {
    let PersistAppHotIndexSpec {
        opts,
        source_root,
        ctx,
        proj_and_app,
        main_hot_entry,
        built_deps,
        spm_compiled,
        app_paths,
    } = spec;
    let tc = ctx.tc;
    let shared_module_cache = ctx.shared_module_cache;
    let (app_dir, app_exec_path) = app_paths;
    let app_host = BaselineHostImage {
        app_bundle_path: app_dir.to_path_buf(),
        executable_path: app_exec_path.to_path_buf(),
    };
    let (static_dep_hosts, spm_hosts) =
        compute_static_and_spm_host_images(proj_and_app, built_deps, spm_compiled, &app_host);

    let app_bundle_id = proj_and_app
        .map(|(_, app)| app.bundle_id.trim().to_string())
        .unwrap_or_default();

    let mut hot_targets: Vec<DirectHotTargetEntry> = Vec::new();
    if let Some(mut entry) = main_hot_entry {
        entry.accepted_abi_overlay = AcceptedPatchAbiOverlay::default();
        if let Some((_, app_target)) = proj_and_app {
            entry.resource_meta = Some(build_pbx_resource_meta(
                app_target,
                Some(app_dir),
                &app_bundle_id,
            ));
        }
        hot_targets.push(entry);
    }
    for (dep_id, dep_art) in built_deps {
        if let Some(ref he) = dep_art.hot_entry {
            let mut entry = he.clone();
            entry.accepted_abi_overlay = AcceptedPatchAbiOverlay::default();
            if is_static_built_target(dep_art) {
                entry.target_kind = Some(HotTargetKind::StaticLibrary);
                entry.baseline_host_images =
                    static_dep_hosts.get(dep_id).cloned().unwrap_or_default();
            }
            if let Some((proj, _)) = proj_and_app
                && let Some(dep_target) = proj.targets.iter().find(|t| &t.id == dep_id)
            {
                let bundle_dir = dep_art.framework_bundle.as_deref().or(Some(app_dir));
                entry.resource_meta = Some(build_pbx_resource_meta(
                    dep_target,
                    bundle_dir,
                    &app_bundle_id,
                ));
            }
            hot_targets.push(entry);
        }
    }
    for (spm_key, spm_art) in &spm_compiled.built_targets {
        if let Some(ref he) = spm_art.hot_entry {
            let mut entry = he.clone();
            entry.accepted_abi_overlay = AcceptedPatchAbiOverlay::default();
            entry.target_kind = Some(HotTargetKind::LocalSpm);
            entry.baseline_host_images = spm_hosts.get(spm_key).cloned().unwrap_or_default();
            let res_dir = spm_art.resource_bundle.as_deref();
            let source_bundle_id = res_dir
                .and_then(read_bundle_id_from_dir)
                .unwrap_or_else(|| {
                    spm_key
                        .split_once("::")
                        .map(|(pkg, tgt)| spm_resource_bundle_id(pkg, tgt))
                        .unwrap_or_else(|| app_bundle_id.clone())
                });
            let baseline_locales = res_dir
                .filter(|d| d.is_dir())
                .and_then(|d| extract_bundle_baseline_locales(d).ok())
                .unwrap_or_default();
            entry.resource_meta = Some(DirectHotResourceTargetMeta {
                source_bundle_id,
                baseline_locales,
                development_region: "en".to_string(),
                ..DirectHotResourceTargetMeta::default()
            });
            hot_targets.push(entry);
        }
    }
    let hot_index_path = opts.work_dir.join("hot-index.json");
    let current_plat = tc.platform.as_str();
    if hot_index_path.is_file() {
        match read_hot_index_json(&hot_index_path) {
            Ok(prev_idx) if prev_idx.source_root == source_root => {
                for mut prev_t in prev_idx.targets {
                    if !prev_t.platform.eq_ignore_ascii_case(current_plat) {
                        if prev_t.sdk_path.is_none() {
                            prev_t.sdk_path = Some(prev_idx.sdk_path.clone());
                        }
                        if prev_t.sdk_version.is_none() && !prev_idx.sdk_version.is_empty() {
                            prev_t.sdk_version = Some(prev_idx.sdk_version.clone());
                        }
                        hot_targets.push(prev_t);
                    }
                }
            }
            Ok(_) => {}
            Err(err) => {
                eprintln!(
                    "[xcloom-hot] ignoring previous hot-index.json '{}': {err:#}",
                    hot_index_path.display()
                );
            }
        }
    }
    let hot_index = DirectHotIndex {
        version: HOT_INDEX_SCHEMA_VERSION,
        source_root: source_root.to_path_buf(),
        developer_dir: tc.developer_dir.clone(),
        sdk_path: tc.sdk_path.clone(),
        sdk_version: tc.sdk_version.clone(),
        default_platform: tc.platform.as_str().to_string(),
        shared_module_cache: shared_module_cache.to_path_buf(),
        variant: opts.effective_variant(),
        cache_dir: Some(opts.cache_dir.clone()),
        targets: hot_targets,
    };
    if let Err(err) = save_hot_index_for_build(&hot_index_path, &hot_index) {
        eprintln!(
            "[xcloom-hot] failed to save hot-index.json '{}': {err:#}",
            hot_index_path.display()
        );
    }
}
