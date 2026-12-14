//! Incremental bundle resource staging: state, content digests, resource population,
//! and app extension embed paths.

use super::{
    collect_dir_files_sorted_excluding, compile_coreml_models_to_cas, compile_ibtool_to_cas,
    compile_intentdefinitions_to_cas, compile_mapc_to_cas, compile_metal_to_cas,
    compile_momc_to_cas, compile_scnassets_to_cas, compile_target_xcassets_actool_cached,
    compile_xcstrings_to_cas_entry, copy_compiled_outputs_into_bundle, materialize_actool_outputs,
    materialize_ibtool_cas, materialize_mapc_cas, materialize_metal_cas, materialize_momc_cas,
    materialize_xcstrings_cas_entry, resolve_asset_catalog_optimization,
    resolve_target_app_icon_name, target_generates_swift_asset_symbol_extensions,
    target_generates_swift_asset_symbols, ActoolRequest, BuiltDirectSpmTarget, DirTreeStatSig,
    DirectBuildCtx, MacosDirectToolchain, StatHashCache,
};
use crate::pbxproj_build::support::is_xcode_builtin_copy_excluded_name;
use crate::pbxproj_build::{display_rel, PbxResourceItem, ResolvedPbxTarget};
use anyhow::{Context, Result};
use plist::Dictionary;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_car::merge_partial_info_plist;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::direct_macos) struct TwoLayerBuildState {
    pub(in crate::direct_macos) rel_path: String,
    pub(in crate::direct_macos) stub_key: String,
    #[serde(default)]
    pub(in crate::direct_macos) stub_uuid: String,
    pub(in crate::direct_macos) code_key: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(in crate::direct_macos) struct BundleIncrementalState {
    pub(in crate::direct_macos) link_key: String,
    pub(in crate::direct_macos) resources_key: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(in crate::direct_macos) copied_app_resources: BTreeSet<PathBuf>,
    pub(in crate::direct_macos) info_plist_hash: String,
    pub(in crate::direct_macos) embedded_digests: BTreeMap<String, String>,
    pub(in crate::direct_macos) signed_bundle_digest: String,
    #[serde(default)]
    pub(in crate::direct_macos) strip_tag: String,
    #[serde(default)]
    pub(in crate::direct_macos) has_assets_car: bool,
    #[serde(default)]
    pub(in crate::direct_macos) post_script_tree_stat: Option<DirTreeStatSig>,
    #[serde(default)]
    pub(in crate::direct_macos) post_script_tree_digest: String,
    #[serde(default)]
    pub(in crate::direct_macos) two_layer: Option<TwoLayerBuildState>,
}

pub(in crate::direct_macos) fn load_bundle_state(state_path: &Path) -> BundleIncrementalState {
    fs::read_to_string(state_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub(in crate::direct_macos) fn save_bundle_state(
    state_path: &Path,
    state: &BundleIncrementalState,
) -> Result<()> {
    if let Some(parent) = state_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(state_path, serde_json::to_string(state)?)?;
    Ok(())
}

pub(in crate::direct_macos) fn target_asset_catalogs(target: &ResolvedPbxTarget) -> Vec<PathBuf> {
    let mut catalogs: Vec<PathBuf> = Vec::new();
    for ib in &target.icon_bundles {
        if ib.is_dir() && !catalogs.contains(ib) {
            catalogs.push(ib.clone());
        }
    }
    for sa in &target.sprite_atlases {
        if sa.is_dir() && !catalogs.contains(sa) {
            catalogs.push(sa.clone());
        }
    }
    for r in &target.resources {
        if let PbxResourceItem::XcAssets(p) = r
            && p.is_dir()
            && !catalogs.contains(p)
        {
            catalogs.push(p.clone());
        }
    }
    catalogs
}

pub(in crate::direct_macos) fn compute_bundle_resources_digest(
    target: &ResolvedPbxTarget,
    source_root: &Path,
    min_os: &str,
    tc: &MacosDirectToolchain,
    device_families: &[String],
    dev_lang: &str,
) -> Result<String> {
    compute_bundle_resources_digest_with_stat_cache(
        target,
        source_root,
        min_os,
        tc,
        device_families,
        dev_lang,
        None,
    )
}

pub(in crate::direct_macos) fn compute_bundle_resources_digest_with_stat_cache(
    target: &ResolvedPbxTarget,
    source_root: &Path,
    min_os: &str,
    tc: &MacosDirectToolchain,
    device_families: &[String],
    dev_lang: &str,
    stat_cache: Option<&StatHashCache>,
) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"xcloom-direct-res-bundle-v10\0");
    h.update(tc.sdk_target().sdk_platform_name().as_bytes());
    h.update(b"\0");
    h.update(min_os.as_bytes());
    h.update(b"\0");
    h.update(tc.xcode_product_build.as_bytes());
    h.update(b"\0");
    h.update(dev_lang.as_bytes());
    h.update(b"\0");
    for d in device_families {
        h.update(d.as_bytes());
        h.update(b",");
    }
    h.update(b"\0");
    let catalogs_for_icon = target_asset_catalogs(target);
    let resolved_icon =
        resolve_target_app_icon_name(target, &catalogs_for_icon).unwrap_or_default();
    h.update(resolved_icon.as_bytes());
    h.update(b"\0");
    h.update(
        resolve_asset_catalog_optimization(&target.build_settings)
            .unwrap_or("")
            .as_bytes(),
    );
    h.update(b"\0");
    h.update(
        crate::direct_macos::actool_settings::standalone_icon_behavior_opt(target, tc.platform)
            .unwrap_or("")
            .as_bytes(),
    );
    h.update(b"\0");
    let extra_actool_flags =
        crate::direct_macos::actool_settings::extra_actool_flags_opt_for_developer_dir(
            target,
            tc.platform,
            Some(tc.developer_dir.as_path()),
        );
    h.update((extra_actool_flags.len() as u64).to_le_bytes());
    for flag in &extra_actool_flags {
        h.update(flag.as_bytes());
        h.update(b"\0");
    }
    let actool_compress_pngs =
        crate::direct_macos::actool_settings::compress_pngs_opt_for_developer_dir(
            target,
            tc.platform,
            Some(tc.developer_dir.as_path()),
        );
    let eff_platform =
        crate::direct_macos::eligibility::effective_target_platform(target, tc.platform);
    let png_copy_policy = crate::direct_macos::resources::CopyPngPolicy::resolve(
        &target.build_settings,
        eff_platform,
    );
    h.update([
        u8::from(actool_compress_pngs),
        u8::from(png_copy_policy.compress_png_files),
        u8::from(png_copy_policy.strip_png_text),
    ]);
    for k in [
        "ASSETCATALOG_COMPILER_APPICON_NAME",
        "ASSETCATALOG_COMPILER_INCLUDE_ALL_APPICON_ASSETS",
        "ASSETCATALOG_COMPILER_ALTERNATE_APPICON_NAMES",
        "ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME",
        "ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME",
    ] {
        h.update(
            target
                .build_settings
                .get(k)
                .map(|s| s.trim())
                .unwrap_or("")
                .as_bytes(),
        );
        h.update(b"\0");
    }

    // The Metal library also depends on the target's MTL_* settings and on every header its
    // sources can include (`metal_settings`), which are not resources themselves.
    if !target.metal_sources.is_empty() {
        let args = crate::direct_macos::metal_settings::setting_args(
            &target.build_settings,
            tc.platform,
            source_root,
        )
        .unwrap_or_default();
        for a in args {
            h.update(b"mtl:");
            h.update(crate::pbxproj_build::normalize_cache_key_arg(&a, source_root).as_bytes());
            h.update(b"\0");
        }
    }

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let collect_dir = |dir: &Path, prefix: &str, out: &mut Vec<(String, PathBuf)>| -> Result<()> {
        if let Some(sc) = stat_cache {
            for (rel, abs) in sc.get_or_collect_dir_files(dir)? {
                if rel.split('/').any(is_xcode_builtin_copy_excluded_name) {
                    continue;
                }
                let label = if prefix.is_empty() {
                    rel
                } else {
                    format!("{prefix}/{rel}")
                };
                out.push((label, abs));
            }
            Ok(())
        } else {
            collect_dir_files_sorted_excluding(
                dir,
                prefix,
                is_xcode_builtin_copy_excluded_name,
                out,
            )
        }
    };
    for ib in &target.icon_bundles {
        collect_dir(ib, &display_rel(ib, source_root), &mut entries)?;
    }
    for resource in &target.resources {
        let (path, label) = match resource {
            PbxResourceItem::XcAssets(p) => {
                collect_dir(p, &display_rel(p, source_root), &mut entries)?;
                continue;
            }
            PbxResourceItem::XcStrings(p) | PbxResourceItem::BundleFile(p) => {
                (p, display_rel(p, source_root))
            }
            PbxResourceItem::LocalizedFile { lang, path } => (
                path,
                format!("LPROJ:{lang}:{}", display_rel(path, source_root)),
            ),
        };
        // A missing input must fail before reuse. Otherwise an old copy in
        // the staged app can survive deletion of the source.
        let meta = fs::metadata(path).with_context(|| {
            format!(
                "reading bundle resource '{}' for target '{}'",
                display_rel(path, source_root),
                target.name
            )
        })?;
        if meta.is_file() {
            entries.push((label, path.clone()));
        } else if meta.is_dir() {
            // Folder references use Xcode's copy exclusions even with a stat cache.
            collect_dir_files_sorted_excluding(
                path,
                &label,
                is_xcode_builtin_copy_excluded_name,
                &mut entries,
            )?;
        } else {
            anyhow::bail!("expected a file or directory for bundle resource '{label}'");
        }
    }
    for ib in &target.interface_builder_files {
        if ib.is_file() {
            entries.push((format!("IB:{}", display_rel(ib, source_root)), ib.clone()));
        }
    }
    for m in &target.metal_sources {
        if m.is_file() {
            entries.push((format!("METAL:{}", display_rel(m, source_root)), m.clone()));
        }
    }
    for hdr in crate::direct_macos::metal_settings::header_inputs(
        &target.build_settings,
        &target.metal_sources,
        source_root,
    ) {
        entries.push((format!("METALHDR:{}", display_rel(&hdr, source_root)), hdr));
    }
    for cdm in &target.core_data_models {
        let rel = display_rel(cdm, source_root);
        if cdm.is_dir() {
            collect_dir(cdm, &format!("MOM:{rel}"), &mut entries)?;
        } else if cdm.is_file() {
            entries.push((format!("MOM:{rel}"), cdm.clone()));
        }
    }
    for mmap in &target.core_data_mapping_models {
        let rel = display_rel(mmap, source_root);
        if mmap.is_dir() {
            collect_dir(mmap, &format!("MAPC:{rel}"), &mut entries)?;
        } else if mmap.is_file() {
            entries.push((format!("MAPC:{rel}"), mmap.clone()));
        }
    }
    for idef in &target.intent_definitions {
        if idef.is_file() {
            entries.push((
                format!("INTENT:{}", display_rel(idef, source_root)),
                idef.clone(),
            ));
        }
    }
    for ml in &target.ml_models {
        let rel = display_rel(ml, source_root);
        if ml.is_dir() {
            collect_dir(ml, &format!("COREML:{rel}"), &mut entries)?;
        } else if ml.is_file() {
            entries.push((format!("COREML:{rel}"), ml.clone()));
        }
    }
    for scn in &target.scn_assets {
        if scn.is_dir() {
            collect_dir(
                scn,
                &format!("SCN:{}", display_rel(scn, source_root)),
                &mut entries,
            )?;
        }
    }
    for sa in &target.sprite_atlases {
        if sa.is_dir() {
            collect_dir(
                sa,
                &format!("SPRITE:{}", display_rel(sa, source_root)),
                &mut entries,
            )?;
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let file_hashes: Vec<(String, u64, [u8; 32])> = entries
        .par_iter()
        .map(|(label, p)| -> Result<(String, u64, [u8; 32])> {
            if let Some(sc) = stat_cache {
                let (len, d) = sc
                    .hash_file(p)
                    .with_context(|| format!("reading resource {}", p.display()))?;
                Ok((label.clone(), len, d))
            } else {
                let bytes =
                    fs::read(p).with_context(|| format!("reading resource {}", p.display()))?;
                let d: [u8; 32] = Sha256::digest(&bytes).into();
                Ok((label.clone(), bytes.len() as u64, d))
            }
        })
        .collect::<Result<Vec<_>>>()?;
    for (label, len, d) in file_hashes {
        h.update(label.as_bytes());
        h.update(b"\0");
        h.update(len.to_le_bytes());
        h.update(d);
    }
    Ok(hex::encode(h.finalize()))
}

fn copied_resource<'a>(item: &'a PbxResourceItem, root: &Path) -> Option<(&'a Path, PathBuf)> {
    let (path, mut dir) = match item {
        PbxResourceItem::LocalizedFile { lang, path } => (path, root.join(format!("{lang}.lproj"))),
        PbxResourceItem::BundleFile(path) => (path, root.to_path_buf()),
        _ => return None,
    };
    dir.push(path.file_name()?);
    Some((path, dir))
}

fn canonical_non_symlink_bundle_root(app: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(app)
        .with_context(|| format!("checking bundle root directory '{}'", app.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        anyhow::bail!(
            "refusing non-directory or symlink bundle root '{}'",
            app.display()
        );
    }
    fs::canonicalize(app).with_context(|| format!("canonicalizing bundle root '{}'", app.display()))
}

impl BundleIncrementalState {
    // Compare destinations so a new source for the same output keeps its slot.
    // Only remove previously copied files (or symlinks). A folder can also contain script outputs.
    pub(in crate::direct_macos) fn reconcile_app_resources(
        &self,
        app: &Path,
        resources: &Path,
        target: &ResolvedPbxTarget,
    ) -> Result<BTreeSet<PathBuf>> {
        let root = resources.strip_prefix(app)?;
        let current: BTreeSet<PathBuf> = target
            .resources
            .iter()
            .filter_map(|item| copied_resource(item, root).map(|(_, dst)| dst))
            .collect();
        let mut stale_iter = self.copied_app_resources.difference(&current).peekable();
        if stale_iter.peek().is_none() {
            return Ok(current);
        }
        let canon_app = canonical_non_symlink_bundle_root(app)?;
        for stale in stale_iter {
            if stale.components().next().is_none()
                || stale
                    .components()
                    .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                anyhow::bail!(
                    "refusing non-confined stale resource path '{}' under '{}'",
                    stale.display(),
                    app.display()
                );
            }
            let leaf = stale.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
                anyhow::anyhow!(
                    "refusing invalid stale resource leaf '{}' under '{}'",
                    stale.display(),
                    app.display()
                )
            })?;
            crate::pbxproj_build::ensure_safe_bundle_leaf_name(leaf, "stale bundle resource")?;
            let parent_dir = match stale.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => {
                    xcloom_core::fs_safe::confined_join(&canon_app, parent)?
                }
                _ => canon_app.clone(),
            };
            let path = parent_dir.join(leaf);
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_file() || meta.file_type().is_symlink() => {
                    fs::remove_file(&path).with_context(|| {
                        format!("removing obsolete app resource {}", stale.display())
                    })?;
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("inspecting obsolete app resource {}", stale.display())
                    });
                }
            }
        }
        Ok(current)
    }
}

/// Fast on-disk verification that expected compiled and copied resources exist in `bundle_dir`
/// before skipping `populate_direct_bundle_resources` on an incremental rebuild (guards against
/// manually deleted `Products/` trees or configuration switches leaving an empty bundle dir).
pub(in crate::direct_macos) fn bundle_resource_outputs_present(
    target: &ResolvedPbxTarget,
    bundle_dir: &Path,
    expect_assets_car: bool,
) -> bool {
    if expect_assets_car && !bundle_dir.join("Assets.car").is_file() {
        return false;
    }
    for resource in &target.resources {
        let Some((path, dst)) = copied_resource(resource, bundle_dir) else {
            continue;
        };
        let (Ok(src), Ok(output)) = (fs::metadata(path), fs::metadata(&dst)) else {
            return false;
        };
        if src.is_dir() && output.is_dir() {
            continue;
        }
        let size_ok = if crate::direct_macos::resources::is_png_path(path) {
            output.len() > 0
        } else {
            src.len() == output.len()
        };
        if !src.is_file() || !output.is_file() || !size_ok {
            return false;
        }
    }
    true
}

pub(in crate::direct_macos) fn populate_direct_bundle_resources(
    target: &ResolvedPbxTarget,
    source_root: &Path,
    bundle_dir: &Path,
    min_os: &str,
    device_families: &[String],
    dev_lang: &str,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(Dictionary, Option<PathBuf>)> {
    let mut partial_assets_info = Dictionary::new();
    let catalogs = target_asset_catalogs(target);

    // Collect independent `.xcstrings` files (preserving original `target.resources` indices)
    // alongside every active resource compiler phase so all independent CAS compilations execute
    // concurrently under `CoreBudget` without concurrent writes to `bundle_dir`.
    let xcstrings_jobs: Vec<(usize, &Path)> = target
        .resources
        .iter()
        .enumerate()
        .filter_map(|(idx, item)| match item {
            PbxResourceItem::XcStrings(p) if p.is_file() => Some((idx, p.as_path())),
            _ => None,
        })
        .collect();

    let app_icon = (!catalogs.is_empty()).then(|| resolve_target_app_icon_name(target, &catalogs));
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
    let gen_swift_asset_syms = target_generates_swift_asset_symbols(target);
    let gen_swift_asset_sym_exts = target_generates_swift_asset_symbol_extensions(target);

    let (
        xcstrings_res,
        actool_res,
        ibtool_res,
        metal_res,
        momc_res,
        mapc_res,
        intents_res,
        coreml_res,
        scn_res,
    ) = std::thread::scope(|s| {
        let xcstrings_handles: Vec<_> = xcstrings_jobs
            .iter()
            .map(|&(idx, p)| {
                (
                    idx,
                    s.spawn(move || compile_xcstrings_to_cas_entry(p, source_root, ctx)),
                )
            })
            .collect();

        let actool_h = (!catalogs.is_empty()).then(|| {
            let catalogs_ref = &catalogs;
            let app_icon_ref = app_icon.as_ref().and_then(|o| o.as_deref());
            s.spawn(move || {
                compile_target_xcassets_actool_cached(
                    target,
                    &ActoolRequest {
                        catalogs: catalogs_ref,
                        source_root,
                        dest_bundle_dir: None,
                        min_os,
                        app_icon_name: app_icon_ref,
                        accent_color_name: accent,
                        widget_bg_color_name: widget_bg,
                        device_families,
                        dev_lang,
                        generate_swift_asset_symbols: gen_swift_asset_syms,
                        generate_swift_asset_symbol_extensions: gen_swift_asset_sym_exts,
                        asset_optimization,
                    },
                    ctx,
                )
            })
        });

        let ibtool_h = (!target.interface_builder_files.is_empty()).then(|| {
            s.spawn(move || {
                compile_ibtool_to_cas(
                    &target.interface_builder_files,
                    source_root,
                    &target.module_name,
                    min_os,
                    device_families,
                    ctx,
                )
            })
        });

        let metal_h = (!target.metal_sources.is_empty()).then(|| {
            s.spawn(move || {
                compile_metal_to_cas(
                    &target.metal_sources,
                    &target.build_settings,
                    source_root,
                    min_os,
                    ctx,
                )
            })
        });

        let momc_h = (!target.core_data_models.is_empty()).then(|| {
            s.spawn(move || {
                compile_momc_to_cas(
                    &target.core_data_models,
                    source_root,
                    &target.module_name,
                    min_os,
                    ctx,
                )
            })
        });

        let mapc_h = (!target.core_data_mapping_models.is_empty()).then(|| {
            s.spawn(move || compile_mapc_to_cas(&target.core_data_mapping_models, source_root, ctx))
        });

        let intents_h = (!target.intent_definitions.is_empty()).then(|| {
            s.spawn(move || compile_intentdefinitions_to_cas(target, source_root, min_os, ctx))
        });

        let coreml_h = (!target.ml_models.is_empty()).then(|| {
            s.spawn(move || compile_coreml_models_to_cas(target, source_root, min_os, ctx))
        });

        let scn_h = (!target.scn_assets.is_empty()).then(|| {
            s.spawn(move || compile_scnassets_to_cas(&target.scn_assets, source_root, ctx))
        });

        let xcstrings_out: Vec<(usize, Result<(String, PathBuf)>)> = xcstrings_handles
            .into_iter()
            .map(|(idx, h)| {
                let r = h
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("xcstrings worker thread panicked")));
                (idx, r)
            })
            .collect();
        let actool_out = actool_h.map(|h| {
            h.join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("actool worker thread panicked")))
        });
        let ibtool_out = ibtool_h.map(|h| {
            h.join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("ibtool worker thread panicked")))
        });
        let metal_out = metal_h.map(|h| {
            h.join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("metal worker thread panicked")))
        });
        let momc_out = momc_h.map(|h| {
            h.join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("momc worker thread panicked")))
        });
        let mapc_out = mapc_h.map(|h| {
            h.join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("mapc worker thread panicked")))
        });
        let intents_out = intents_h.map(|h| {
            h.join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("intentbuilderc worker thread panicked")))
        });
        let coreml_out = coreml_h.map(|h| {
            h.join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("coremlc worker thread panicked")))
        });
        let scn_out = scn_h.map(|h| {
            h.join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("scntool worker thread panicked")))
        });

        (
            xcstrings_out,
            actool_out,
            ibtool_out,
            metal_out,
            momc_out,
            mapc_out,
            intents_out,
            coreml_out,
            scn_out,
        )
    });

    // Check errors and collect compiled CAS outputs in exact deterministic original phase order.
    let mut compiled_xcstrings: BTreeMap<usize, PathBuf> = BTreeMap::new();
    for (idx, res) in xcstrings_res {
        let (_, cas_entry) = res?;
        compiled_xcstrings.insert(idx, cas_entry);
    }
    let actool_out = actool_res.transpose()?;
    let ibtool_out = ibtool_res.transpose()?;
    let metal_out = metal_res.transpose()?.flatten();
    let momc_out = momc_res.transpose()?;
    let mapc_out = mapc_res.transpose()?;
    let intents_out = intents_res.transpose()?.and_then(|(_, dir)| dir);
    let coreml_out = coreml_res.transpose()?.and_then(|(_, dir)| dir);
    let scn_out = scn_res.transpose()?.flatten();

    // Materialize every compiled and copied resource into `bundle_dir` sequentially in exact
    // deterministic phase order (preserving `actool` / `Info.plist` partial-merge semantics).
    let eff_platform =
        crate::direct_macos::eligibility::effective_target_platform(target, ctx.tc.platform);
    let png_copy_policy = crate::direct_macos::resources::CopyPngPolicy::resolve(
        &target.build_settings,
        eff_platform,
    );
    fs::create_dir_all(bundle_dir)?;
    for (idx, res_item) in target.resources.iter().enumerate() {
        match res_item {
            PbxResourceItem::XcStrings(_) => {
                if let Some(cas_entry) = compiled_xcstrings.get(&idx) {
                    materialize_xcstrings_cas_entry(cas_entry, bundle_dir)?;
                }
            }
            PbxResourceItem::XcAssets(_) => {}
            PbxResourceItem::LocalizedFile { .. } | PbxResourceItem::BundleFile(_) => {
                let (path, dst) = copied_resource(res_item, bundle_dir)
                    .context("bundle resource has no file name")?;
                if let Some(parent) = dst.parent().filter(|p| *p != bundle_dir) {
                    fs::create_dir_all(parent)?;
                    ensure_tree_owner_writable(parent);
                } else {
                    ensure_tree_owner_writable(&dst);
                }
                crate::direct_macos::resources::copy_bundle_resource_entry(
                    path,
                    &dst,
                    png_copy_policy,
                    ctx,
                )?;
                normalize_copied_resource_mode(&dst, ctx.tc.platform);
            }
        }
    }

    let mut gen_symbols = None;
    if let Some(act) = actool_out {
        materialize_actool_outputs(ctx.cache_dir, &act.key, bundle_dir)?;
        merge_partial_info_plist(&mut partial_assets_info, &act.partial_info_plist);
        gen_symbols = act.generated_symbols_swift;
    }
    if let Some(ref ib_compiled) = ibtool_out {
        materialize_ibtool_cas(ib_compiled, bundle_dir)?;
        merge_partial_info_plist(&mut partial_assets_info, &ib_compiled.partial_info_plist);
    }
    if let Some((_, ref cas_lib)) = metal_out {
        materialize_metal_cas(cas_lib, bundle_dir)?;
    }
    if let Some(ref momc_compiled) = momc_out {
        materialize_momc_cas(momc_compiled, bundle_dir)?;
    }
    if let Some(ref mapc_compiled) = mapc_out {
        materialize_mapc_cas(mapc_compiled, bundle_dir)?;
    }
    if let Some(ref cdir) = intents_out {
        copy_compiled_outputs_into_bundle(cdir, bundle_dir)?;
    }
    if let Some(ref cdir) = coreml_out {
        copy_compiled_outputs_into_bundle(cdir, bundle_dir)?;
    }
    if let Some(ref cdir) = scn_out {
        copy_compiled_outputs_into_bundle(cdir, bundle_dir)?;
    }

    Ok((partial_assets_info, gen_symbols))
}

/// Apple bundle subdirectory for embedded extensions, App Clips, and XPC services:
/// ExtensionKit -> `Extensions/`, XPC service -> `XPCServices/`, App Clip -> `AppClips/`,
/// classic `NSExtension` extensions -> `PlugIns/`.
#[cfg(test)]
pub(crate) fn appex_embed_subdir(product_type: &str) -> &'static str {
    match product_type {
        "com.apple.product-type.xpc-service" => "XPCServices",
        "com.apple.product-type.application.on-demand-install-capable" => "AppClips",
        _ => crate::pbxproj_build::AppexEmbedSubdir::resolve(None, product_type).as_flat_subdir(),
    }
}

/// Platform-aware Apple bundle subdirectory for embedded extensions, App Clips, and XPC services:
/// macOS nests under `Contents/{XPCServices,Extensions,AppClips,PlugIns}/`, while iOS-family
/// platforms use flat top-level subdirectories.
#[cfg(test)]
pub(crate) fn appex_embed_subdir_for_platform(
    product_type: &str,
    platform: ApplePlatform,
) -> &'static str {
    if platform == ApplePlatform::MacOs {
        match product_type {
            "com.apple.product-type.xpc-service" => "Contents/XPCServices",
            "com.apple.product-type.application.on-demand-install-capable" => "Contents/AppClips",
            _ => crate::pbxproj_build::AppexEmbedSubdir::resolve(None, product_type)
                .for_platform(platform),
        }
    } else {
        appex_embed_subdir(product_type)
    }
}

/// Ensure staged bundle files/directories are owner-writable (`u+w`) so post-build scripts
/// (and re-signing) can modify APFS-cloned read-only checkout resources without mutating CAS.
pub(in crate::direct_macos) fn ensure_tree_owner_writable(root: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fn walk(p: &Path) {
            let Ok(meta) = fs::symlink_metadata(p) else {
                return;
            };
            if meta.file_type().is_symlink() {
                return;
            }
            let mode = meta.permissions().mode();
            if mode & 0o200 == 0 {
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode | 0o200));
            }
            if meta.is_dir()
                && let Ok(rd) = fs::read_dir(p)
            {
                for e in rd.flatten() {
                    walk(&e.path());
                }
            }
        }
        walk(root);
    }
    #[cfg(not(unix))]
    let _ = root;
}

/// Strip executable bits from copied PNG resources on iOS-family platforms so APFS-cloned git
/// files with `+x` match Xcode's `CopyPNGFile` non-executable output permissions (`0o644`),
/// while preserving macOS permissions where `CopyPNGFile` is not active by default.
fn normalize_copied_resource_mode(path: &Path, platform: ApplePlatform) {
    if platform == ApplePlatform::MacOs {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("png"))
            && let Ok(meta) = fs::symlink_metadata(path)
            && meta.is_file()
        {
            let mode = meta.permissions().mode();
            if mode & 0o111 != 0 {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode & !0o111));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Stage each SwiftPM target's compiled resource `.bundle` into `dest_dir` when its content
/// digest changed or the destination bundle is missing, recording every active digest in
/// `embedded_digests`. Returns `true` if any bundle was copied/replaced.
pub(in crate::direct_macos) fn stage_spm_resource_bundles_into_dir(
    spm_deps: &[BuiltDirectSpmTarget],
    skip_spm_keys: Option<&std::collections::BTreeSet<String>>,
    dest_dir: &Path,
    prev_digests: &BTreeMap<String, String>,
    embedded_digests: &mut BTreeMap<String, String>,
    remove_existing: bool,
    make_writable: bool,
) -> Result<bool> {
    let mut mutated = false;
    for spm_art in spm_deps {
        if skip_spm_keys.is_some_and(|skip| skip.contains(&spm_art.key)) {
            continue;
        }
        if let Some(ref bpath) = spm_art.resource_bundle
            && let Some(fname) = bpath.file_name().and_then(|s| s.to_str())
        {
            let d = spm_art.resource_bundle_digest.clone();
            let dst = dest_dir.join(fname);
            if prev_digests.get(fname).map(String::as_str) != Some(d.as_str()) || !dst.is_dir() {
                if remove_existing && dst.exists() {
                    let _ = fs::remove_dir_all(&dst);
                }
                clone_or_copy_entry(bpath, &dst)?;
                if make_writable {
                    ensure_tree_owner_writable(&dst);
                }
                mutated = true;
            }
            embedded_digests.insert(fname.to_string(), d);
        }
    }
    Ok(mutated)
}
