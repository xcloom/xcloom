//! Watch-time C-1 resource change classification, owner resolution, set-level deletion
//! semantics, and incremental `XCLRP1` patch bundle construction for Direct Engine projects.

use super::super::action_plan::SwiftSourceReader;
use super::super::hot::{DirectHotIndex, DirectHotTargetEntry, HotTargetKind};
use super::super::toolchain::{resolve_target_devices, MacosDirectToolchain};
use super::{
    build_incremental_resource_patch_for_direct_target, DirectIncrementalResourcePatchOptions,
};
use anyhow::{anyhow, bail, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use xcloom_pack::resource_patch::{
    classify_resource_changes, encode_resource_patch_bundle, extract_bundle_baseline_locales,
    resolve_asset_compiled_name, resolve_deleted_asset_compiled_name,
    xcstrings_edit_touches_source_language, xcstrings_extract_locales, BlockingResourceChange,
    HotResourceTarget, LocalizedPatchScope, NonHotReloadableReason, ResourceBatchDecision,
    ResourceChangeInput, ResourceEntryKind, ResourceHotDecision, ResourcePatchAssetChange,
    ResourcePatchBuildOutput, ResourcePatchBuildRequest, ResourcePatchLprojChange,
    ResourcePatchXcStringsChange, ResourceTombstone,
};

/// One changed or deleted resource file fed into [`plan_and_build_direct_resource_patch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectResourceChangeFile {
    pub path: PathBuf,
    pub is_deletion: bool,
    /// Optional prior `.xcstrings` file content before this edit, used for fail-closed
    /// `xcstrings_edit_touches_source_language` checks when symbol generation is enabled.
    pub previous_xcstrings_json: Option<String>,
}

/// Request for [`plan_and_build_direct_resource_patch`].
pub struct DirectResourceHotRequest<'a> {
    pub hot_index: &'a DirectHotIndex,
    pub toolchain: &'a MacosDirectToolchain,
    pub cache_dir: &'a Path,
    pub generation: u64,
    pub baseline_code_uuid: &'a str,
    pub changes: &'a [DirectResourceChangeFile],
    pub out_dir: &'a Path,
}

/// Outcome of classifying and building an incremental C-1 resource patch for a Direct project.
#[derive(Debug, Clone)]
pub enum DirectResourceHotOutcome {
    PatchReady {
        output: Box<ResourcePatchBuildOutput>,
        wire_bundle_bytes: Vec<u8>,
        updated_count: usize,
        deleted_count: usize,
    },
    RequiresFullRebuild {
        blocking: Vec<BlockingResourceChange>,
    },
}

fn find_xcassets_root_and_set(path: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut set_dir = None;
    for p in path.ancestors() {
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if set_dir.is_none() && (lower.ends_with(".imageset") || lower.ends_with(".colorset")) {
            set_dir = Some(p.to_path_buf());
        }
        if lower.ends_with(".xcassets") {
            return set_dir.map(|s| (p.to_path_buf(), s));
        }
    }
    None
}

fn match_resource_owner<'a>(
    index: &'a DirectHotIndex,
    abs_path: &Path,
    platform_str: &str,
) -> Option<&'a DirectHotTargetEntry> {
    let mut pool: Vec<&DirectHotTargetEntry> = index
        .targets
        .iter()
        .filter(|t| t.platform.eq_ignore_ascii_case(platform_str))
        .collect();
    if pool.is_empty() {
        pool = index.targets.iter().collect();
    }
    let canon = std::fs::canonicalize(abs_path).unwrap_or_else(|_| abs_path.to_path_buf());
    let canon_of = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    for entry in &pool {
        if let Some(ref meta) = entry.resource_meta {
            let cat_hit = meta.asset_catalogs.iter().any(|c| {
                let cc = canon_of(c);
                canon == cc || canon.starts_with(&cc)
            });
            if cat_hit || meta.xcstrings_files.iter().any(|xs| canon == canon_of(xs)) {
                return Some(entry);
            }
        }
    }
    pool.iter()
        .flat_map(|entry| {
            entry
                .target_source_dirs
                .iter()
                .map(move |dir| (canon_of(dir), *entry))
        })
        .filter(|(c, _)| canon.starts_with(c))
        .max_by_key(|(c, _)| c.components().count())
        .map(|(_, entry)| entry)
        .or_else(|| {
            pool.into_iter()
                .find(|t| t.effective_target_kind() == HotTargetKind::Application)
        })
}

/// Classify a batch of changed/deleted resource files against real `DirectHotIndex` target
/// metadata and baseline bundle locales; either return structured `RequiresFullRebuild` reasons
/// or compile, verify, and encode an `XCLRP1` incremental resource patch bundle.
pub fn plan_and_build_direct_resource_patch(
    req: &DirectResourceHotRequest<'_>,
) -> Result<DirectResourceHotOutcome> {
    if req.changes.is_empty() {
        bail!("no resource changes provided");
    }
    let plat_str = req.toolchain.platform.as_str();
    let app_entry = req
        .hot_index
        .targets
        .iter()
        .find(|t| {
            t.platform.eq_ignore_ascii_case(plat_str)
                && t.effective_target_kind() == HotTargetKind::Application
        })
        .or_else(|| {
            req.hot_index
                .targets
                .iter()
                .find(|t| t.effective_target_kind() == HotTargetKind::Application)
        })
        .ok_or_else(|| anyhow!("hot-index.json has no Application target for resource routing"))?;

    let primary_bundle_id = app_entry
        .resource_meta
        .as_ref()
        .map(|m| m.source_bundle_id.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Application target missing source_bundle_id in resource_meta"))?
        .to_string();
    let dev_lang = app_entry
        .resource_meta
        .as_ref()
        .map(|m| m.development_region.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("en")
        .to_string();

    let mut cached_bundle_locales: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    let mut raw_inputs: Vec<ResourceChangeInput> = Vec::with_capacity(req.changes.len());
    let mut resolved_paths: Vec<(PathBuf, Option<(PathBuf, PathBuf)>)> =
        Vec::with_capacity(req.changes.len());

    for ch in req.changes {
        let abs = if ch.path.is_absolute() {
            ch.path.clone()
        } else {
            req.hot_index.source_root.join(&ch.path)
        };
        let rel_path = abs
            .strip_prefix(&req.hot_index.source_root)
            .unwrap_or(&abs)
            .to_string_lossy()
            .replace('\\', "/");
        let owner = match_resource_owner(req.hot_index, &abs, plat_str).unwrap_or(app_entry);
        let meta = owner.resource_meta.as_ref();
        let source_bundle_id = meta
            .map(|m| m.source_bundle_id.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(primary_bundle_id.as_str())
            .to_string();

        let xcassets_pair = find_xcassets_root_and_set(&abs);
        // Set-level deletion semantics: only emit a tombstone when the `.imageset`/`.colorset` dir is gone.
        let effective_is_deletion = xcassets_pair
            .as_ref()
            .map_or(ch.is_deletion, |(_, set_dir)| !set_dir.exists());
        let compiled_name_override = if let Some((ref c, ref s)) = xcassets_pair {
            if !effective_is_deletion {
                (s.is_dir() && c.is_dir())
                    .then(|| resolve_asset_compiled_name(c, s).ok())
                    .flatten()
            } else {
                match resolve_deleted_asset_compiled_name(c, s) {
                    Ok(Some(name)) => Some(name),
                    Ok(None) | Err(_) => {
                        return Ok(DirectResourceHotOutcome::RequiresFullRebuild {
                            blocking: vec![BlockingResourceChange {
                                rel_path,
                                reason: NonHotReloadableReason::UnsupportedResourceKind,
                                detail: "deleted asset set ancestor folder missing; cannot determine provides-namespace compiled name".into(),
                            }],
                        });
                    }
                }
            }
        } else {
            None
        };

        let baseline_locales = meta
            .filter(|m| !m.baseline_locales.is_empty())
            .map(|m| m.baseline_locales.clone())
            .or_else(|| {
                [&owner.app_bundle_path, &app_entry.app_bundle_path]
                    .into_iter()
                    .find(|p| !p.as_os_str().is_empty() && p.is_dir())
                    .and_then(|p| {
                        let locs = cached_bundle_locales.entry(p.clone()).or_insert_with(|| {
                            extract_bundle_baseline_locales(p).unwrap_or_default()
                        });
                        (!locs.is_empty()).then(|| locs.clone())
                    })
            });

        let (xcstrings_locales, touches_source_language) =
            if !effective_is_deletion && rel_path.to_ascii_lowercase().ends_with(".xcstrings") {
                let new_raw = SwiftSourceReader::read_utf8(&abs).ok();
                let locs = new_raw
                    .as_deref()
                    .and_then(|s| xcstrings_extract_locales(s).ok());
                let touches = match (ch.previous_xcstrings_json.as_deref(), new_raw.as_deref()) {
                    (Some(old_s), Some(new_s)) => {
                        Some(xcstrings_edit_touches_source_language(old_s, new_s).unwrap_or(true))
                    }
                    _ => None,
                };
                (locs, touches)
            } else {
                (None, None)
            };

        raw_inputs.push(ResourceChangeInput {
            rel_path,
            source_bundle_id,
            compiled_name_override,
            is_app_extension_target: owner.is_appex,
            global_accent_color_name: meta.and_then(|m| m.global_accent_color_name.clone()),
            widget_background_color_name: meta.and_then(|m| m.widget_background_color_name.clone()),
            app_icon_name: meta.and_then(|m| m.app_icon_name.clone()),
            launch_storyboard_name: meta.and_then(|m| m.launch_storyboard_name.clone()),
            launch_image_name: None,
            launch_color_name: None,
            companion_strings_tables: meta
                .map(|m| m.companion_strings_tables.clone())
                .unwrap_or_default(),
            baseline_locales,
            xcstrings_locales,
            string_catalog_generate_symbols: meta
                .is_some_and(|m| m.string_catalog_generate_symbols),
            touches_source_language,
            is_deletion: effective_is_deletion,
        });
        resolved_paths.push((abs, xcassets_pair));
    }

    let items = match classify_resource_changes(&raw_inputs) {
        ResourceBatchDecision::RequiresFullRebuild { blocking } => {
            return Ok(DirectResourceHotOutcome::RequiresFullRebuild { blocking });
        }
        ResourceBatchDecision::HotReloadable { items } => items,
    };

    let mut seen_asset_sets: BTreeSet<(String, PathBuf, PathBuf)> = BTreeSet::new();
    let mut asset_changes = Vec::new();
    let mut lproj_changes = Vec::new();
    let mut xcstrings_changes = Vec::new();
    let mut deleted = Vec::new();

    for ((abs, xcassets_pair), item) in resolved_paths.into_iter().zip(items) {
        let ResourceHotDecision::HotReloadable {
            source_bundle_id: bid,
            target,
            is_deletion: is_del,
        } = item
        else {
            continue;
        };
        let kind_if_asset = match &target {
            HotResourceTarget::ImageAsset { .. } => ResourceEntryKind::ImageAsset,
            _ => ResourceEntryKind::ColorAsset,
        };
        match target {
            HotResourceTarget::ImageAsset { compiled_name }
            | HotResourceTarget::ColorAsset { compiled_name } => {
                if is_del {
                    deleted.push(ResourceTombstone {
                        source_bundle_id: bid,
                        compiled_name,
                        kind: kind_if_asset,
                    });
                } else if let Some((cat_root, set_dir)) = xcassets_pair
                    && seen_asset_sets.insert((bid.clone(), cat_root.clone(), set_dir.clone()))
                {
                    asset_changes.push(ResourcePatchAssetChange {
                        source_bundle_id: bid,
                        catalog_root: cat_root,
                        asset_set_dir: set_dir,
                    });
                }
            }
            HotResourceTarget::LocalizedTable {
                locale,
                table,
                format,
            } => {
                if is_del {
                    deleted.push(ResourceTombstone {
                        source_bundle_id: bid,
                        compiled_name: table.clone(),
                        kind: ResourceEntryKind::LocalizedStrings {
                            locale,
                            table,
                            format,
                            scope: LocalizedPatchScope::Table,
                        },
                    });
                } else {
                    lproj_changes.push(ResourcePatchLprojChange {
                        source_bundle_id: bid,
                        locale,
                        table,
                        file_path: abs,
                        updated_keys: Vec::new(),
                    });
                }
            }
            HotResourceTarget::StringCatalog { .. } => {
                if !is_del {
                    xcstrings_changes.push(ResourcePatchXcStringsChange {
                        source_bundle_id: bid,
                        xcstrings_path: abs,
                        updated_keys: Vec::new(),
                    });
                }
            }
        }
    }

    if asset_changes.is_empty()
        && lproj_changes.is_empty()
        && xcstrings_changes.is_empty()
        && deleted.is_empty()
    {
        bail!("resource patch contains zero updated entries and zero deleted tombstones");
    }
    let build_req = ResourcePatchBuildRequest {
        generation: req.generation.max(1),
        baseline_code_uuid: req.baseline_code_uuid.to_string(),
        primary_bundle_id,
        development_region: dev_lang.clone(),
        asset_changes,
        lproj_changes,
        xcstrings_changes,
        deleted,
    };
    let device_families = resolve_target_devices(req.toolchain.platform, None);
    let output = build_incremental_resource_patch_for_direct_target(
        &DirectIncrementalResourcePatchOptions {
            toolchain: req.toolchain,
            cache_dir: req.cache_dir,
            source_root: &req.hot_index.source_root,
            min_os: &app_entry.min_os,
            device_families: &device_families,
            dev_lang: &dev_lang,
            request: &build_req,
            out_dir: req.out_dir,
        },
    )?;
    let wire_bundle_bytes = encode_resource_patch_bundle(&output.patch_dir)?;
    Ok(DirectResourceHotOutcome::PatchReady {
        updated_count: output.manifest.updated.len(),
        deleted_count: output.manifest.deleted.len(),
        output: Box::new(output),
        wire_bundle_bytes,
    })
}
