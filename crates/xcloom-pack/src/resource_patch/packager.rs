//! Incremental resource-patch packager emitting a minimal patch `.car` (for ONLY changed
//! `.imageset`/`.colorset` asset subsets), staged `.lproj` `.strings`/`.stringsdict` tables,
//! generation-stamped `Info.plist` bundle descriptors, and a validated `manifest.json`.
//!
//! All staged outputs are built inside a sibling temporary directory and committed atomically
//! into `out_dir` via [`xcloom_core::fs_clone::replace_dir_with_staged`] so retries never inherit
//! stale artifacts and mid-build errors never leave partial files behind.

use crate::resource_patch::types::{
    validate_baseline_code_uuid, validate_bundle_leaf_component, validate_compiled_asset_name,
    validate_localized_key, validate_safe_rel_path, validate_source_bundle_id, LocalizedPatchScope,
    LocalizedTableFormat, ResourceEntryKind, ResourcePatchEntry, ResourcePatchError,
    ResourcePatchManifest, ResourceTombstone, MAX_RESOURCE_PATCH_FILE_BYTES,
    MAX_RESOURCE_PATCH_MANIFEST_BYTES, RESOURCE_PATCH_SCHEMA_VERSION,
};
use anyhow::{anyhow, bail, Context, Result};
use plist::{Dictionary, Value as PlistValue};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use tempfile::TempDir;
use xcloom_core::fs_clone::replace_dir_with_staged;
use xcloom_core::fs_safe::{atomic_write_bytes, confined_join, read_bounded_regular_bytes};

const MAX_CONTENTS_JSON_BYTES: u64 = 1024 * 1024;
const MAX_ASSET_SET_WALK_DEPTH: usize = 8;

#[derive(Debug, Deserialize)]
struct FolderContentsJson {
    #[serde(default)]
    properties: Option<FolderContentsProperties>,
}

#[derive(Debug, Deserialize)]
struct FolderContentsProperties {
    #[serde(default, rename = "provides-namespace")]
    provides_namespace: bool,
}

/// One staged `.imageset` or `.colorset` copied into a minimal subset `.xcassets` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedAssetSet {
    pub compiled_name: String,
    pub kind: ResourceEntryKind,
    pub staged_dir: PathBuf,
}

/// One changed `.imageset` or `.colorset` directory to compile into an incremental patch `.car`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePatchAssetChange {
    pub source_bundle_id: String,
    pub catalog_root: PathBuf,
    pub asset_set_dir: PathBuf,
}

/// One changed `.lproj/<Table>.(strings|stringsdict)` file to stage into the resource patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePatchLprojChange {
    pub source_bundle_id: String,
    pub locale: String,
    pub table: String,
    pub file_path: PathBuf,
    /// Optional explicit key names updated inside this table. When empty, records one explicit
    /// `LocalizedPatchScope::Table` entry (`compiled_name == table`).
    pub updated_keys: Vec<String>,
}

/// One changed `.xcstrings` catalog to compile and stage into `.lproj/` inside the resource patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePatchXcStringsChange {
    pub source_bundle_id: String,
    pub xcstrings_path: PathBuf,
    /// Optional explicit key names updated inside this catalog. When empty, records one explicit
    /// `LocalizedPatchScope::Table` entry per emitted `(locale, table, format)`.
    pub updated_keys: Vec<String>,
}

/// Input specification for [`build_resource_patch_dir`].
#[derive(Debug, Clone)]
pub struct ResourcePatchBuildRequest {
    pub generation: u64,
    /// Canonical uppercase `LC_UUID` (`8-4-4-4-12`) of the baseline app code image.
    pub baseline_code_uuid: String,
    /// Primary (host app) logical `source_bundle_id`. Primary bundle artifacts stage at the patch
    /// root (`Assets.car`, `<locale>.lproj/...`, `Info.plist`); secondary bundles (e.g. SPM
    /// `Bundle.module`) stage under `bundles/<slug>/`.
    pub primary_bundle_id: String,
    /// Target `CFBundleDevelopmentRegion` (e.g. `"en"`, `"zh-Hans"`) stamped into generated patch
    /// `Info.plist` descriptors.
    pub development_region: String,
    pub asset_changes: Vec<ResourcePatchAssetChange>,
    pub lproj_changes: Vec<ResourcePatchLprojChange>,
    pub xcstrings_changes: Vec<ResourcePatchXcStringsChange>,
    pub deleted: Vec<ResourceTombstone>,
}

/// Verified outputs emitted by [`build_resource_patch_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePatchBuildOutput {
    pub patch_dir: PathBuf,
    pub manifest_path: PathBuf,
    pub manifest: ResourcePatchManifest,
}

fn read_regular_confined(
    path: &Path,
    max_bytes: u64,
    confine_root: Option<&Path>,
    kind: &str,
) -> Result<Vec<u8>> {
    read_bounded_regular_bytes(path, max_bytes, confine_root)
        .map_err(|e| e.into_anyhow(kind, path, confine_root, None))
}

fn folder_provides_namespace(folder_dir: &Path, catalog_root: &Path) -> Result<bool> {
    let contents = folder_dir.join("Contents.json");
    if !fs::symlink_metadata(&contents).is_ok_and(|m| m.is_file()) {
        return Ok(false);
    }
    let bytes = read_regular_confined(
        &contents,
        MAX_CONTENTS_JSON_BYTES,
        Some(catalog_root),
        "folder Contents.json",
    )?;
    let parsed: FolderContentsJson = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing folder Contents.json '{}'", contents.display()))?;
    Ok(parsed
        .properties
        .is_some_and(|props| props.provides_namespace))
}

fn classify_asset_set_dir(asset_set_dir: &Path) -> Result<(String, ResourceEntryKind)> {
    let fname = asset_set_dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow!("invalid asset set path '{}'", asset_set_dir.display()))?;
    let lower = fname.to_ascii_lowercase();
    if lower.ends_with(".imageset") && fname.len() > ".imageset".len() {
        let stem = &fname[..fname.len() - ".imageset".len()];
        Ok((stem.to_string(), ResourceEntryKind::ImageAsset))
    } else if lower.ends_with(".colorset") && fname.len() > ".colorset".len() {
        let stem = &fname[..fname.len() - ".colorset".len()];
        Ok((stem.to_string(), ResourceEntryKind::ColorAsset))
    } else {
        bail!(
            "asset set '{}' must end with .imageset or .colorset for incremental C-1 patch",
            asset_set_dir.display()
        );
    }
}

/// Resolve the compiled CoreUI asset name for `asset_set_dir` inside `catalog_root`, honoring
/// intermediate folders with `"provides-namespace": true` in their `Contents.json`.
pub fn resolve_asset_compiled_name(catalog_root: &Path, asset_set_dir: &Path) -> Result<String> {
    let canon_root = fs::canonicalize(catalog_root)
        .with_context(|| format!("canonicalizing catalog root '{}'", catalog_root.display()))?;
    let canon_asset = fs::canonicalize(asset_set_dir)
        .with_context(|| format!("canonicalizing asset set '{}'", asset_set_dir.display()))?;
    let rel = canon_asset.strip_prefix(&canon_root).with_context(|| {
        format!(
            "asset set '{}' escapes catalog root '{}'",
            asset_set_dir.display(),
            catalog_root.display()
        )
    })?;

    let (stem, _) = classify_asset_set_dir(&canon_asset)?;
    let mut parts = Vec::new();
    let mut cur = canon_root.clone();
    let ancestors: Vec<&std::ffi::OsStr> = rel
        .parent()
        .map(|p| {
            p.components()
                .filter_map(|c| match c {
                    Component::Normal(os) => Some(os),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    for seg in ancestors {
        cur.push(seg);
        if folder_provides_namespace(&cur, &canon_root)? {
            let s = seg
                .to_str()
                .ok_or_else(|| anyhow!("non-UTF-8 namespace folder in '{}'", cur.display()))?;
            parts.push(s.to_string());
        }
    }
    parts.push(stem);
    let compiled_name = parts.join("/");
    validate_compiled_asset_name(&compiled_name)
        .map_err(|e| anyhow!("invalid resolved compiled asset name: {e}"))?;
    Ok(compiled_name)
}

/// Resolve the compiled CoreUI asset name for a **deleted** `.imageset`/`.colorset` inside
/// `catalog_root` by inspecting surviving ancestor folders' `Contents.json` (`provides-namespace`).
///
/// Returns `Ok(None)` when `catalog_root` or any intermediate ancestor folder between
/// `catalog_root` and `asset_set_dir` was also deleted (callers must fail closed to
/// `RequiresFullRebuild` because the deleted namespace prefix cannot be determined safely).
pub fn resolve_deleted_asset_compiled_name(
    catalog_root: &Path,
    asset_set_dir: &Path,
) -> Result<Option<String>> {
    if !catalog_root.is_dir() {
        return Ok(None);
    }
    let canon_root = fs::canonicalize(catalog_root)
        .with_context(|| format!("canonicalizing catalog root '{}'", catalog_root.display()))?;
    // Resolve symlinks on the deepest existing ancestor of `asset_set_dir` (e.g. `/var` ->
    // `/private/var` on macOS) and re-append the deleted tail so `strip_prefix` stays exact.
    let mut existing = asset_set_dir.to_path_buf();
    let mut missing_tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(std::ffi::OsString::from) else {
            return Ok(None);
        };
        missing_tail.push(name);
        if !existing.pop() {
            return Ok(None);
        }
    }
    let mut resolved_asset = fs::canonicalize(&existing)
        .with_context(|| format!("canonicalizing ancestor '{}'", existing.display()))?;
    for seg in missing_tail.into_iter().rev() {
        resolved_asset.push(seg);
    }
    let Ok(rel) = resolved_asset.strip_prefix(&canon_root) else {
        return Ok(None);
    };
    let (stem, _) = classify_asset_set_dir(&resolved_asset)?;
    let mut parts = Vec::new();
    let mut cur = canon_root.clone();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            let Component::Normal(seg) = comp else {
                return Ok(None);
            };
            cur.push(seg);
            if !cur.is_dir() {
                return Ok(None);
            }
            if folder_provides_namespace(&cur, &canon_root)? {
                let s = seg
                    .to_str()
                    .ok_or_else(|| anyhow!("non-UTF-8 namespace folder in '{}'", cur.display()))?;
                parts.push(s.to_string());
            }
        }
    }
    parts.push(stem);
    let compiled_name = parts.join("/");
    validate_compiled_asset_name(&compiled_name)
        .map_err(|e| anyhow!("invalid resolved deleted compiled asset name: {e}"))?;
    Ok(Some(compiled_name))
}

fn copy_regular_tree_confined(
    src_dir: &Path,
    dst_dir: &Path,
    confine_root: &Path,
    depth: usize,
) -> Result<()> {
    if depth > MAX_ASSET_SET_WALK_DEPTH {
        bail!(
            "asset set nesting depth exceeded limit ({MAX_ASSET_SET_WALK_DEPTH}) at '{}'",
            src_dir.display()
        );
    }
    fs::create_dir_all(dst_dir)
        .with_context(|| format!("creating staged asset dir '{}'", dst_dir.display()))?;
    let mut entries: Vec<PathBuf> = fs::read_dir(src_dir)
        .with_context(|| format!("reading asset dir '{}'", src_dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .map(|e| e.path())
        .collect();
    entries.sort();

    for entry_path in entries {
        let meta = fs::symlink_metadata(&entry_path)
            .with_context(|| format!("inspecting '{}'", entry_path.display()))?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing symlink inside staged asset set '{}'",
                entry_path.display()
            );
        }
        let leaf = entry_path
            .file_name()
            .ok_or_else(|| anyhow!("missing filename for '{}'", entry_path.display()))?;
        let dst_child = dst_dir.join(leaf);
        if meta.is_dir() {
            copy_regular_tree_confined(&entry_path, &dst_child, confine_root, depth + 1)?;
        } else if meta.is_file() {
            let bytes = read_regular_confined(
                &entry_path,
                MAX_RESOURCE_PATCH_FILE_BYTES,
                Some(confine_root),
                "asset file",
            )?;
            atomic_write_bytes(&dst_child, &bytes)?;
        } else {
            bail!(
                "refusing non-regular file inside staged asset set '{}'",
                entry_path.display()
            );
        }
    }
    Ok(())
}

/// Stage ONLY the selected `.imageset`/`.colorset` directories from `catalog_root` into a clean
/// minimal `.xcassets` directory at `dst_catalog`, preserving root and intermediate folder
/// `Contents.json` files (including `"provides-namespace": true`) so compiled names match the full
/// catalog identically while omitting all untouched assets.
pub fn stage_minimal_xcassets_subset(
    catalog_root: &Path,
    selected_asset_set_dirs: &[PathBuf],
    dst_catalog: &Path,
) -> Result<Vec<StagedAssetSet>> {
    if selected_asset_set_dirs.is_empty() {
        return Ok(Vec::new());
    }
    let canon_root = fs::canonicalize(catalog_root)
        .with_context(|| format!("canonicalizing catalog root '{}'", catalog_root.display()))?;
    fs::create_dir_all(dst_catalog)
        .with_context(|| format!("creating subset catalog '{}'", dst_catalog.display()))?;

    let root_contents = canon_root.join("Contents.json");
    if fs::symlink_metadata(&root_contents).is_ok_and(|m| m.is_file()) {
        let bytes = read_regular_confined(
            &root_contents,
            MAX_CONTENTS_JSON_BYTES,
            Some(&canon_root),
            "catalog Contents.json",
        )?;
        atomic_write_bytes(&dst_catalog.join("Contents.json"), &bytes)?;
    }

    let mut staged = Vec::new();
    let mut seen_rel = BTreeSet::new();
    for asset_dir in selected_asset_set_dirs {
        let meta = fs::symlink_metadata(asset_dir)
            .with_context(|| format!("inspecting asset set '{}'", asset_dir.display()))?;
        if meta.file_type().is_symlink() {
            bail!("refusing symlinked asset set '{}'", asset_dir.display());
        }
        let canon_asset = fs::canonicalize(asset_dir)
            .with_context(|| format!("canonicalizing asset set '{}'", asset_dir.display()))?;
        if !canon_asset.is_dir() {
            bail!("asset set '{}' is not a directory", asset_dir.display());
        }
        let rel = canon_asset.strip_prefix(&canon_root).with_context(|| {
            format!(
                "asset set '{}' escapes catalog root '{}'",
                asset_dir.display(),
                catalog_root.display()
            )
        })?;
        if !seen_rel.insert(rel.to_path_buf()) {
            continue;
        }
        let (_, kind) = classify_asset_set_dir(&canon_asset)?;
        let compiled_name = resolve_asset_compiled_name(&canon_root, &canon_asset)?;

        let mut src_cur = canon_root.clone();
        let mut dst_cur = dst_catalog.to_path_buf();
        if let Some(parent_rel) = rel.parent() {
            for comp in parent_rel.components() {
                if let Component::Normal(seg) = comp {
                    src_cur.push(seg);
                    dst_cur.push(seg);
                    fs::create_dir_all(&dst_cur)?;
                    let folder_json = src_cur.join("Contents.json");
                    if fs::symlink_metadata(&folder_json).is_ok_and(|m| m.is_file()) {
                        let bytes = read_regular_confined(
                            &folder_json,
                            MAX_CONTENTS_JSON_BYTES,
                            Some(&canon_root),
                            "folder Contents.json",
                        )?;
                        atomic_write_bytes(&dst_cur.join("Contents.json"), &bytes)?;
                    }
                }
            }
        }

        let dst_asset = confined_join(dst_catalog, rel)?;
        copy_regular_tree_confined(&canon_asset, &dst_asset, &canon_root, 0)?;
        staged.push(StagedAssetSet {
            compiled_name,
            kind,
            staged_dir: dst_asset,
        });
    }
    staged.sort_by(|a, b| a.compiled_name.cmp(&b.compiled_name));
    Ok(staged)
}

/// Pure-Rust default catalog compiler delegating directly to `xcloom-car`.
pub fn compile_subset_with_xcloom_car(
    opts: &xcloom_car::CompileXcassetsOptions,
    subset_catalogs: &[PathBuf],
    out_dir: &Path,
) -> Result<()> {
    fs::create_dir_all(out_dir)?;
    let _compiled = xcloom_car::compile_xcassets_multi(subset_catalogs, out_dir, opts)?;
    Ok(())
}

fn safe_secondary_bundle_slug(source_bundle_id: &str) -> String {
    let mut prefix: String = source_bundle_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    while prefix.contains("..") {
        prefix = prefix.replace("..", "_");
    }
    let trimmed = prefix.trim_matches('.').trim_matches('_');
    let digest = hex::encode(Sha256::digest(source_bundle_id.as_bytes()));
    let short = &digest[..8];
    if trimmed.is_empty() {
        format!("bundle-{short}")
    } else {
        format!("{trimmed}-{short}")
    }
}

fn bundle_rel_prefix(primary_bundle_id: &str, bundle_id: &str) -> String {
    if bundle_id == primary_bundle_id {
        String::new()
    } else {
        format!("bundles/{}", safe_secondary_bundle_slug(bundle_id))
    }
}

fn join_rel(prefix: &str, tail: &str) -> String {
    if prefix.is_empty() {
        tail.to_string()
    } else {
        format!("{prefix}/{tail}")
    }
}

fn write_patch_bundle_info_plist(
    bundle_dir: &Path,
    generation: u64,
    source_bundle_id: &str,
    development_region: &str,
) -> Result<Vec<u8>> {
    let digest = hex::encode(Sha256::digest(
        format!("g{generation}:{source_bundle_id}").as_bytes(),
    ));
    let mut dict = Dictionary::new();
    dict.insert(
        "CFBundleDevelopmentRegion".to_string(),
        PlistValue::String(development_region.to_string()),
    );
    dict.insert(
        "CFBundleIdentifier".to_string(),
        PlistValue::String(format!(
            "dev.xcloom.respatch.g{generation}.{}",
            &digest[..12]
        )),
    );
    dict.insert(
        "CFBundleInfoDictionaryVersion".to_string(),
        PlistValue::String("6.0".to_string()),
    );
    dict.insert(
        "CFBundleName".to_string(),
        PlistValue::String(format!("XCLoomResPatchG{generation}")),
    );
    dict.insert(
        "CFBundlePackageType".to_string(),
        PlistValue::String("BNDL".to_string()),
    );
    dict.insert(
        "CFBundleVersion".to_string(),
        PlistValue::String(generation.to_string()),
    );
    let mut xml = Vec::new();
    PlistValue::Dictionary(dict)
        .to_writer_xml(&mut xml)
        .context("serializing patch bundle Info.plist")?;
    atomic_write_bytes(&bundle_dir.join("Info.plist"), &xml)?;
    Ok(xml)
}

fn hash_and_size_regular_file(path: &Path, confine_root: &Path) -> Result<(String, u64)> {
    let bytes = read_regular_confined(
        path,
        MAX_RESOURCE_PATCH_FILE_BYTES,
        Some(confine_root),
        "staged patch file",
    )?;
    let sha = hex::encode(Sha256::digest(&bytes));
    Ok((sha, bytes.len() as u64))
}

/// Build a complete staged incremental resource-patch directory (`Assets.car`, per-bundle
/// `bundles/<slug>/Assets.car`, `<locale>.lproj/<Table>.(strings|stringsdict)`, generation-stamped
/// `Info.plist`, and validated `manifest.json`) inside a sibling temporary directory and commit it
/// atomically into `out_dir`.
pub fn build_resource_patch_dir<FCar, FXcs>(
    req: &ResourcePatchBuildRequest,
    out_dir: &Path,
    mut compile_catalogs: FCar,
    mut compile_xcstrings: FXcs,
) -> Result<ResourcePatchBuildOutput>
where
    FCar: FnMut(&[PathBuf], &Path) -> Result<()>,
    FXcs: FnMut(&Path, &Path) -> Result<()>,
{
    if req.generation == 0 {
        bail!("resource patch generation must be >= 1");
    }
    validate_baseline_code_uuid(&req.baseline_code_uuid)
        .map_err(|e| anyhow!("invalid baseline_code_uuid: {e}"))?;
    validate_source_bundle_id(&req.primary_bundle_id)
        .map_err(|e| anyhow!("invalid primary_bundle_id: {e}"))?;
    validate_bundle_leaf_component(&req.development_region, ResourcePatchError::InvalidLocale)
        .map_err(|e| anyhow!("invalid development_region: {e}"))?;

    let out_parent = out_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(out_parent)
        .with_context(|| format!("creating patch parent dir '{}'", out_parent.display()))?;

    // Stage ALL outputs inside a sibling TempDir so retries never inherit stale files and
    // mid-build errors automatically roll back without touching `out_dir`.
    let stage_td = tempfile::Builder::new()
        .prefix(".xcloom-respatch-stage-")
        .tempdir_in(out_parent)
        .with_context(|| format!("creating sibling stage dir in '{}'", out_parent.display()))?;
    let stage_root = stage_td.path();

    let mut updated: Vec<ResourcePatchEntry> = Vec::new();
    let mut patch_car_rel_path: Option<String> = None;
    let mut bundle_patch_car_rel_paths: BTreeMap<String, String> = BTreeMap::new();
    let mut lproj_rel_set: BTreeSet<String> = BTreeSet::new();
    let mut info_plist_rel_set: BTreeSet<String> = BTreeSet::new();
    let mut file_sha256: BTreeMap<String, String> = BTreeMap::new();
    let mut file_sizes: BTreeMap<String, u64> = BTreeMap::new();
    let mut touched_bundle_prefixes: BTreeMap<String, String> = BTreeMap::new();

    // 1. Canonicalize `catalog_root` before grouping by `(source_bundle_id, catalog_root)`,
    //    stage ONLY changed sets, and compile one minimal incremental `Assets.car` per bundle.
    let mut assets_by_bundle: BTreeMap<String, BTreeMap<PathBuf, Vec<PathBuf>>> = BTreeMap::new();
    for ch in &req.asset_changes {
        validate_source_bundle_id(&ch.source_bundle_id)
            .map_err(|e| anyhow!("invalid asset source_bundle_id: {e}"))?;
        let canon_cat = fs::canonicalize(&ch.catalog_root).with_context(|| {
            format!(
                "canonicalizing catalog root '{}'",
                ch.catalog_root.display()
            )
        })?;
        assets_by_bundle
            .entry(ch.source_bundle_id.clone())
            .or_default()
            .entry(canon_cat)
            .or_default()
            .push(ch.asset_set_dir.clone());
    }

    let subset_stage_td = TempDir::new().context("creating temp subset catalog workspace")?;
    for (bundle_idx, (bundle_id, catalogs_map)) in assets_by_bundle.iter().enumerate() {
        let mut subset_catalogs = Vec::new();
        let mut staged_sets = Vec::new();
        for (cat_idx, (cat_root, sets)) in catalogs_map.iter().enumerate() {
            let subset_cat = subset_stage_td
                .path()
                .join(format!("b{bundle_idx}-c{cat_idx}.xcassets"));
            let sets_out = stage_minimal_xcassets_subset(cat_root, sets, &subset_cat)?;
            if !sets_out.is_empty() {
                subset_catalogs.push(subset_cat);
                staged_sets.extend(sets_out);
            }
        }
        if subset_catalogs.is_empty() {
            continue;
        }

        let prefix = bundle_rel_prefix(&req.primary_bundle_id, bundle_id);
        let bundle_stage_dir = if prefix.is_empty() {
            stage_root.to_path_buf()
        } else {
            confined_join(stage_root, Path::new(&prefix))?
        };
        fs::create_dir_all(&bundle_stage_dir)?;
        compile_catalogs(&subset_catalogs, &bundle_stage_dir).with_context(|| {
            format!("compiling incremental patch Assets.car for bundle '{bundle_id}'")
        })?;

        let car_path = bundle_stage_dir.join("Assets.car");
        if !fs::symlink_metadata(&car_path).is_ok_and(|m| m.is_file()) {
            bail!(
                "catalog compiler completed for bundle '{bundle_id}' without emitting {}",
                car_path.display()
            );
        }
        let car_rel = join_rel(&prefix, "Assets.car");
        validate_safe_rel_path(&car_rel).map_err(|e| anyhow!("{e}"))?;
        let (sha, size) = hash_and_size_regular_file(&car_path, stage_root)?;
        file_sha256.insert(car_rel.clone(), sha);
        file_sizes.insert(car_rel.clone(), size);
        if bundle_id == &req.primary_bundle_id {
            patch_car_rel_path = Some(car_rel.clone());
        } else {
            bundle_patch_car_rel_paths.insert(bundle_id.clone(), car_rel.clone());
        }
        touched_bundle_prefixes.insert(bundle_id.clone(), prefix);

        for s in staged_sets {
            updated.push(ResourcePatchEntry {
                source_bundle_id: bundle_id.clone(),
                compiled_name: s.compiled_name,
                kind: s.kind,
                artifact_rel_path: car_rel.clone(),
            });
        }
    }

    // 2. Stage changed `.lproj/<Table>.(strings|stringsdict)` files.
    for ch in &req.lproj_changes {
        validate_source_bundle_id(&ch.source_bundle_id)
            .map_err(|e| anyhow!("invalid lproj source_bundle_id: {e}"))?;
        validate_bundle_leaf_component(&ch.locale, ResourcePatchError::InvalidLocale)
            .map_err(|e| anyhow!("{e}"))?;
        validate_bundle_leaf_component(&ch.table, ResourcePatchError::InvalidTable)
            .map_err(|e| anyhow!("{e}"))?;

        let ext = ch
            .file_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        let format = match ext.as_str() {
            "strings" => LocalizedTableFormat::Strings,
            "stringsdict" => LocalizedTableFormat::Stringsdict,
            _ => bail!(
                "lproj resource '{}' must end with .strings or .stringsdict",
                ch.file_path.display()
            ),
        };
        let bytes = read_regular_confined(
            &ch.file_path,
            MAX_RESOURCE_PATCH_FILE_BYTES,
            None,
            "lproj file",
        )?;

        let prefix = bundle_rel_prefix(&req.primary_bundle_id, &ch.source_bundle_id);
        let rel = join_rel(
            &prefix,
            &format!("{}.lproj/{}.{}", ch.locale, ch.table, format.extension()),
        );
        validate_safe_rel_path(&rel).map_err(|e| anyhow!("{e}"))?;
        let dst = confined_join(stage_root, Path::new(&rel))?;
        atomic_write_bytes(&dst, &bytes)?;

        let sha = hex::encode(Sha256::digest(&bytes));
        file_sha256.insert(rel.clone(), sha);
        file_sizes.insert(rel.clone(), bytes.len() as u64);
        lproj_rel_set.insert(rel.clone());
        touched_bundle_prefixes.insert(ch.source_bundle_id.clone(), prefix);

        if ch.updated_keys.is_empty() {
            updated.push(ResourcePatchEntry {
                source_bundle_id: ch.source_bundle_id.clone(),
                compiled_name: ch.table.clone(),
                kind: ResourceEntryKind::LocalizedStrings {
                    locale: ch.locale.clone(),
                    table: ch.table.clone(),
                    format,
                    scope: LocalizedPatchScope::Table,
                },
                artifact_rel_path: rel.clone(),
            });
        } else {
            for key in &ch.updated_keys {
                validate_localized_key(key).map_err(|e| anyhow!("{e}"))?;
                updated.push(ResourcePatchEntry {
                    source_bundle_id: ch.source_bundle_id.clone(),
                    compiled_name: key.clone(),
                    kind: ResourceEntryKind::LocalizedStrings {
                        locale: ch.locale.clone(),
                        table: ch.table.clone(),
                        format,
                        scope: LocalizedPatchScope::Key,
                    },
                    artifact_rel_path: rel.clone(),
                });
            }
        }
    }

    // 3. Compile changed `.xcstrings` String Catalogs via the injected compiler callback and stage
    //    emitted `<locale>.lproj/<Table>.(strings|stringsdict)` outputs.
    for (idx, ch) in req.xcstrings_changes.iter().enumerate() {
        validate_source_bundle_id(&ch.source_bundle_id)
            .map_err(|e| anyhow!("invalid xcstrings source_bundle_id: {e}"))?;
        let compile_stage = subset_stage_td.path().join(format!("xcs-{idx}"));
        fs::create_dir_all(&compile_stage)?;
        compile_xcstrings(&ch.xcstrings_path, &compile_stage).with_context(|| {
            format!(
                "compiling String Catalog '{}' for incremental resource patch",
                ch.xcstrings_path.display()
            )
        })?;

        let prefix = bundle_rel_prefix(&req.primary_bundle_id, &ch.source_bundle_id);
        let mut lproj_dirs: Vec<PathBuf> = fs::read_dir(&compile_stage)?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .map(|e| e.path())
            .filter(|p| {
                fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".lproj"))
            })
            .collect();
        lproj_dirs.sort();

        for lproj_dir in lproj_dirs {
            let lproj_name = lproj_dir
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| anyhow!("invalid lproj directory '{}'", lproj_dir.display()))?;
            let locale = &lproj_name[..lproj_name.len() - ".lproj".len()];
            validate_bundle_leaf_component(locale, ResourcePatchError::InvalidLocale)
                .map_err(|e| anyhow!("{e}"))?;

            let mut files: Vec<PathBuf> = fs::read_dir(&lproj_dir)?
                .collect::<std::io::Result<Vec<_>>>()?
                .into_iter()
                .map(|e| e.path())
                .filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
                .collect();
            files.sort();

            for src_file in files {
                let leaf = src_file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| anyhow!("invalid compiled lproj file"))?;
                let lower = leaf.to_ascii_lowercase();
                let (table, format) = if lower.ends_with(".strings") {
                    (
                        &leaf[..leaf.len() - ".strings".len()],
                        LocalizedTableFormat::Strings,
                    )
                } else if lower.ends_with(".stringsdict") {
                    (
                        &leaf[..leaf.len() - ".stringsdict".len()],
                        LocalizedTableFormat::Stringsdict,
                    )
                } else {
                    continue;
                };
                validate_bundle_leaf_component(table, ResourcePatchError::InvalidTable)
                    .map_err(|e| anyhow!("{e}"))?;

                let bytes = read_regular_confined(
                    &src_file,
                    MAX_RESOURCE_PATCH_FILE_BYTES,
                    Some(&compile_stage),
                    "compiled xcstrings lproj file",
                )?;
                let rel = join_rel(&prefix, &format!("{locale}.lproj/{leaf}"));
                validate_safe_rel_path(&rel).map_err(|e| anyhow!("{e}"))?;
                let dst = confined_join(stage_root, Path::new(&rel))?;
                atomic_write_bytes(&dst, &bytes)?;

                let sha = hex::encode(Sha256::digest(&bytes));
                file_sha256.insert(rel.clone(), sha);
                file_sizes.insert(rel.clone(), bytes.len() as u64);
                lproj_rel_set.insert(rel.clone());
                touched_bundle_prefixes.insert(ch.source_bundle_id.clone(), prefix.clone());

                if ch.updated_keys.is_empty() {
                    updated.push(ResourcePatchEntry {
                        source_bundle_id: ch.source_bundle_id.clone(),
                        compiled_name: table.to_string(),
                        kind: ResourceEntryKind::LocalizedStrings {
                            locale: locale.to_string(),
                            table: table.to_string(),
                            format,
                            scope: LocalizedPatchScope::Table,
                        },
                        artifact_rel_path: rel.clone(),
                    });
                } else {
                    for key in &ch.updated_keys {
                        validate_localized_key(key).map_err(|e| anyhow!("{e}"))?;
                        updated.push(ResourcePatchEntry {
                            source_bundle_id: ch.source_bundle_id.clone(),
                            compiled_name: key.clone(),
                            kind: ResourceEntryKind::LocalizedStrings {
                                locale: locale.to_string(),
                                table: table.to_string(),
                                format,
                                scope: LocalizedPatchScope::Key,
                            },
                            artifact_rel_path: rel.clone(),
                        });
                    }
                }
            }
        }
    }

    // 4. Write generation-stamped `Info.plist` for every staged bundle directory and record its
    //    digest in `bundle_info_plist_rel_paths` + `file_sha256` / `file_sizes`.
    for (bundle_id, prefix) in &touched_bundle_prefixes {
        let bundle_stage_dir = if prefix.is_empty() {
            stage_root.to_path_buf()
        } else {
            confined_join(stage_root, Path::new(prefix))?
        };
        let plist_bytes = write_patch_bundle_info_plist(
            &bundle_stage_dir,
            req.generation,
            bundle_id,
            &req.development_region,
        )?;
        let plist_rel = join_rel(prefix, "Info.plist");
        validate_safe_rel_path(&plist_rel).map_err(|e| anyhow!("{e}"))?;
        let sha = hex::encode(Sha256::digest(&plist_bytes));
        file_sha256.insert(plist_rel.clone(), sha);
        file_sizes.insert(plist_rel.clone(), plist_bytes.len() as u64);
        info_plist_rel_set.insert(plist_rel);
    }

    // Deduplicate identical `(source_bundle_id, compiled_name, kind)` entries; `.strings` and
    // `.stringsdict` carry distinct `LocalizedTableFormat` values so neither can shadow the other.
    let mut seen_updated = BTreeSet::new();
    let mut deduped_updated = Vec::with_capacity(updated.len());
    for entry in updated {
        let key = (
            entry.source_bundle_id.clone(),
            entry.compiled_name.clone(),
            entry.kind.clone(),
        );
        if seen_updated.insert(key) {
            deduped_updated.push(entry);
        }
    }

    let mut seen_deleted = BTreeSet::new();
    let mut deduped_deleted = Vec::with_capacity(req.deleted.len());
    for tomb in &req.deleted {
        let key = (
            tomb.source_bundle_id.clone(),
            tomb.compiled_name.clone(),
            tomb.kind.clone(),
        );
        if seen_deleted.insert(key) {
            deduped_deleted.push(tomb.clone());
        }
    }

    if deduped_updated.is_empty() && deduped_deleted.is_empty() {
        bail!("resource patch contains zero updated entries and zero deleted tombstones");
    }

    let manifest = ResourcePatchManifest {
        schema_version: RESOURCE_PATCH_SCHEMA_VERSION,
        generation: req.generation,
        baseline_code_uuid: req.baseline_code_uuid.clone(),
        updated: deduped_updated,
        deleted: deduped_deleted,
        patch_car_rel_path,
        bundle_patch_car_rel_paths,
        lproj_rel_paths: lproj_rel_set.into_iter().collect(),
        bundle_info_plist_rel_paths: info_plist_rel_set.into_iter().collect(),
        file_sha256,
        file_sizes,
    };

    let manifest_bytes = manifest
        .to_canonical_json_bytes()
        .map_err(|e| anyhow!("validating staged resource patch manifest failed: {e}"))?;
    atomic_write_bytes(&stage_root.join("manifest.json"), &manifest_bytes)?;

    // Commit staged directory atomically into `out_dir`.
    let stage_path = stage_td.keep();
    if let Err(err) = replace_dir_with_staged(&stage_path, out_dir) {
        if stage_path.exists() {
            let _cleanup_res = fs::remove_dir_all(&stage_path);
        }
        return Err(err.context(format!(
            "atomically committing staged resource patch into '{}'",
            out_dir.display()
        )));
    }

    Ok(ResourcePatchBuildOutput {
        patch_dir: out_dir.to_path_buf(),
        manifest_path: out_dir.join("manifest.json"),
        manifest,
    })
}

/// Read `manifest.json` with strict bounds, validate its schema, and verify every referenced
/// payload file on disk inside `patch_dir` matches its recorded SHA-256 digest and byte size.
pub fn read_and_verify_resource_patch_dir(patch_dir: &Path) -> Result<ResourcePatchManifest> {
    let manifest_path = patch_dir.join("manifest.json");
    let raw = read_regular_confined(
        &manifest_path,
        MAX_RESOURCE_PATCH_MANIFEST_BYTES as u64,
        Some(patch_dir),
        "resource patch manifest",
    )?;
    let manifest = ResourcePatchManifest::parse_and_validate_json(&raw).map_err(|e| {
        anyhow!(
            "invalid manifest.json at '{}': {e}",
            manifest_path.display()
        )
    })?;

    for (rel, expected_sha) in &manifest.file_sha256 {
        let full = confined_join(patch_dir, Path::new(rel))?;
        let (actual_sha, actual_size) = hash_and_size_regular_file(&full, patch_dir)?;
        let expected_size = manifest
            .file_sizes
            .get(rel)
            .copied()
            .ok_or_else(|| anyhow!("missing file_sizes entry for '{rel}'"))?;
        if actual_size != expected_size {
            bail!(
                "resource patch file '{rel}' size mismatch: expected {expected_size} B, got {actual_size} B"
            );
        }
        if &actual_sha != expected_sha {
            bail!(
                "resource patch file '{rel}' sha256 mismatch: expected {expected_sha}, got {actual_sha}"
            );
        }
    }

    Ok(manifest)
}

/// 8-byte magic prefix for a single-generation incremental resource-patch wire bundle (`XCLRP1`).
pub use xcloom_core::edge_tunnel::RESOURCE_PATCH_BUNDLE_MAGIC;

/// Maximum serialized byte size of a single-generation `XCLRP1` wire bundle (`128 MiB`).
pub const MAX_RESOURCE_PATCH_BUNDLE_BYTES: usize = 128 * 1024 * 1024;

/// Returns `true` when `bytes` starts with [`RESOURCE_PATCH_BUNDLE_MAGIC`].
pub fn looks_like_resource_patch_bundle(bytes: &[u8]) -> bool {
    xcloom_core::edge_tunnel::is_resource_patch_bytes(bytes)
}

/// Serialize a verified staged resource-patch directory (`manifest.json` + every file in
/// `manifest.file_sha256`) into a deterministic `XCLRP1` wire bundle.
pub fn encode_resource_patch_bundle(patch_dir: &Path) -> Result<Vec<u8>> {
    let manifest = read_and_verify_resource_patch_dir(patch_dir)?;
    let manifest_bytes = read_regular_confined(
        &patch_dir.join("manifest.json"),
        MAX_RESOURCE_PATCH_MANIFEST_BYTES as u64,
        Some(patch_dir),
        "resource patch manifest",
    )?;
    // Re-validate exact bytes read so TOCTOU changes fail closed.
    let verified = ResourcePatchManifest::parse_and_validate_json(&manifest_bytes)
        .map_err(|e| anyhow!("invalid manifest.json while encoding bundle: {e}"))?;
    if verified != manifest {
        bail!("resource patch manifest changed on disk while encoding bundle");
    }

    let entry_count = 1usize
        .checked_add(verified.file_sha256.len())
        .ok_or_else(|| anyhow!("resource patch entry count overflow"))?;
    let entry_count_u32 = u32::try_from(entry_count)
        .map_err(|_| anyhow!("resource patch entry count exceeds u32"))?;

    let mut out = Vec::with_capacity(
        RESOURCE_PATCH_BUNDLE_MAGIC.len() + 4 + 12 + "manifest.json".len() + manifest_bytes.len(),
    );
    out.extend_from_slice(RESOURCE_PATCH_BUNDLE_MAGIC);
    out.extend_from_slice(&entry_count_u32.to_be_bytes());

    let push_entry = |buf: &mut Vec<u8>, rel: &str, data: &[u8]| -> Result<()> {
        let rel_len = u32::try_from(rel.len())
            .map_err(|_| anyhow!("relative path '{rel}' length exceeds u32"))?;
        let data_len =
            u64::try_from(data.len()).map_err(|_| anyhow!("entry '{rel}' length exceeds u64"))?;
        let next_len = buf
            .len()
            .checked_add(4)
            .and_then(|n| n.checked_add(rel.len()))
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(data.len()))
            .ok_or_else(|| anyhow!("resource patch bundle size overflow"))?;
        if next_len > MAX_RESOURCE_PATCH_BUNDLE_BYTES {
            bail!(
                "resource patch bundle size {next_len} B exceeds cap {MAX_RESOURCE_PATCH_BUNDLE_BYTES} B"
            );
        }
        buf.extend_from_slice(&rel_len.to_be_bytes());
        buf.extend_from_slice(rel.as_bytes());
        buf.extend_from_slice(&data_len.to_be_bytes());
        buf.extend_from_slice(data);
        Ok(())
    };

    push_entry(&mut out, "manifest.json", &manifest_bytes)?;
    for (rel, expected_sha) in &verified.file_sha256 {
        let full = confined_join(patch_dir, Path::new(rel))?;
        let data = read_regular_confined(
            &full,
            MAX_RESOURCE_PATCH_FILE_BYTES,
            Some(patch_dir),
            "staged patch file",
        )?;
        let expected_size = verified
            .file_sizes
            .get(rel)
            .copied()
            .ok_or_else(|| anyhow!("missing file_sizes entry for '{rel}'"))?;
        if data.len() as u64 != expected_size {
            bail!(
                "resource patch file '{rel}' size changed on disk: expected {expected_size} B, got {} B",
                data.len()
            );
        }
        let actual_sha = hex::encode(Sha256::digest(&data));
        if &actual_sha != expected_sha {
            bail!(
                "resource patch file '{rel}' sha256 changed on disk: expected {expected_sha}, got {actual_sha}"
            );
        }
        push_entry(&mut out, rel, &data)?;
    }
    Ok(out)
}

/// Strictly decode an `XCLRP1` wire bundle, verify `manifest.json` and every payload file's
/// size and SHA-256 digest, and atomically materialize the verified patch directory into `out_dir`.
pub fn decode_and_verify_resource_patch_bundle(
    bytes: &[u8],
    out_dir: &Path,
) -> Result<ResourcePatchManifest> {
    use crate::resource_patch::types::{MAX_REL_PATH_BYTES, MAX_RESOURCE_PATCH_FILES};

    if bytes.len() > MAX_RESOURCE_PATCH_BUNDLE_BYTES {
        bail!(
            "resource patch bundle size {} B exceeds cap {MAX_RESOURCE_PATCH_BUNDLE_BYTES} B",
            bytes.len()
        );
    }
    if bytes.len() < RESOURCE_PATCH_BUNDLE_MAGIC.len() + 4 {
        bail!("resource patch bundle truncated ({} bytes)", bytes.len());
    }
    if !looks_like_resource_patch_bundle(bytes) {
        bail!("resource patch bundle has invalid magic header (expected XCLRP1)");
    }

    let mut cursor = RESOURCE_PATCH_BUNDLE_MAGIC.len();
    let entry_count = u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
    cursor += 4;
    let max_entries = MAX_RESOURCE_PATCH_FILES + 1;
    if entry_count == 0 || entry_count > max_entries {
        bail!(
            "resource patch bundle entry count {entry_count} outside valid range 1..={max_entries}"
        );
    }

    let mut raw_entries: Vec<(String, &[u8])> = Vec::with_capacity(entry_count);
    let mut folded_paths: BTreeSet<String> = BTreeSet::new();
    for idx in 0..entry_count {
        if cursor + 4 > bytes.len() {
            bail!("truncated path length at resource patch entry {idx}");
        }
        let path_len = u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        if path_len == 0 || path_len > MAX_REL_PATH_BYTES {
            bail!("invalid path length {path_len} at resource patch entry {idx}");
        }
        if cursor + path_len > bytes.len() {
            bail!("truncated path bytes at resource patch entry {idx}");
        }
        let rel = std::str::from_utf8(&bytes[cursor..cursor + path_len])
            .with_context(|| format!("non-UTF-8 path at resource patch entry {idx}"))?
            .to_string();
        cursor += path_len;
        validate_safe_rel_path(&rel).map_err(|e| anyhow!("{e}"))?;
        if !folded_paths.insert(rel.to_ascii_lowercase()) {
            bail!("duplicate or case-folded path collision in resource patch bundle: '{rel}'");
        }

        if cursor + 8 > bytes.len() {
            bail!("truncated payload length at resource patch entry '{rel}'");
        }
        let data_len_u64 = u64::from_be_bytes(bytes[cursor..cursor + 8].try_into().unwrap());
        cursor += 8;
        let cap = if idx == 0 {
            MAX_RESOURCE_PATCH_MANIFEST_BYTES as u64
        } else {
            MAX_RESOURCE_PATCH_FILE_BYTES
        };
        if data_len_u64 > cap {
            bail!("resource patch entry '{rel}' length {data_len_u64} B exceeds cap {cap} B");
        }
        let data_len = usize::try_from(data_len_u64)
            .map_err(|_| anyhow!("entry '{rel}' length exceeds usize"))?;
        if cursor
            .checked_add(data_len)
            .is_none_or(|end| end > bytes.len())
        {
            bail!("truncated payload bytes for resource patch entry '{rel}'");
        }
        let data = &bytes[cursor..cursor + data_len];
        cursor += data_len;
        raw_entries.push((rel, data));
    }

    if cursor != bytes.len() {
        bail!(
            "resource patch bundle contains {} trailing byte(s)",
            bytes.len() - cursor
        );
    }
    if raw_entries[0].0 != "manifest.json" {
        bail!(
            "resource patch bundle entry 0 must be 'manifest.json', got '{}'",
            raw_entries[0].0
        );
    }

    let manifest = ResourcePatchManifest::parse_and_validate_json(raw_entries[0].1)
        .map_err(|e| anyhow!("invalid manifest.json inside resource patch bundle: {e}"))?;
    if raw_entries.len() - 1 != manifest.file_sha256.len() {
        bail!(
            "resource patch bundle file count {} does not match manifest file_sha256 count {}",
            raw_entries.len() - 1,
            manifest.file_sha256.len()
        );
    }

    let out_parent = out_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(out_parent)
        .with_context(|| format!("creating unpack parent dir '{}'", out_parent.display()))?;
    let stage_td = tempfile::Builder::new()
        .prefix(".xcloom-respatch-unpack-")
        .tempdir_in(out_parent)
        .with_context(|| format!("creating unpack stage dir in '{}'", out_parent.display()))?;
    let stage_root = stage_td.path();

    atomic_write_bytes(&stage_root.join("manifest.json"), raw_entries[0].1)?;
    for (rel, data) in &raw_entries[1..] {
        let expected_sha = manifest
            .file_sha256
            .get(rel)
            .ok_or_else(|| anyhow!("unreferenced file '{rel}' in resource patch bundle"))?;
        let expected_size = manifest
            .file_sizes
            .get(rel)
            .copied()
            .ok_or_else(|| anyhow!("missing file_sizes entry for '{rel}'"))?;
        if data.len() as u64 != expected_size {
            bail!(
                "resource patch bundle entry '{rel}' size mismatch: expected {expected_size} B, got {} B",
                data.len()
            );
        }
        let actual_sha = hex::encode(Sha256::digest(data));
        if &actual_sha != expected_sha {
            bail!(
                "resource patch bundle entry '{rel}' sha256 mismatch: expected {expected_sha}, got {actual_sha}"
            );
        }
        let dst = confined_join(stage_root, Path::new(rel))?;
        atomic_write_bytes(&dst, data)?;
    }

    let stage_path = stage_td.keep();
    if let Err(err) = replace_dir_with_staged(&stage_path, out_dir) {
        if stage_path.exists() {
            let _cleanup = fs::remove_dir_all(&stage_path);
        }
        return Err(err.context(format!(
            "atomically committing unpacked resource patch into '{}'",
            out_dir.display()
        )));
    }

    Ok(manifest)
}

/// Extract the canonical sorted list of baseline locales already shipped inside an `.app`,
/// `.framework`, or `.bundle` directory (combining `<locale>.lproj` subdirectories with
/// `CFBundleLocalizations` and `CFBundleDevelopmentRegion` from `Info.plist`).
pub fn extract_bundle_baseline_locales(bundle_dir: &Path) -> Result<Vec<String>> {
    const MAX_INFO_PLIST_BYTES: u64 = 1024 * 1024;

    if !fs::symlink_metadata(bundle_dir).is_ok_and(|m| m.is_dir()) {
        bail!(
            "baseline bundle '{}' does not exist or is not a directory",
            bundle_dir.display()
        );
    }

    let mut locales = BTreeSet::new();
    let mut scan_roots = vec![bundle_dir.to_path_buf()];
    let macos_res = bundle_dir.join("Contents").join("Resources");
    if fs::symlink_metadata(&macos_res).is_ok_and(|m| m.is_dir()) {
        scan_roots.push(macos_res);
    }

    for root in scan_roots {
        for entry in fs::read_dir(&root)
            .with_context(|| format!("scanning baseline bundle locales in '{}'", root.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.len() > ".lproj".len() && name.to_ascii_lowercase().ends_with(".lproj") {
                let stem = &name[..name.len() - ".lproj".len()];
                if !stem.is_empty() && !stem.eq_ignore_ascii_case("Base") {
                    locales.insert(stem.to_string());
                }
            }
        }
    }

    let plist_candidates = [
        bundle_dir.join("Info.plist"),
        bundle_dir.join("Contents").join("Info.plist"),
    ];
    for plist_path in plist_candidates {
        if !fs::symlink_metadata(&plist_path).is_ok_and(|m| m.is_file()) {
            continue;
        }
        let raw = read_regular_confined(
            &plist_path,
            MAX_INFO_PLIST_BYTES,
            Some(bundle_dir),
            "baseline Info.plist",
        )?;
        let val = PlistValue::from_reader(std::io::Cursor::new(&raw)).with_context(|| {
            format!(
                "parsing baseline Info.plist '{}' for locales",
                plist_path.display()
            )
        })?;
        if let Some(dict) = val.as_dictionary() {
            if let Some(dev) = dict
                .get("CFBundleDevelopmentRegion")
                .and_then(|v| v.as_string())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                locales.insert(dev.to_string());
            }
            if let Some(arr) = dict.get("CFBundleLocalizations").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(loc) = item.as_string().map(str::trim).filter(|s| !s.is_empty()) {
                        locales.insert(loc.to_string());
                    }
                }
            }
        }
        break;
    }

    Ok(locales.into_iter().collect())
}
