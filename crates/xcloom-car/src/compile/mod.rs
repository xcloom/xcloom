mod appicon;
mod archive;
mod bitmap;
mod colorset;
mod dataset;
mod imageset;
mod jpeg;
mod rendition;
mod symbolset;

pub use archive::resolve_car_storage_version;
pub use bitmap::downsample_rgba_bilinear;
pub use rendition::{
    KEYFORMAT_ATTRS, KEYFORMAT_MACOS_ATTRS, KEYFORMAT_MACOS_ORDER, KEYFORMAT_ORDER,
    KEYFORMAT_SIZE_CLASS_ATTRS, KEYFORMAT_VECTOR_GLYPH_ATTRS,
    KEYFORMAT_VECTOR_GLYPH_SIZE_CLASS_ATTRS,
};

use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value as PlistValue};
use rayon::prelude::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use appicon::compile_appiconset;
use archive::assemble_car_archive;
use colorset::compile_colorset;
use dataset::compile_dataset;
use imageset::compile_imageset;
use rendition::{
    active_key_attrs, BuiltRendition, Facet, DEPLOYMENT_TARGET_GLYPHS, PART_COLOR, PART_ICON_IMAGE,
    PART_REGULAR,
};
use symbolset::compile_symbolset;

#[derive(Debug, Clone)]
pub struct CompileXcassetsOptions {
    /// Target platform (`"ios"` / `"iphoneos"` / `"iphonesimulator"` / `"macosx"` / `"macos"` / `"watchos"` / `"tvos"`).
    pub platform: String,
    /// Minimum deployment OS version string, e.g. `"17.0"` or `"14.0"`.
    pub minimum_deployment_target: String,
    /// Optional explicit primary `AppIcon` set name (auto-detected if `None`). Compiling fails
    /// when no catalog contains an app icon set with this name, as `actool --app-icon` does.
    pub app_icon_name: Option<String>,
}

impl Default for CompileXcassetsOptions {
    fn default() -> Self {
        Self {
            platform: "ios".to_string(),
            minimum_deployment_target: "17.0".to_string(),
            app_icon_name: None,
        }
    }
}

impl CompileXcassetsOptions {
    pub fn ios(min_version: impl Into<String>) -> Self {
        Self {
            platform: "ios".to_string(),
            minimum_deployment_target: min_version.into(),
            app_icon_name: None,
        }
    }

    pub fn macos(min_version: impl Into<String>) -> Self {
        Self {
            platform: "macosx".to_string(),
            minimum_deployment_target: min_version.into(),
            app_icon_name: None,
        }
    }

    fn canonical_platform(&self) -> &'static str {
        let lower = self.platform.trim().to_ascii_lowercase();
        if lower.contains("mac") {
            "macosx"
        } else if lower.contains("watch") {
            "watchos"
        } else if lower.contains("tv") {
            "tvos"
        } else if lower.contains("xr") || lower.contains("vision") {
            "xros"
        } else {
            "ios"
        }
    }
}

/// Error code for asset catalogs containing entries the pure-Rust compiler cannot reproduce.
pub const UNSUPPORTED_ASSET_CODE: &str = "XCLOOM-CAR-UNSUPPORTED";

/// Structured error returned when strict compilation rejects an asset catalog containing
/// unsupported entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedAssetCatalogError {
    pub code: &'static str,
    pub entries: Vec<String>,
}

impl UnsupportedAssetCatalogError {
    pub fn new(entries: Vec<String>) -> Self {
        Self {
            code: UNSUPPORTED_ASSET_CODE,
            entries,
        }
    }
}

impl std::fmt::Display for UnsupportedAssetCatalogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {} asset catalog entr{} cannot be compiled faithfully by XCLoom's Assets.car compiler (actool would produce a different result):\n  - {}\nConvert them to supported forms (PNG/JPEG images, colors, data, SF Symbol .symbolset), compile the catalog with actool on macOS, or pass `xcloom car compile --allow-unsupported` to build without them.",
            self.code,
            self.entries.len(),
            if self.entries.len() == 1 { "y" } else { "ies" },
            self.entries.join("\n  - ")
        )
    }
}

impl std::error::Error for UnsupportedAssetCatalogError {}

/// Returns `true` if `err` (or any source in its chain) represents an unsupported asset catalog
/// feature rejection (`XCLOOM-CAR-UNSUPPORTED`).
pub fn is_unsupported_car_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<UnsupportedAssetCatalogError>()
            .is_some()
            || cause.to_string().contains(UNSUPPORTED_ASSET_CODE)
    })
}

/// Returns the structured error code (`Some("XCLOOM-CAR-UNSUPPORTED")`) if `err` is an
/// unsupported asset catalog rejection, or `None` for other I/O / parse errors.
pub fn car_error_code(err: &anyhow::Error) -> Option<&'static str> {
    if is_unsupported_car_error(err) {
        Some(UNSUPPORTED_ASSET_CODE)
    } else {
        None
    }
}

fn dedup_preserve_order(items: &mut Vec<String>) {
    let mut seen = HashSet::with_capacity(items.len());
    items.retain(|item| seen.insert(item.clone()));
}

#[derive(Debug, Clone)]
pub struct CompiledAssetCatalog {
    /// Output `Assets.car` path inside `output_dir`.
    pub car_path: PathBuf,
    /// Raw compiled `Assets.car` bytes.
    pub car_bytes: Vec<u8>,
    /// Loose files written alongside `Assets.car` (e.g. `AppIcon60x60@2x.png`).
    pub generated_files: Vec<PathBuf>,
    /// Partial `Info.plist` keys (`CFBundleIcons`, `CFBundleIcons~ipad`, `CFBundleIconName`) for merging into the app's `Info.plist`.
    pub partial_info_plist: Dictionary,
    /// Total compiled rendition count inside `Assets.car`.
    pub rendition_count: usize,
    /// Logical facet names registered in `FACETKEYS`.
    pub facet_names: Vec<String>,
    /// Entries that could not be reproduced faithfully (only non-empty when compiled with
    /// `allow_unsupported = true`; each line says whether the entry was left out or emitted
    /// best-effort).
    pub unsupported_assets: Vec<String>,
}

/// Merge `partial_info_plist` keys generated by [`compile_xcassets`] into an app's `Info.plist`
/// dictionary, recursively merging nested dictionaries (such as `CFBundleIcons` /
/// `CFBundleAlternateIcons`) so primary and alternate icon entries combine cleanly.
pub fn merge_partial_info_plist(target: &mut Dictionary, partial: &Dictionary) {
    for (k, v) in partial {
        match (target.get_mut(k), v) {
            (Some(PlistValue::Dictionary(dst_dict)), PlistValue::Dictionary(src_dict)) => {
                merge_partial_info_plist(dst_dict, src_dict);
            }
            _ => {
                target.insert(k.clone(), v.clone());
            }
        }
    }
}

/// Compile a single `.xcassets` directory into `output_dir/Assets.car` + loose `AppIcon*.png` + `partial_info_plist`.
pub fn compile_xcassets(
    catalog_dir: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    opts: &CompileXcassetsOptions,
) -> Result<CompiledAssetCatalog> {
    compile_xcassets_multi(&[catalog_dir.as_ref().to_path_buf()], output_dir, opts)
}

/// Compile one or more `.xcassets` directories into a unified `output_dir/Assets.car` + `AppIcon*.png` + `partial_info_plist`.
///
/// Strict: fails with [`UNSUPPORTED_ASSET_CODE`] listing every entry that cannot be reproduced
/// (vector features outside the rendered subset, vector images for platforms other than iOS and
/// macOS, language-direction / memory / subtype variants, unknown idioms, launch images, sprite
/// atlases, ...). Use [`compile_xcassets_multi_with_policy`] to build anyway.
pub fn compile_xcassets_multi(
    catalog_dirs: &[PathBuf],
    output_dir: impl AsRef<Path>,
    opts: &CompileXcassetsOptions,
) -> Result<CompiledAssetCatalog> {
    compile_xcassets_multi_with_policy(catalog_dirs, output_dir, opts, false)
}

/// Like [`compile_xcassets_multi`]; with `allow_unsupported = true` unsupported entries are left
/// out (or emitted best-effort where an encoding exists) and listed in
/// [`CompiledAssetCatalog::unsupported_assets`] instead of failing.
pub fn compile_xcassets_multi_with_policy(
    catalog_dirs: &[PathBuf],
    output_dir: impl AsRef<Path>,
    opts: &CompileXcassetsOptions,
    allow_unsupported: bool,
) -> Result<CompiledAssetCatalog> {
    compile_xcassets_multi_with_alternate_icons(
        catalog_dirs,
        output_dir,
        opts,
        allow_unsupported,
        false,
        &[],
    )
}

/// Icon selection policy for [`compile_xcassets_multi_with_icon_policy`].
#[derive(Debug, Clone, Copy)]
pub struct AppIconCompilePolicy<'a> {
    pub include_all_app_icons: bool,
    pub alternate_app_icon_names: &'a [String],
    /// When `false` (matching `xcrun actool` without `--app-icon`), omit primary app-icon PNGs
    /// when `CompileXcassetsOptions::app_icon_name` is `None`.
    pub auto_detect_primary_icon: bool,
}

/// Like [`compile_xcassets_multi_with_policy`], additionally compiling alternate `.appiconset` sets
/// (`include_all_app_icons` matching `actool --include-all-app-icons`, and/or explicit
/// `alternate_app_icon_names` matching `actool --alternate-app-icon <name>`) and emitting
/// `CFBundleAlternateIcons` under `CFBundleIcons` / `CFBundleIcons~ipad`.
pub fn compile_xcassets_multi_with_alternate_icons(
    catalog_dirs: &[PathBuf],
    output_dir: impl AsRef<Path>,
    opts: &CompileXcassetsOptions,
    allow_unsupported: bool,
    include_all_app_icons: bool,
    alternate_app_icon_names: &[String],
) -> Result<CompiledAssetCatalog> {
    compile_xcassets_multi_with_icon_policy(
        catalog_dirs,
        output_dir,
        opts,
        allow_unsupported,
        AppIconCompilePolicy {
            include_all_app_icons,
            alternate_app_icon_names,
            auto_detect_primary_icon: true,
        },
    )
}

/// Like [`compile_xcassets_multi_with_alternate_icons`], with explicit control over whether a
/// missing `app_icon_name` auto-detects `AppIcon.appiconset` or matches `actool` (omitting loose
/// `AppIcon*.png` when `--app-icon` is not passed, such as in SwiftPM resource bundles).
pub fn compile_xcassets_multi_with_icon_policy(
    catalog_dirs: &[PathBuf],
    output_dir: impl AsRef<Path>,
    opts: &CompileXcassetsOptions,
    allow_unsupported: bool,
    icon_policy: AppIconCompilePolicy<'_>,
) -> Result<CompiledAssetCatalog> {
    let AppIconCompilePolicy {
        include_all_app_icons,
        alternate_app_icon_names,
        auto_detect_primary_icon,
    } = icon_policy;
    if catalog_dirs.is_empty() {
        bail!("compile_xcassets_multi requires at least one .xcassets directory");
    }
    let out_dir = output_dir.as_ref();
    fs::create_dir_all(out_dir)
        .with_context(|| format!("creating output directory {}", out_dir.display()))?;

    let mut discovered = Vec::new();
    let mut unsupported: Vec<String> = Vec::new();
    for root in catalog_dirs {
        let root_meta = fs::symlink_metadata(root)
            .with_context(|| format!("inspecting asset catalog directory {}", root.display()))?;
        if root_meta.file_type().is_symlink() {
            bail!(
                "refusing to compile symlinked .xcassets root directory: {}",
                root.display()
            );
        }
        if !root_meta.is_dir() {
            bail!("asset catalog directory does not exist: {}", root.display());
        }
        walk_xcassets_dir(root, "", &mut discovered, &mut unsupported)?;
    }
    discovered.sort_by(|a, b| a.logical_name.cmp(&b.logical_name).then(a.dir.cmp(&b.dir)));

    // Assign deterministic unique `u16` identifiers in `1..=65534` per logical facet name.
    let mut unique_names = BTreeSet::new();
    for item in &discovered {
        unique_names.insert(item.logical_name.clone());
    }
    let id_map = assign_deterministic_identifiers(&unique_names)?;

    let canonical_platform = opts.canonical_platform();
    let wanted_icon = opts
        .app_icon_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let named_icon = wanted_icon.and_then(|want| {
        discovered
            .iter()
            .find(|d| {
                d.kind == AssetSetKind::AppIcon
                    && (d.logical_name == want || d.logical_name.rsplit('/').next() == Some(want))
            })
            .map(|d| d.logical_name.clone())
    });
    // `actool --app-icon NAME` fails when no catalog has that set; falling back to another icon
    // would ship an icon the caller did not ask for.
    if let (Some(want), None) = (wanted_icon, &named_icon) {
        bail!(
            "None of the input catalogs contained a matching app icon set named \"{want}\" (as `actool --app-icon` reports); add {want}.appiconset or pass the name of an existing app icon set"
        );
    }
    let preferred_icon_name = if auto_detect_primary_icon {
        named_icon
            .or_else(|| {
                discovered
                    .iter()
                    .find(|d| {
                        d.kind == AssetSetKind::AppIcon
                            && (d.logical_name == "AppIcon"
                                || d.logical_name.rsplit('/').next() == Some("AppIcon"))
                    })
                    .map(|d| d.logical_name.clone())
            })
            .or_else(|| {
                discovered
                    .iter()
                    .find(|d| d.kind == AssetSetKind::AppIcon)
                    .map(|d| d.logical_name.clone())
            })
    } else {
        named_icon
    };

    let mut alternate_icon_logical_names: BTreeSet<String> = BTreeSet::new();
    if include_all_app_icons {
        for item in &discovered {
            if item.kind == AssetSetKind::AppIcon
                && preferred_icon_name.as_deref() != Some(item.logical_name.as_str())
            {
                alternate_icon_logical_names.insert(item.logical_name.clone());
            }
        }
    }
    for raw_alt in alternate_app_icon_names {
        let want_alt = raw_alt.trim();
        if want_alt.is_empty() {
            continue;
        }
        let matched = discovered
            .iter()
            .find(|d| {
                d.kind == AssetSetKind::AppIcon
                    && (d.logical_name == want_alt
                        || d.logical_name.rsplit('/').next() == Some(want_alt))
            })
            .map(|d| d.logical_name.clone());
        let Some(logical) = matched else {
            bail!(
                "None of the input catalogs contained a matching alternate app icon set named \"{want_alt}\" (as `actool --alternate-app-icon` reports); add {want_alt}.appiconset or update ASSETCATALOG_COMPILER_ALTERNATE_APPICON_NAMES"
            );
        };
        if preferred_icon_name.as_deref() != Some(logical.as_str()) {
            alternate_icon_logical_names.insert(logical);
        }
    }

    let mut facets: BTreeMap<String, Facet> = BTreeMap::new();
    let mut renditions: Vec<BuiltRendition> = Vec::new();
    let mut generated_files: Vec<PathBuf> = Vec::new();
    let mut partial_info_plist = Dictionary::new();
    let mut locales: BTreeMap<String, u16> = BTreeMap::new();
    let facet = |part: u16, identifier: u16| Facet {
        part,
        identifier,
        deployment_target: None,
    };

    struct CompiledSetItem {
        logical_name: String,
        facet_opt: Option<Facet>,
        renditions: Vec<BuiltRendition>,
        local_locales: BTreeMap<String, u16>,
        loose_files: Vec<PathBuf>,
        partial_plist: Dictionary,
        unsupported: Vec<String>,
    }

    let compile_one = |item: &DiscoveredAssetSet| -> Result<CompiledSetItem> {
        let name_id = *id_map
            .get(&item.logical_name)
            .expect("assigned identifier for facet");
        let mut local_locales: BTreeMap<String, u16> = BTreeMap::new();
        let mut local_unsupported: Vec<String> = Vec::new();
        let mut out = CompiledSetItem {
            logical_name: item.logical_name.clone(),
            facet_opt: None,
            renditions: Vec::new(),
            local_locales: BTreeMap::new(),
            loose_files: Vec::new(),
            partial_plist: Dictionary::new(),
            unsupported: Vec::new(),
        };
        match item.kind {
            AssetSetKind::ImageSet => {
                let (part_id, built) = compile_imageset(
                    &item.dir,
                    &item.logical_name,
                    name_id,
                    canonical_platform,
                    &mut local_locales,
                    &mut local_unsupported,
                )?;
                if !built.is_empty() {
                    out.facet_opt = Some(facet(part_id, name_id));
                    out.renditions = built;
                }
            }
            AssetSetKind::ColorSet => {
                let built = compile_colorset(
                    &item.dir,
                    &item.logical_name,
                    name_id,
                    canonical_platform,
                    &mut local_unsupported,
                )?;
                if !built.is_empty() {
                    out.facet_opt = Some(facet(PART_COLOR, name_id));
                    out.renditions = built;
                }
            }
            AssetSetKind::DataSet => {
                let built = compile_dataset(
                    &item.dir,
                    &item.logical_name,
                    name_id,
                    canonical_platform,
                    &mut local_unsupported,
                )?;
                if !built.is_empty() {
                    out.facet_opt = Some(facet(PART_REGULAR, name_id));
                    out.renditions = built;
                }
            }
            AssetSetKind::SymbolSet => {
                let built = compile_symbolset(
                    &item.dir,
                    &item.logical_name,
                    name_id,
                    canonical_platform,
                    &mut local_unsupported,
                )?;
                if !built.is_empty() {
                    out.facet_opt = Some(Facet {
                        deployment_target: Some(DEPLOYMENT_TARGET_GLYPHS),
                        ..facet(PART_REGULAR, name_id)
                    });
                    out.renditions = built;
                }
            }
            AssetSetKind::AppIcon => {
                let role = if preferred_icon_name.as_deref() == Some(item.logical_name.as_str()) {
                    appicon::AppIconRole::Primary
                } else if alternate_icon_logical_names.contains(&item.logical_name) {
                    appicon::AppIconRole::Alternate
                } else {
                    appicon::AppIconRole::RenditionsOnly
                };
                let icon_out = compile_appiconset(
                    &item.dir,
                    &item.logical_name,
                    name_id,
                    canonical_platform,
                    role,
                    out_dir,
                    &mut local_unsupported,
                )?;
                if !icon_out.renditions.is_empty() {
                    out.facet_opt = Some(facet(PART_ICON_IMAGE, name_id));
                    out.renditions = icon_out.renditions;
                }
                out.loose_files = icon_out.loose_files;
                out.partial_plist = icon_out.partial_plist;
            }
        }
        out.local_locales = local_locales;
        out.unsupported = local_unsupported;
        Ok(out)
    };

    // Compile asset sets in parallel across cores when catalogs have >= 4 sets, then merge in
    // exact deterministic sorted order (remapping local locale IDs to the canonical sequential
    // global table so output is bit-for-bit identical to sequential compilation).
    let compiled_items: Vec<CompiledSetItem> = if discovered.len() >= 4 {
        discovered
            .par_iter()
            .map(compile_one)
            .collect::<Result<Vec<_>>>()?
    } else {
        discovered
            .iter()
            .map(compile_one)
            .collect::<Result<Vec<_>>>()?
    };

    for mut item in compiled_items {
        unsupported.append(&mut item.unsupported);
        if !item.local_locales.is_empty() {
            let mut local_by_id: Vec<(u16, String)> = item
                .local_locales
                .into_iter()
                .map(|(k, v)| (v, k))
                .collect();
            local_by_id.sort_by_key(|(id, _)| *id);
            let mut id_remap: BTreeMap<u16, u16> = BTreeMap::new();
            for (local_id, loc_name) in local_by_id {
                let next_id = (locales.len() as u16) + 1;
                let global_id = *locales.entry(loc_name).or_insert(next_id);
                id_remap.insert(local_id, global_id);
            }
            for r in &mut item.renditions {
                if r.key.localization != 0
                    && let Some(&gid) = id_remap.get(&r.key.localization)
                {
                    r.key.localization = gid;
                }
            }
        }
        if let Some(f) = item.facet_opt {
            facets.insert(item.logical_name, f);
        }
        renditions.append(&mut item.renditions);
        generated_files.append(&mut item.loose_files);
        if !item.partial_plist.is_empty() {
            merge_partial_info_plist(&mut partial_info_plist, &item.partial_plist);
        }
    }
    if !locales.is_empty() {
        partial_info_plist.insert(
            "CFBundleLocalizations".to_string(),
            PlistValue::Array(
                locales
                    .keys()
                    .map(|l| PlistValue::String(l.clone()))
                    .collect(),
            ),
        );
    }

    let attrs = active_key_attrs(&renditions, canonical_platform);
    // Sort renditions lexicographically by raw rendition key (matching Bom.framework memcmp).
    renditions.sort_by_key(|a| a.encoded_key_bytes(&attrs));
    // Deduplicate identical rendition keys if multiple catalogs (or mac overriding universal)
    // defined the same slot. Following Apple `actool`, an explicit-scale bitmap always takes
    // precedence over a pre-rendered vector bitmap for the same rendition key.
    let mut unique_renditions: Vec<BuiltRendition> = Vec::with_capacity(renditions.len());
    for r in renditions {
        if let Some(last) = unique_renditions.last_mut()
            && last.encoded_key_bytes(&attrs) == r.encoded_key_bytes(&attrs)
        {
            if !r.is_vector_prerender || last.is_vector_prerender {
                *last = r;
            }
            continue;
        }
        unique_renditions.push(r);
    }

    dedup_preserve_order(&mut unsupported);

    if !unsupported.is_empty() && !allow_unsupported {
        return Err(anyhow::Error::new(UnsupportedAssetCatalogError::new(
            unsupported,
        )));
    }

    let car_path = out_dir.join("Assets.car");
    if unique_renditions.is_empty() {
        // Match `xcrun actool`: a 0-rendition catalog exits cleanly and writes no `Assets.car`.
        return Ok(CompiledAssetCatalog {
            car_path,
            car_bytes: Vec::new(),
            generated_files,
            partial_info_plist,
            rendition_count: 0,
            facet_names: Vec::new(),
            unsupported_assets: unsupported,
        });
    }

    let car_bytes = assemble_car_archive(
        &facets,
        &unique_renditions,
        &locales,
        canonical_platform,
        &opts.minimum_deployment_target,
    )?;

    fs::write(&car_path, &car_bytes).with_context(|| format!("writing {}", car_path.display()))?;

    Ok(CompiledAssetCatalog {
        car_path,
        car_bytes,
        generated_files,
        partial_info_plist,
        rendition_count: unique_renditions.len(),
        facet_names: facets.keys().cloned().collect(),
        unsupported_assets: unsupported,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssetSetKind {
    ImageSet,
    ColorSet,
    DataSet,
    SymbolSet,
    AppIcon,
}

#[derive(Debug, Clone)]
struct DiscoveredAssetSet {
    dir: PathBuf,
    logical_name: String,
    kind: AssetSetKind,
}

#[derive(Debug, Default, Deserialize)]
struct GroupContentsJson {
    #[serde(default)]
    properties: GroupProperties,
}

#[derive(Debug, Default, Deserialize)]
struct GroupProperties {
    #[serde(default, rename = "provides-namespace")]
    provides_namespace: bool,
}

const MAX_ASSET_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Read `Contents.json` inside an asset/group directory only if it is a regular non-symlink file.
pub(super) fn read_contents_json_if_regular(dir: &Path) -> Result<Option<(PathBuf, Vec<u8>)>> {
    let contents_path = dir.join("Contents.json");
    let meta = match fs::symlink_metadata(&contents_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("stat {}", contents_path.display()));
        }
    };
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to follow symlinked Contents.json at {}",
            contents_path.display()
        );
    }
    if !meta.is_file() {
        return Ok(None);
    }
    if meta.len() > 16 * 1024 * 1024 {
        bail!(
            "Contents.json exceeds 16 MiB limit: {}",
            contents_path.display()
        );
    }
    let bytes =
        fs::read(&contents_path).with_context(|| format!("reading {}", contents_path.display()))?;
    Ok(Some((contents_path, bytes)))
}

/// Enforce that `filename` in `Contents.json` is a single normal path component (no `..`, `.`, `/`, `\`,
/// or drive/root prefixes) and resolves to a non-symlink regular file confined inside `set_dir`.
pub(super) fn resolve_confined_asset_file(
    set_dir: &Path,
    filename: &str,
    contents_path: &Path,
) -> Result<PathBuf> {
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
    {
        bail!(
            "unsafe asset filename '{}' in {} (must be a single normal filename without path separators or '..')",
            filename,
            contents_path.display()
        );
    }
    let rel = Path::new(filename);
    let mut comps = rel.components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => {}
        _ => {
            bail!(
                "unsafe asset filename '{}' in {} (must be a single normal path component)",
                filename,
                contents_path.display()
            );
        }
    }

    let file_path = set_dir.join(rel);
    let meta = fs::symlink_metadata(&file_path).with_context(|| {
        format!(
            "missing asset file referenced in {}: {}",
            contents_path.display(),
            file_path.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to follow symlinked asset file '{}' in {}",
            filename,
            contents_path.display()
        );
    }
    if !meta.is_file() {
        bail!(
            "asset entry '{}' in {} is not a regular file",
            filename,
            contents_path.display()
        );
    }
    if meta.len() > MAX_ASSET_FILE_BYTES {
        bail!(
            "asset file '{}' in {} exceeds 256 MiB limit ({} bytes)",
            filename,
            contents_path.display(),
            meta.len()
        );
    }
    Ok(file_path)
}

/// Extensions of asset-set directories supported directly by `xcloom-car`.
pub const SUPPORTED_ASSET_SET_DIR_EXTS: &[&str] =
    &["imageset", "colorset", "dataset", "symbolset", "appiconset"];

/// Extensions of known Apple asset-set directories not compiled natively by `xcloom-car`
/// (delegated to Apple `actool` on macOS).
///
/// Audited against Xcode 27.2 (`27B52`, `actool` bundle-version `25408`) `AssetCatalog*`
/// frameworks and `xcrun actool --print-contents`: includes all 21 top-level unsupported leaf
/// asset-set extensions (`26` total with `SUPPORTED_ASSET_SET_DIR_EXTS`: `arresourcegroup`,
/// `complicationset`, `cubetextureset`, `gcdashboardimage`, `gcleaderboard`, `gcleaderboardset`,
/// `glyphset`, `iconbadgeset`, `iconset`, `iconstack`, `iconstackgradient`, `iconstackgroup`,
/// `imagestack`, `launchimage`, `modelset`, `sidebariconset`, `solidimagestack`, `spriteatlas`,
/// `stickerpack`, `stickersiconset`, `textureset`) plus 11 container/nested Apple asset-set
/// extensions (`arobject`, `arreferenceimage`, `brandassets`, `iconstacklayer`,
/// `imagestacklayer`, `mipmapset`, `solidimagestacklayer`, `sticker`, `stickerfilmstrip`,
/// `stickerframeset`, `stickersequence`).
pub const UNSUPPORTED_ASSET_SET_DIR_EXTS: &[&str] = &[
    "arobject",
    "arreferenceimage",
    "arresourcegroup",
    "brandassets",
    "complicationset",
    "cubetextureset",
    "gcdashboardimage",
    "gcleaderboard",
    "gcleaderboardset",
    "glyphset",
    "iconbadgeset",
    "iconset",
    "iconstack",
    "iconstackgradient",
    "iconstackgroup",
    "iconstacklayer",
    "imagestack",
    "imagestacklayer",
    "launchimage",
    "mipmapset",
    "modelset",
    "sidebariconset",
    "solidimagestack",
    "solidimagestacklayer",
    "spriteatlas",
    "sticker",
    "stickerfilmstrip",
    "stickerframeset",
    "stickerpack",
    "stickersequence",
    "stickersiconset",
    "textureset",
];

/// Valid Apple asset-set directory extensions accepted by `actool --app-icon`.
pub const APP_ICON_SET_DIR_EXTS: &[&str] = &[
    "appiconset",
    "stickersiconset",
    "brandassets",
    "iconstack",
    "solidimagestack",
];

/// Returns `true` when `ext` is a known Apple asset-catalog set directory extension
/// (so traversal treats it as a leaf asset set rather than a group folder).
pub fn is_asset_set_dir_ext(ext: &str) -> bool {
    SUPPORTED_ASSET_SET_DIR_EXTS.contains(&ext) || UNSUPPORTED_ASSET_SET_DIR_EXTS.contains(&ext)
}

/// Shared `.xcassets` recursive directory visitor honoring `provides-namespace: true`, skipping
/// hidden entries and symlinks, and stopping at every known Apple asset-set directory.
///
/// When `strict_symlinks` is `true`, a symlinked `Contents.json` returns an error (used by
/// `walk_xcassets_dir` during compilation); when `false`, unreadable or symlinked `Contents.json`
/// files are treated as non-namespaced (used by read-only presence checks).
fn visit_xcassets_dir<F>(
    dir: &Path,
    namespace_prefix: &str,
    strict_symlinks: bool,
    on_set: &mut F,
) -> Result<bool>
where
    F: FnMut(&Path, String, &str) -> Result<bool>,
{
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if strict_symlinks => {
            return Err(err).with_context(|| format!("reading directory {}", dir.display()));
        }
        Err(_) => return Ok(false),
    };
    let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if file_name.starts_with('.') {
            continue;
        }

        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if is_asset_set_dir_ext(ext) {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(file_name);
            let logical_name = if namespace_prefix.is_empty() {
                stem.to_string()
            } else {
                format!("{namespace_prefix}/{stem}")
            };
            if on_set(&path, logical_name, ext)? {
                return Ok(true);
            }
            continue;
        }

        let contents = if strict_symlinks {
            read_contents_json_if_regular(&path)?
        } else {
            read_contents_json_if_regular(&path).ok().flatten()
        };
        let provides_ns = contents
            .and_then(|(_, b)| serde_json::from_slice::<GroupContentsJson>(&b).ok())
            .map(|g| g.properties.provides_namespace)
            .unwrap_or(false);
        let next_prefix = if provides_ns {
            if namespace_prefix.is_empty() {
                file_name.to_string()
            } else {
                format!("{namespace_prefix}/{file_name}")
            }
        } else {
            namespace_prefix.to_string()
        };
        if visit_xcassets_dir(&path, &next_prefix, strict_symlinks, on_set)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns `true` if any catalog in `catalogs` contains an asset set matching logical `name`
/// (honoring `provides-namespace: true` folders) and directory extension `suffix` (e.g.
/// `"colorset"`, `"appiconset"`), or a top-level `<name>.icon` bundle when `suffix == "appiconset"`.
pub fn catalog_contains_named_set(catalogs: &[PathBuf], name: &str, suffix: &str) -> bool {
    let icon_bundle = format!("{name}.icon");
    catalogs.iter().any(|c| {
        if suffix == "appiconset"
            && c.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(&icon_bundle))
        {
            return true;
        }
        visit_xcassets_dir(c, "", false, &mut |_, logical_name, ext| {
            Ok(ext == suffix && logical_name == name)
        })
        .unwrap_or(false)
    })
}

fn walk_xcassets_dir(
    dir: &Path,
    namespace_prefix: &str,
    out: &mut Vec<DiscoveredAssetSet>,
    unsupported: &mut Vec<String>,
) -> Result<()> {
    visit_xcassets_dir(
        dir,
        namespace_prefix,
        true,
        &mut |path, logical_name, ext| {
            let kind = match ext {
                "imageset" => Some(AssetSetKind::ImageSet),
                "colorset" => Some(AssetSetKind::ColorSet),
                "dataset" => Some(AssetSetKind::DataSet),
                "symbolset" => Some(AssetSetKind::SymbolSet),
                "appiconset" => Some(AssetSetKind::AppIcon),
                _ => {
                    unsupported.push(format!(
                        "{logical_name}: `.{ext}` asset set type is not supported; left out"
                    ));
                    None
                }
            };
            if let Some(k) = kind {
                out.push(DiscoveredAssetSet {
                    dir: path.to_path_buf(),
                    logical_name,
                    kind: k,
                });
            }
            Ok(false)
        },
    )
    .map(|_| ())
}

fn assign_deterministic_identifiers(names: &BTreeSet<String>) -> Result<BTreeMap<String, u16>> {
    if names.len() > 65_530 {
        bail!(
            "asset catalog exceeds CoreUI 16-bit facet identifier limit ({})",
            names.len()
        );
    }
    let mut used = HashSet::with_capacity(names.len());
    let mut map = BTreeMap::new();
    for name in names {
        let digest = Sha256::digest(name.as_bytes());
        let seed = u16::from_le_bytes([digest[0], digest[1]]);
        let mut candidate = (seed % 65_534).saturating_add(1);
        while !used.insert(candidate) {
            candidate = if candidate >= 65_534 {
                1
            } else {
                candidate + 1
            };
        }
        map.insert(name.clone(), candidate);
    }
    Ok(map)
}

#[cfg(test)]
mod parallel_determinism_tests {
    use super::*;

    #[test]
    fn parallel_xcassets_compilation_is_byte_deterministic_across_runs() {
        let td = tempfile::tempdir().unwrap();
        let catalog = td.path().join("Assets.xcassets");
        fs::create_dir_all(&catalog).unwrap();
        fs::write(
            catalog.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        for idx in 0..24u8 {
            let cs = catalog.join(format!("Color{idx:02}.colorset"));
            fs::create_dir_all(&cs).unwrap();
            let r = format!("{:.3}", (idx as f32) / 25.0);
            let b = format!("{:.3}", 1.0 - (idx as f32) / 25.0);
            let locale = if idx % 3 == 0 {
                r#","locale":"ja""#
            } else if idx % 3 == 1 {
                r#","locale":"fr""#
            } else {
                ""
            };
            fs::write(
                cs.join("Contents.json"),
                format!(
                    r#"{{"colors":[{{"idiom":"universal","color":{{"color-space":"srgb","components":{{"red":"{r}","green":"0.500","blue":"{b}","alpha":"1.000"}}}}{locale}}}],"info":{{"author":"xcode","version":1}}}}"#
                ),
            )
            .unwrap();
        }
        let opts = CompileXcassetsOptions::ios("17.0");
        let out_a = td.path().join("a");
        let out_b = td.path().join("b");
        let rep_a = compile_xcassets(&catalog, &out_a, &opts).unwrap();
        let rep_b = compile_xcassets(&catalog, &out_b, &opts).unwrap();
        assert_eq!(rep_a.rendition_count, rep_b.rendition_count);
        assert!(rep_a.rendition_count >= 24);
        assert_eq!(
            rep_a.car_bytes, rep_b.car_bytes,
            "rayon-parallel Assets.car output must be strictly byte-deterministic"
        );
    }

    #[test]
    fn app_icon_policy_disabled_auto_detect_omits_icon_pngs_when_app_icon_name_is_none() {
        let td = tempfile::tempdir().unwrap();
        let catalog = td.path().join("Assets.xcassets");
        let icon_dir = catalog.join("AppIcon.appiconset");
        fs::create_dir_all(&icon_dir).unwrap();
        fs::write(
            catalog.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        let rgba = [20u8, 100, 220, 255].repeat(120 * 120);
        bitmap::encode_png_rgba8_file(&icon_dir.join("icon120.png"), 120, 120, &rgba).unwrap();
        fs::write(
            icon_dir.join("Contents.json"),
            r#"{"images":[{"filename":"icon120.png","idiom":"iphone","scale":"2x","size":"60x60"}],"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();

        let opts_none = CompileXcassetsOptions::ios("17.0");
        let out_no_icon = td.path().join("out_no_icon");
        let rep_no = compile_xcassets_multi_with_icon_policy(
            std::slice::from_ref(&catalog),
            &out_no_icon,
            &opts_none,
            false,
            AppIconCompilePolicy {
                alternate_app_icon_names: &[],
                include_all_app_icons: false,
                auto_detect_primary_icon: false,
            },
        )
        .unwrap();
        assert!(
            !out_no_icon.join("AppIcon60x60@2x.png").exists(),
            "auto_detect_primary_icon=false with app_icon_name=None must not emit AppIcon*.png"
        );
        assert!(
            !rep_no.partial_info_plist.contains_key("CFBundleIcons"),
            "partial Info.plist must not emit CFBundleIcons when no app icon was requested"
        );

        let mut opts_explicit = CompileXcassetsOptions::ios("17.0");
        opts_explicit.app_icon_name = Some("AppIcon".to_string());
        let out_with_icon = td.path().join("out_with_icon");
        let rep_yes = compile_xcassets_multi_with_icon_policy(
            std::slice::from_ref(&catalog),
            &out_with_icon,
            &opts_explicit,
            false,
            AppIconCompilePolicy {
                alternate_app_icon_names: &[],
                include_all_app_icons: false,
                auto_detect_primary_icon: false,
            },
        )
        .unwrap();
        assert!(
            out_with_icon.join("AppIcon60x60@2x.png").is_file(),
            "explicit app_icon_name=Some(\"AppIcon\") must emit AppIcon60x60@2x.png"
        );
        assert!(rep_yes.partial_info_plist.contains_key("CFBundleIcons"));
    }
}
