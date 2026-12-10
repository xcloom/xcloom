//! Pure zero-I/O classifier enforcing the C-1 non-hot-reloadable resource exclusion allowlist.
//!
//! Any changed resource matching one of the mandatory non-hot-reloadable exclusions (or any
//! unrecognized resource kind, specialized `.xcassets` container ancestor, or malformed input)
//! fails closed to `RequiresFullRebuild` with a typed reason.

use crate::resource_patch::types::{
    validate_bundle_leaf_component, validate_compiled_asset_name, validate_source_bundle_id,
    LocalizedTableFormat, ResourcePatchError,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Typed reason why a changed resource cannot be hot-reloaded via incremental C-1 patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonHotReloadableReason {
    /// 1. App accent color (`AccentColor` / `ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME`).
    AccentColor,
    /// 2. App icon catalog / `.appiconset` (and all `xcloom_car::APP_ICON_SET_DIR_EXTS` + `.icon`).
    AppIcon,
    /// 3. Widget background color (`WidgetBackground` / `ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME`).
    WidgetBackgroundColor,
    /// 4. Launch screen storyboard/xib, `.launchimage`, `LaunchScreen.strings`, or `UILaunchScreen`
    ///    `UIImageName` / `UIColorName` assets.
    LaunchScreen,
    /// 5. Interface Builder `.xib` or `.storyboard` files, or storyboard/intentdefinition companion `.strings`.
    InterfaceBuilder,
    /// 6. Any resource belonging to an `.appex` extension target or residing inside an `.appex` path.
    AppExtensionResource,
    /// 7. `NSDataAsset` (`.dataset`) asset sets.
    DataAsset,
    /// 8. `InfoPlist.strings`, `InfoPlist.stringsdict`, `InfoPlist.xcstrings`, or `AppShortcuts.*`.
    InfoPlistStrings,
    /// 9. `Settings.bundle` preference bundle resources.
    SettingsBundle,
    /// 10. Source-language / key / metadata / deletion edits in `.xcstrings` when
    ///     `STRING_CATALOG_GENERATE_SYMBOLS=YES`.
    StringCatalogSourceLanguageSymbols,
    /// 11. `.lproj` or `.xcstrings` localization change introducing a locale not present in the
    ///     baseline app bundle (or missing `baseline_locales` / `xcstrings_locales` metadata,
    ///     failing closed because `Bundle.preferredLocalizations` is fixed at baseline).
    NewLocaleNotInBaseline,
    /// Unsupported, specialized asset container ancestor (e.g. `.imagestack`, `.spriteatlas`),
    /// structural catalog file (`Contents.json`), or invalid resource path.
    UnsupportedResourceKind,
}

/// Exact hot-reloadable resource target produced by [`classify_resource_change`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target_kind", rename_all = "snake_case")]
pub enum HotResourceTarget {
    ImageAsset {
        compiled_name: String,
    },
    ColorAsset {
        compiled_name: String,
    },
    LocalizedTable {
        locale: String,
        table: String,
        format: LocalizedTableFormat,
    },
    StringCatalog {
        table: String,
    },
}

/// Pure input describing one changed resource file for C-1 hot-reload eligibility classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceChangeInput {
    /// Repo-relative POSIX path of the changed file (e.g. `Assets.xcassets/HeroIcon.imageset/hero.png`).
    pub rel_path: String,
    /// Logical owning bundle identifier (`source_bundle_id`).
    pub source_bundle_id: String,
    /// Optional resolved compiled asset name (used when `provides-namespace: true` parent folders
    /// qualify the asset, e.g. `Nested/SubIcon`). When omitted, derived from the `.imageset`/`.colorset` stem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiled_name_override: Option<String>,
    /// `true` when the owning target is an `.appex` extension target.
    #[serde(default)]
    pub is_app_extension_target: bool,
    /// Target `ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME` build setting, if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_accent_color_name: Option<String>,
    /// Target `ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME` build setting, if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub widget_background_color_name: Option<String>,
    /// Target `ASSETCATALOG_COMPILER_APPICON_NAME` build setting, if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_icon_name: Option<String>,
    /// Target `UILaunchStoryboardName` / `INFOPLIST_KEY_UILaunchStoryboardName` setting, if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_storyboard_name: Option<String>,
    /// Optional `UILaunchScreen.UIImageName` asset name configured in `Info.plist`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_image_name: Option<String>,
    /// Optional `UILaunchScreen.UIColorName` asset name configured in `Info.plist`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_color_name: Option<String>,
    /// Optional storyboard, `.xib`, or `.intentdefinition` base stems whose companion `.strings`
    /// tables (in addition to `Main`) require a full rebuild.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub companion_strings_tables: Vec<String>,
    /// Set of locale identifiers already present in the baseline app bundle
    /// (`CFBundleLocalizations` / baseline `.lproj` directories). Required (fail-closed if `None`)
    /// for all `.lproj` and `.xcstrings` localization changes so brand-new locales not present at
    /// baseline always trigger a full rebuild.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_locales: Option<Vec<String>>,
    /// For non-deletion `.xcstrings` edits: the set of locale identifiers present in the updated
    /// String Catalog (extracted via [`xcstrings_extract_locales`]). Fail-closed if `None` or if
    /// any locale is absent from `baseline_locales`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xcstrings_locales: Option<Vec<String>>,
    /// `true` when `STRING_CATALOG_GENERATE_SYMBOLS=YES` is enabled for the owning target.
    #[serde(default)]
    pub string_catalog_generate_symbols: bool,
    /// For `.xcstrings` edits: whether the edit touches the catalog's `sourceLanguage`, key set,
    /// or non-localization metadata. Fail-closed: when `string_catalog_generate_symbols` is
    /// `true`, only `Some(false)` (on non-deletion edits) is allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub touches_source_language: Option<bool>,
    /// `true` when the resource was deleted (produces a tombstone) rather than added/modified.
    #[serde(default)]
    pub is_deletion: bool,
}

/// Classification outcome for a single changed resource file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ResourceHotDecision {
    HotReloadable {
        source_bundle_id: String,
        #[serde(flatten)]
        target: HotResourceTarget,
        is_deletion: bool,
    },
    RequiresFullRebuild {
        reason: NonHotReloadableReason,
        detail: String,
    },
}

/// One blocking change explaining why a resource batch requires a full rebuild.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockingResourceChange {
    pub rel_path: String,
    pub reason: NonHotReloadableReason,
    pub detail: String,
}

/// Batch classification decision across all changed resources in one edit cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ResourceBatchDecision {
    HotReloadable {
        items: Vec<ResourceHotDecision>,
    },
    RequiresFullRebuild {
        blocking: Vec<BlockingResourceChange>,
    },
}

/// Additional specialized `.xcassets` container extensions beyond `xcloom_car::is_asset_set_dir_ext`:
/// - `icon`: Xcode 26/27 Icon Composer `.icon` bundle directory.
/// - `gcimageset`: legacy Game Center dashboard image set container.
const EXTRA_SPECIALIZED_XCASSETS_CONTAINER_EXTS: &[&str] = &["icon", "gcimageset"];

fn segment_ext_lower(seg: &str) -> Option<String> {
    let (_, ext) = seg.rsplit_once('.')?;
    (!ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

fn is_app_icon_container_segment(seg: &str) -> bool {
    let Some(ext) = segment_ext_lower(seg) else {
        return false;
    };
    ext == "icon"
        || xcloom_car::APP_ICON_SET_DIR_EXTS
            .iter()
            .any(|want| ext.eq_ignore_ascii_case(want))
}

fn is_specialized_xcassets_ancestor(seg: &str) -> bool {
    let Some(ext) = segment_ext_lower(seg) else {
        return false;
    };
    is_app_icon_container_segment(seg)
        || xcloom_car::is_asset_set_dir_ext(&ext)
        || EXTRA_SPECIALIZED_XCASSETS_CONTAINER_EXTS
            .iter()
            .any(|want| ext.eq_ignore_ascii_case(want))
}

fn normalize_segments(rel_path: &str) -> Result<Vec<&str>, String> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
        || rel_path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!("invalid resource path '{rel_path}'"));
    }
    let mut segs = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("path contains unsafe segment in '{rel_path}'"));
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        return Err("empty resource path".to_string());
    }
    Ok(segs)
}

fn eq_ci_opt(candidate: &str, configured: Option<&str>) -> bool {
    configured
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|want| candidate.eq_ignore_ascii_case(want))
}

fn leaf_of_compiled_name(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

fn matches_configured_asset_name(
    compiled_name: &str,
    stem: &str,
    configured: Option<&str>,
) -> bool {
    let Some(cfg) = configured.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let compiled_leaf = leaf_of_compiled_name(compiled_name);
    let cfg_leaf = leaf_of_compiled_name(cfg);
    compiled_name.eq_ignore_ascii_case(cfg)
        || compiled_leaf.eq_ignore_ascii_case(cfg)
        || stem.eq_ignore_ascii_case(cfg)
        || compiled_name.eq_ignore_ascii_case(cfg_leaf)
        || compiled_leaf.eq_ignore_ascii_case(cfg_leaf)
        || stem.eq_ignore_ascii_case(cfg_leaf)
}

fn strip_ci_suffix<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    if s.len() > suffix.len() && s[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix) {
        Some(&s[..s.len() - suffix.len()])
    } else {
        None
    }
}

fn rebuild(reason: NonHotReloadableReason, detail: impl Into<String>) -> ResourceHotDecision {
    ResourceHotDecision::RequiresFullRebuild {
        reason,
        detail: detail.into(),
    }
}

/// Pure, fail-closed classifier for one changed resource file.
pub fn classify_resource_change(input: &ResourceChangeInput) -> ResourceHotDecision {
    if let Err(err) = validate_source_bundle_id(&input.source_bundle_id) {
        return rebuild(
            NonHotReloadableReason::UnsupportedResourceKind,
            err.to_string(),
        );
    }
    let segs = match normalize_segments(&input.rel_path) {
        Ok(s) => s,
        Err(msg) => return rebuild(NonHotReloadableReason::UnsupportedResourceKind, msg),
    };

    // 6. Any resource inside an `.appex` target or `.appex` bundle path.
    if input.is_app_extension_target
        || segs
            .iter()
            .any(|s| s.to_ascii_lowercase().ends_with(".appex"))
    {
        return rebuild(
            NonHotReloadableReason::AppExtensionResource,
            format!(
                "app extension resource '{}' requires full rebuild",
                input.rel_path
            ),
        );
    }

    // 9. Settings.bundle anywhere in path.
    if segs
        .iter()
        .any(|s| s.eq_ignore_ascii_case("Settings.bundle"))
    {
        return rebuild(
            NonHotReloadableReason::SettingsBundle,
            format!(
                "Settings.bundle resource '{}' requires full rebuild",
                input.rel_path
            ),
        );
    }

    // 4. LaunchScreen (.launchimage catalog set anywhere in path).
    if segs
        .iter()
        .any(|s| s.to_ascii_lowercase().ends_with(".launchimage"))
    {
        return rebuild(
            NonHotReloadableReason::LaunchScreen,
            format!(
                "launch image set '{}' requires full rebuild",
                input.rel_path
            ),
        );
    }

    let leaf = *segs.last().expect("non-empty segments");
    let leaf_lower = leaf.to_ascii_lowercase();

    // 4 & 5. Interface Builder (.storyboard / .xib), classifying LaunchScreen specifically first.
    if let Some(stem) =
        strip_ci_suffix(leaf, ".storyboard").or_else(|| strip_ci_suffix(leaf, ".xib"))
    {
        if stem.eq_ignore_ascii_case("LaunchScreen")
            || eq_ci_opt(stem, input.launch_storyboard_name.as_deref())
        {
            return rebuild(
                NonHotReloadableReason::LaunchScreen,
                format!("launch screen '{leaf}' requires full rebuild"),
            );
        }
        return rebuild(
            NonHotReloadableReason::InterfaceBuilder,
            format!("Interface Builder file '{leaf}' requires full rebuild"),
        );
    }

    // 2. App icons (all `xcloom_car::APP_ICON_SET_DIR_EXTS` + Xcode layered `.icon`).
    if segs.iter().any(|s| is_app_icon_container_segment(s)) {
        return rebuild(
            NonHotReloadableReason::AppIcon,
            format!("app icon asset '{}' requires full rebuild", input.rel_path),
        );
    }

    // 7. NSDataAsset (.dataset).
    if segs
        .iter()
        .any(|s| s.to_ascii_lowercase().ends_with(".dataset"))
    {
        return rebuild(
            NonHotReloadableReason::DataAsset,
            format!("NSDataAsset '{}' requires full rebuild", input.rel_path),
        );
    }

    // Asset catalog `.colorset` / `.imageset` inside `.xcassets`.
    if let Some(xcassets_idx) = segs
        .iter()
        .position(|s| s.to_ascii_lowercase().ends_with(".xcassets"))
    {
        let inside = &segs[xcassets_idx + 1..];
        let set_pos = inside.iter().position(|s| {
            let lower = s.to_ascii_lowercase();
            lower.ends_with(".colorset") || lower.ends_with(".imageset")
        });
        let Some(set_idx) = set_pos else {
            return rebuild(
                NonHotReloadableReason::UnsupportedResourceKind,
                format!(
                    "unsupported asset catalog item '{}' requires full rebuild",
                    input.rel_path
                ),
            );
        };

        // Every intermediate directory between `.xcassets` and `.imageset`/`.colorset` MUST be a
        // plain folder — fail closed on specialized containers (`.imagestack`, `.imagestacklayer`,
        // `.complicationset`, `.spriteatlas`, `.gcleaderboardset`, etc.).
        for ancestor in &inside[..set_idx] {
            if is_specialized_xcassets_ancestor(ancestor) {
                return rebuild(
                    NonHotReloadableReason::UnsupportedResourceKind,
                    format!(
                        "asset '{}' inside specialized container '{ancestor}' requires full rebuild",
                        input.rel_path
                    ),
                );
            }
        }

        let set_seg = inside[set_idx];
        if let Some(stem) = strip_ci_suffix(set_seg, ".colorset") {
            let compiled_name = input
                .compiled_name_override
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(stem);
            if validate_compiled_asset_name(compiled_name).is_err() {
                return rebuild(
                    NonHotReloadableReason::UnsupportedResourceKind,
                    format!("invalid colorset name '{compiled_name}'"),
                );
            }
            let leaf_name = leaf_of_compiled_name(compiled_name);
            // 1. AccentColor / GlobalAccentColorName.
            if compiled_name.eq_ignore_ascii_case("AccentColor")
                || leaf_name.eq_ignore_ascii_case("AccentColor")
                || stem.eq_ignore_ascii_case("AccentColor")
                || matches_configured_asset_name(
                    compiled_name,
                    stem,
                    input.global_accent_color_name.as_deref(),
                )
            {
                return rebuild(
                    NonHotReloadableReason::AccentColor,
                    format!("accent color '{compiled_name}' requires full rebuild"),
                );
            }
            // 3. WidgetBackground / WidgetBackgroundColorName.
            if compiled_name.eq_ignore_ascii_case("WidgetBackground")
                || leaf_name.eq_ignore_ascii_case("WidgetBackground")
                || stem.eq_ignore_ascii_case("WidgetBackground")
                || matches_configured_asset_name(
                    compiled_name,
                    stem,
                    input.widget_background_color_name.as_deref(),
                )
            {
                return rebuild(
                    NonHotReloadableReason::WidgetBackgroundColor,
                    format!("widget background color '{compiled_name}' requires full rebuild"),
                );
            }
            // 4. UILaunchScreen.UIColorName.
            if matches_configured_asset_name(
                compiled_name,
                stem,
                input.launch_color_name.as_deref(),
            ) {
                return rebuild(
                    NonHotReloadableReason::LaunchScreen,
                    format!("launch screen color '{compiled_name}' requires full rebuild"),
                );
            }
            return ResourceHotDecision::HotReloadable {
                source_bundle_id: input.source_bundle_id.clone(),
                target: HotResourceTarget::ColorAsset {
                    compiled_name: compiled_name.to_string(),
                },
                is_deletion: input.is_deletion,
            };
        }

        if let Some(stem) = strip_ci_suffix(set_seg, ".imageset") {
            let compiled_name = input
                .compiled_name_override
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(stem);
            if validate_compiled_asset_name(compiled_name).is_err() {
                return rebuild(
                    NonHotReloadableReason::UnsupportedResourceKind,
                    format!("invalid imageset name '{compiled_name}'"),
                );
            }
            let leaf_name = leaf_of_compiled_name(compiled_name);
            if compiled_name.eq_ignore_ascii_case("AppIcon")
                || leaf_name.eq_ignore_ascii_case("AppIcon")
                || stem.eq_ignore_ascii_case("AppIcon")
                || matches_configured_asset_name(
                    compiled_name,
                    stem,
                    input.app_icon_name.as_deref(),
                )
            {
                return rebuild(
                    NonHotReloadableReason::AppIcon,
                    format!("app icon imageset '{compiled_name}' requires full rebuild"),
                );
            }
            if compiled_name.eq_ignore_ascii_case("LaunchScreen")
                || leaf_name.eq_ignore_ascii_case("LaunchScreen")
                || compiled_name.eq_ignore_ascii_case("LaunchImage")
                || leaf_name.eq_ignore_ascii_case("LaunchImage")
                || matches_configured_asset_name(
                    compiled_name,
                    stem,
                    input.launch_image_name.as_deref(),
                )
            {
                return rebuild(
                    NonHotReloadableReason::LaunchScreen,
                    format!("launch image '{compiled_name}' requires full rebuild"),
                );
            }
            return ResourceHotDecision::HotReloadable {
                source_bundle_id: input.source_bundle_id.clone(),
                target: HotResourceTarget::ImageAsset {
                    compiled_name: compiled_name.to_string(),
                },
                is_deletion: input.is_deletion,
            };
        }
    }

    // 8. InfoPlist and AppShortcuts localization tables (OS/Siri-cached bundle metadata).
    if matches!(
        leaf_lower.as_str(),
        "infoplist.strings"
            | "infoplist.stringsdict"
            | "infoplist.xcstrings"
            | "appshortcuts.strings"
            | "appshortcuts.stringsdict"
            | "appshortcuts.xcstrings"
    ) {
        return rebuild(
            NonHotReloadableReason::InfoPlistStrings,
            format!("system metadata localization '{leaf}' requires full rebuild"),
        );
    }

    // 10. `.xcstrings` String Catalogs.
    if let Some(table) = strip_ci_suffix(leaf, ".xcstrings") {
        if validate_bundle_leaf_component(table, ResourcePatchError::InvalidTable).is_err() {
            return rebuild(
                NonHotReloadableReason::UnsupportedResourceKind,
                format!("invalid xcstrings table name '{leaf}'"),
            );
        }
        if table.eq_ignore_ascii_case("LaunchScreen")
            || eq_ci_opt(table, input.launch_storyboard_name.as_deref())
        {
            return rebuild(
                NonHotReloadableReason::LaunchScreen,
                format!("launch screen strings catalog '{leaf}' requires full rebuild"),
            );
        }
        if input.string_catalog_generate_symbols
            && (input.is_deletion || input.touches_source_language != Some(false))
        {
            return rebuild(
                NonHotReloadableReason::StringCatalogSourceLanguageSymbols,
                format!(
                    "'{leaf}' modifies or deletes symbol-generating String Catalog with STRING_CATALOG_GENERATE_SYMBOLS=YES"
                ),
            );
        }
        if input.is_deletion {
            return rebuild(
                NonHotReloadableReason::UnsupportedResourceKind,
                format!("deleting String Catalog '{leaf}' requires full rebuild"),
            );
        }
        let Some(ref baseline) = input.baseline_locales else {
            return rebuild(
                NonHotReloadableReason::NewLocaleNotInBaseline,
                format!(
                    "baseline_locales must be supplied to verify '{leaf}' introduces no new locale"
                ),
            );
        };
        if !input.is_deletion {
            let Some(ref catalog_locales) = input.xcstrings_locales else {
                return rebuild(
                    NonHotReloadableReason::NewLocaleNotInBaseline,
                    format!(
                        "xcstrings_locales must be supplied to verify '{leaf}' introduces no new locale"
                    ),
                );
            };
            if catalog_locales.is_empty() {
                return rebuild(
                    NonHotReloadableReason::NewLocaleNotInBaseline,
                    format!(
                        "xcstrings_locales must be non-empty to verify '{leaf}' introduces no new locale"
                    ),
                );
            }
            for loc in catalog_locales {
                let loc_trimmed = loc.trim();
                if loc_trimmed.is_empty()
                    || !baseline
                        .iter()
                        .any(|b| loc_trimmed.eq_ignore_ascii_case(b.trim()))
                {
                    return rebuild(
                        NonHotReloadableReason::NewLocaleNotInBaseline,
                        format!(
                            "'{leaf}' includes locale '{loc_trimmed}' absent from baseline bundle localizations; requires full rebuild"
                        ),
                    );
                }
            }
        }
        return ResourceHotDecision::HotReloadable {
            source_bundle_id: input.source_bundle_id.clone(),
            target: HotResourceTarget::StringCatalog {
                table: table.to_string(),
            },
            is_deletion: input.is_deletion,
        };
    }

    // `.lproj/<Table>.strings` and `.lproj/<Table>.stringsdict`.
    if segs.len() >= 2
        && let Some(locale) = strip_ci_suffix(segs[segs.len() - 2], ".lproj")
    {
        let parsed_table = strip_ci_suffix(leaf, ".strings")
            .map(|t| (t, LocalizedTableFormat::Strings))
            .or_else(|| {
                strip_ci_suffix(leaf, ".stringsdict")
                    .map(|t| (t, LocalizedTableFormat::Stringsdict))
            });
        if let Some((table, format)) = parsed_table {
            if validate_bundle_leaf_component(locale, ResourcePatchError::InvalidLocale).is_err()
                || validate_bundle_leaf_component(table, ResourcePatchError::InvalidTable).is_err()
            {
                return rebuild(
                    NonHotReloadableReason::UnsupportedResourceKind,
                    format!("invalid lproj locale '{locale}' or table '{table}'"),
                );
            }
            if table.eq_ignore_ascii_case("LaunchScreen")
                || eq_ci_opt(table, input.launch_storyboard_name.as_deref())
            {
                return rebuild(
                    NonHotReloadableReason::LaunchScreen,
                    format!("launch screen localization '{leaf}' requires full rebuild"),
                );
            }
            if table.eq_ignore_ascii_case("Main")
                || input
                    .companion_strings_tables
                    .iter()
                    .any(|t| table.eq_ignore_ascii_case(t.trim()))
            {
                return rebuild(
                    NonHotReloadableReason::InterfaceBuilder,
                    format!(
                        "storyboard/intent companion localization '{leaf}' requires full rebuild"
                    ),
                );
            }
            let Some(ref baseline) = input.baseline_locales else {
                return rebuild(
                    NonHotReloadableReason::NewLocaleNotInBaseline,
                    format!(
                        "baseline_locales must be supplied to verify '{locale}.lproj/{leaf}' is present at baseline"
                    ),
                );
            };
            if !baseline
                .iter()
                .any(|l| locale.eq_ignore_ascii_case(l.trim()))
            {
                return rebuild(
                    NonHotReloadableReason::NewLocaleNotInBaseline,
                    format!(
                        "locale '{locale}' is not present in baseline bundle localizations; adding a new .lproj requires full rebuild"
                    ),
                );
            }
            return ResourceHotDecision::HotReloadable {
                source_bundle_id: input.source_bundle_id.clone(),
                target: HotResourceTarget::LocalizedTable {
                    locale: locale.to_string(),
                    table: table.to_string(),
                    format,
                },
                is_deletion: input.is_deletion,
            };
        }
    }

    rebuild(
        NonHotReloadableReason::UnsupportedResourceKind,
        format!(
            "resource '{}' is not in the C-1 hot-reload allowlist",
            input.rel_path
        ),
    )
}

/// Classify a whole batch of changed resource files. Fails closed if ANY item requires a full rebuild.
pub fn classify_resource_changes(changes: &[ResourceChangeInput]) -> ResourceBatchDecision {
    let mut items = Vec::with_capacity(changes.len());
    let mut blocking = Vec::new();
    for ch in changes {
        let decision = classify_resource_change(ch);
        match decision {
            ResourceHotDecision::HotReloadable { .. } => items.push(decision),
            ResourceHotDecision::RequiresFullRebuild { reason, detail } => {
                blocking.push(BlockingResourceChange {
                    rel_path: ch.rel_path.clone(),
                    reason,
                    detail,
                });
            }
        }
    }
    if !blocking.is_empty() {
        return ResourceBatchDecision::RequiresFullRebuild { blocking };
    }
    ResourceBatchDecision::HotReloadable { items }
}

/// Pure zero-I/O fail-closed diff over two `.xcstrings` JSON documents returning `true` if the
/// edit may change generated Swift symbols:
/// - missing or empty `sourceLanguage` in either document (fail-closed)
/// - `sourceLanguage` changed (compared case-insensitively)
/// - any non-`"strings"` top-level field changed
/// - any string key added or removed
/// - any non-`"localizations"` field on any key entry changed (`extractionState`,
///   `generatesSymbol`, `comment`, `shouldTranslate`, etc.)
/// - any `sourceLanguage` localization object (matched case-insensitively) changed.
pub fn xcstrings_edit_touches_source_language(old_json: &str, new_json: &str) -> Result<bool> {
    let old_val: serde_json::Value =
        serde_json::from_str(old_json).context("parsing baseline .xcstrings JSON")?;
    let new_val: serde_json::Value =
        serde_json::from_str(new_json).context("parsing updated .xcstrings JSON")?;

    let (Some(old_root), Some(new_root)) = (old_val.as_object(), new_val.as_object()) else {
        return Ok(true);
    };

    // Require explicit non-empty `sourceLanguage` in both documents (fail closed if missing).
    let old_src = old_root
        .get("sourceLanguage")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let new_src = new_root
        .get("sourceLanguage")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (Some(old_src), Some(new_src)) = (old_src, new_src) else {
        return Ok(true);
    };
    if !old_src.eq_ignore_ascii_case(new_src) {
        return Ok(true);
    }

    // Require all non-`"strings"` top-level metadata fields to match (case-insensitive for `sourceLanguage`).
    let top_keys: BTreeSet<&str> = old_root
        .keys()
        .chain(new_root.keys())
        .map(String::as_str)
        .collect();
    for k in top_keys {
        if k == "strings" || k == "sourceLanguage" {
            continue;
        }
        if old_root.get(k) != new_root.get(k) {
            return Ok(true);
        }
    }

    let old_strings = old_root.get("strings").and_then(|v| v.as_object());
    let new_strings = new_root.get("strings").and_then(|v| v.as_object());
    let (Some(old_map), Some(new_map)) = (old_strings, new_strings) else {
        return Ok(true);
    };

    let old_keys: BTreeSet<&str> = old_map.keys().map(String::as_str).collect();
    let new_keys: BTreeSet<&str> = new_map.keys().map(String::as_str).collect();
    if old_keys != new_keys {
        return Ok(true);
    }

    let src_lower = old_src.to_ascii_lowercase();
    for key in old_keys {
        let (Some(old_entry), Some(new_entry)) =
            (old_map[key].as_object(), new_map[key].as_object())
        else {
            if old_map[key] != new_map[key] {
                return Ok(true);
            }
            continue;
        };

        // Every non-`"localizations"` field on a key entry (`extractionState`, `generatesSymbol`,
        // `comment`, `shouldTranslate`, etc.) must stay identical.
        let entry_fields: BTreeSet<&str> = old_entry
            .keys()
            .chain(new_entry.keys())
            .map(String::as_str)
            .collect();
        for f in entry_fields {
            if f == "localizations" {
                continue;
            }
            if old_entry.get(f) != new_entry.get(f) {
                return Ok(true);
            }
        }

        let (Some(old_src_loc), Some(new_src_loc)) = (
            find_source_localization(old_entry, &src_lower),
            find_source_localization(new_entry, &src_lower),
        ) else {
            return Ok(true);
        };
        if old_src_loc != new_src_loc {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Returns `None` when a key entry contains multiple case-folded localizations matching
/// `src_lower` (fail-closed), `Some(None)` when absent, and `Some(Some(val))` when unique.
fn find_source_localization<'a>(
    entry: &'a serde_json::Map<String, serde_json::Value>,
    src_lower: &str,
) -> Option<Option<&'a serde_json::Value>> {
    let Some(locs) = entry.get("localizations").and_then(|v| v.as_object()) else {
        return Some(None);
    };
    let mut matched: Option<&'a serde_json::Value> = None;
    for (lang, val) in locs {
        if lang.to_ascii_lowercase() == src_lower {
            if matched.is_some() {
                return None;
            }
            matched = Some(val);
        }
    }
    Some(matched)
}

/// Pure zero-I/O extractor returning all locale identifiers declared in an `.xcstrings` JSON
/// document (`sourceLanguage` plus every key inside each entry's `localizations` object).
/// Fails closed if the document is malformed or omits `sourceLanguage` or `strings`.
pub fn xcstrings_extract_locales(raw_json: &str) -> Result<Vec<String>> {
    let val: serde_json::Value =
        serde_json::from_str(raw_json).context("parsing .xcstrings JSON for locale extraction")?;
    let root = val
        .as_object()
        .ok_or_else(|| anyhow::anyhow!(".xcstrings root must be a JSON object"))?;
    let src = root
        .get("sourceLanguage")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!(".xcstrings missing non-empty sourceLanguage"))?;
    let strings = root
        .get("strings")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow::anyhow!(".xcstrings missing strings object"))?;

    let mut locales = BTreeSet::new();
    locales.insert(src.to_string());
    for entry in strings.values() {
        let Some(entry_obj) = entry.as_object() else {
            anyhow::bail!(".xcstrings string entry must be a JSON object");
        };
        if let Some(locs_val) = entry_obj.get("localizations") {
            let Some(locs) = locs_val.as_object() else {
                anyhow::bail!(".xcstrings localizations field must be a JSON object");
            };
            for lang in locs.keys() {
                let trimmed = lang.trim();
                if trimmed.is_empty() {
                    anyhow::bail!(".xcstrings localizations contains an empty locale key");
                }
                locales.insert(trimmed.to_string());
            }
        }
    }
    Ok(locales.into_iter().collect())
}
