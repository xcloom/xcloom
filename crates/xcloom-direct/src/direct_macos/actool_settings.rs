//! AssetCatalogCompiler.xcspec settings with product-type default parity:
//! - `ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR` (`default`, `all`, `none`; product-type
//!   defaults from `DarwinProductTypes.xcspec` such as `none` for App Clips and `all` for app
//!   extensions, overridden back to `default` by Messages/tvOS/watchKit2 extensions).
//! - `ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES`, `ENABLE_ON_DEMAND_RESOURCES`,
//!   `ON_DEMAND_RESOURCES_INITIAL_INSTALL_TAGS`, and `ON_DEMAND_RESOURCES_PREFETCH_ORDER`
//!   (guarded fail-closed when ODR is requested explicitly or when an iOS/tvOS/visionOS
//!   application inherits `ENABLE_ON_DEMAND_RESOURCES = $(__IS_NOT_MACOS)` -> `YES` and ships
//!   catalog assets tagged with `on-demand-resource-tags`).

use crate::pbxproj_build::setting_values;
use crate::pbxproj_build::{PbxResourceItem, ResolvedPbxTarget};
use crate::product_spec::live::certified_rules_for_developer_dir;
use crate::product_spec::rule_eval;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_safe::read_bounded_regular_bytes;

const MAX_XCASSETS_WALK_DEPTH: usize = 16;
const MAX_CONTENTS_JSON_BYTES: u64 = 2 * 1024 * 1024;

/// Layer A pure-flag `AssetCatalogCompiler.xcspec` and `watchOSShared.xcspec` settings evaluated
/// through [`crate::product_spec::rule_eval`].
const LAYER_A_SETTINGS: &[&str] = &[
    "ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE",
    "ASSETCATALOG_OTHER_FLAGS",
    "ASSETCATALOG_COMPILER_SKIP_APP_STORE_DEPLOYMENT",
    "ASSETCATALOG_COMPILER_COMPRESS_PNGS",
    "ASSETCATALOG_COMPILER_INCLUDE_STICKER_CONTENT",
    "ASSETCATALOG_COMPILER_TARGET_STICKERS_ICON_ROLE",
    "ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS",
    "ASSETCATALOG_COMPILER_STICKER_PACK_IDENTIFIER_PREFIX",
    "ASSETCATALOG_COMPILER_COMPLICATION_NAME",
];

/// Strict engine-owned, printing, and daemon-IPC `actool` flag denylist for
/// `ASSETCATALOG_OTHER_FLAGS`.
///
/// Any flag controlled by XCLoom's `actool` runner (outputs, inputs, platform/target identity,
/// icons, colors, ODR, asset symbol generation, compression, optimization, thinning, inspection
/// printers, or daemon/IPC control) fails closed with `[unmodeled-setting]` so
/// `ASSETCATALOG_OTHER_FLAGS` can never silently hijack or desynchronize runner-owned outputs,
/// daemon state, or cache keys.
const ENGINE_OWNED_ACTOOL_FLAGS: &[&str] = &[
    "--accent-color",
    "--alternate-app-icon",
    "--app-icon",
    "--asset-pack-output-specifications",
    "--bundle",
    "--bundle-identifier",
    "--car-filename",
    "--clear-shared-memory",
    "--compile",
    "--compile-to-directory",
    "--complication",
    "--compress-pngs",
    "--development-region",
    "--dump-assets",
    "--enable-incremental-distill",
    "--enable-on-demand-resources",
    "--environment",
    "--errors",
    "--export-build-intermediary",
    "--export-dependency-info",
    "--filter-for-device-model",
    "--filter-for-device-os-version",
    "--filter-for-thinning-device-configuration",
    "--flattened-app-icon-path",
    "--generate-asset-symbols",
    "--generate-objc-asset-symbol-header",
    "--generate-objc-asset-symbol-implementation",
    "--generate-objc-asset-symbols",
    "--generate-swift-asset-symbol-extensions",
    "--generate-swift-asset-symbols",
    "--include-all-app-icons",
    "--include-language",
    "--include-partial-info-plist-localizations",
    "--include-sticker-content",
    "--launch-image",
    "--leaderboard-identifier-prefix",
    "--leaderboard-set-identifier-prefix",
    "--lightweight-asset-runtime-mode",
    "--minimum-deployment-target",
    "--notices",
    "--optimization",
    "--output-format",
    "--output-info-plist",
    "--output-partial-info-plist",
    "--persona",
    "--platform",
    "--print-asset-tag-combinations",
    "--print-contents",
    "--print-diagnostic-categories",
    "--product-type",
    "--quit",
    "--quit-all-idle-servers",
    "--sending-client-environment",
    "--show-shared-memory",
    "--skip-app-store-deployment",
    "--standalone-icon-behavior",
    "--sticker-pack-identifier-prefix",
    "--sticker-pack-strings-file",
    "--stickers-icon-role",
    "--target-device",
    "--target-name",
    "--ui-framework-family",
    "--version",
    "--warnings",
    "--widget-background-color",
];

/// Non-engine-owned `actool` flags known to accept a separate space-delimited value token (in
/// addition to the `--flag=value` form). Requiring a known value-taking flag before any bare
/// non-flag token prevents a positional catalog path from slipping in behind an unknown no-value
/// boolean flag.
const KNOWN_VALUE_TAKING_ACTOOL_FLAGS: &[&str] = &["--enable-icon-stack-fallback-generation"];

/// Case-insensitive (APFS) check for external file/directory path tokens or catalog/output
/// extensions that must not bypass runner-owned inputs and cache key hashing.
fn looks_like_external_path(tok: &str) -> bool {
    let lc = tok.to_ascii_lowercase();
    lc.contains('/')
        || lc.contains('\\')
        || lc.contains("..")
        || lc == "."
        || lc.starts_with('~')
        || [
            ".xcassets",
            ".plist",
            ".json",
            ".icon",
            ".spriteatlas",
            ".xcstickers",
            ".car",
            ".swift",
            ".h",
            ".m",
            ".strings",
            ".txt",
            ".d",
        ]
        .iter()
        .any(|ext| lc.ends_with(ext))
}

fn is_valid_actool_flag_name(flag_name: &str) -> bool {
    let Some(rest) = flag_name.strip_prefix("--") else {
        return false;
    };
    let bytes = rest.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Validate `ASSETCATALOG_OTHER_FLAGS` tokens against unresolved macros, response files, invalid
/// flag syntax (such as bare `"-"` or `"--"`), positional/path arguments, dangling value flags,
/// and [`ENGINE_OWNED_ACTOOL_FLAGS`].
fn validate_actool_other_flag_tokens(tokens: &[String]) -> Result<(), String> {
    let mut expecting_value_for_flag: Option<&str> = None;
    for tok in tokens {
        if setting_values::has_unresolved(tok) || tok.starts_with('@') {
            return Err(tok.clone());
        }
        if let Some(prev_flag) = expecting_value_for_flag.take() {
            if tok.starts_with('-') || looks_like_external_path(tok) {
                return Err(format!("{prev_flag} {tok}"));
            }
            continue;
        }
        if !tok.starts_with('-') {
            return Err(tok.clone());
        }
        let (flag_name, inline_val) = match tok.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (tok.as_str(), None),
        };
        if !is_valid_actool_flag_name(flag_name) {
            return Err(tok.clone());
        }
        if ENGINE_OWNED_ACTOOL_FLAGS.contains(&flag_name) {
            return Err(tok.clone());
        }
        if let Some(v) = inline_val {
            if v.is_empty() || looks_like_external_path(v) {
                return Err(tok.clone());
            }
        } else if KNOWN_VALUE_TAKING_ACTOOL_FLAGS.contains(&flag_name) {
            expecting_value_for_flag = Some(flag_name);
        }
    }
    if let Some(dangling_flag) = expecting_value_for_flag {
        return Err(dangling_flag.to_string());
    }
    Ok(())
}

/// Result of evaluating all admitted Layer A `AssetCatalogCompiler.xcspec` options.
///
/// `compress_pngs` is separated from `extra_flags` so `resources::actool` emits `--compress-pngs`
/// in its canonical position and keeps the pure-Rust `xcloom-car` fast path enabled whenever
/// `compress_pngs` matches the platform default (`NO` on macOS, `YES` on embedded platforms).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EvaluatedActoolLayerA {
    pub(crate) extra_flags: Vec<String>,
    pub(crate) compress_pngs: bool,
}

fn validate_compress_png_files_setting(
    settings: &std::collections::BTreeMap<String, String>,
    eff_platform: ApplePlatform,
) -> Result<Option<bool>, (String, String)> {
    if let Some(raw) = setting_values::scalar_or_explicit_empty(settings, "COMPRESS_PNG_FILES")
        && raw.is_empty()
    {
        if eff_platform == ApplePlatform::MacOs {
            return Ok(Some(false));
        }
        return Err((
            "COMPRESS_PNG_FILES".to_string(),
            "<empty or inherited; default is YES>".to_string(),
        ));
    }
    setting_values::boolean(settings, "COMPRESS_PNG_FILES")
        .map_err(|bad| ("COMPRESS_PNG_FILES".to_string(), bad))
}

fn fallback_compress_pngs(
    settings: &std::collections::BTreeMap<String, String>,
    eff_platform: ApplePlatform,
) -> Result<bool, (String, String)> {
    let base_default = validate_compress_png_files_setting(settings, eff_platform)?
        .unwrap_or(eff_platform != ApplePlatform::MacOs);
    if let Some(raw) =
        setting_values::scalar_or_explicit_empty(settings, "ASSETCATALOG_COMPILER_COMPRESS_PNGS")
        && raw.is_empty()
    {
        if !base_default {
            return Ok(false);
        }
        return Err((
            "ASSETCATALOG_COMPILER_COMPRESS_PNGS".to_string(),
            "<empty or inherited; default is YES>".to_string(),
        ));
    }
    if let Some(val) = setting_values::boolean(settings, "ASSETCATALOG_COMPILER_COMPRESS_PNGS")
        .map_err(|bad| ("ASSETCATALOG_COMPILER_COMPRESS_PNGS".to_string(), bad))?
    {
        return Ok(val);
    }
    Ok(base_default)
}

/// Evaluate admitted Layer A `AssetCatalogCompiler.xcspec` options (`ASSETCATALOG_OTHER_FLAGS`,
/// `ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE`, `ASSETCATALOG_COMPILER_SKIP_APP_STORE_DEPLOYMENT`,
/// `ASSETCATALOG_COMPILER_COMPRESS_PNGS` -> `$(COMPRESS_PNG_FILES)`,
/// `ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS`, and
/// `ASSETCATALOG_COMPILER_COMPLICATION_NAME`), loading hash-certified rules scoped to
/// `developer_dir` (or the active Xcode when `None`).
///
/// Fails closed with `Err(issues)` on any invalid value, unresolved macro, uncertified rule, or
/// engine-owned flag inside `ASSETCATALOG_OTHER_FLAGS`, collecting EVERY issue deterministically
/// without short-circuiting.
pub(crate) fn evaluate_actool_layer_a_for_developer_dir(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
) -> Result<EvaluatedActoolLayerA, Vec<(String, String)>> {
    let eff_platform = super::eligibility::effective_target_platform(target, platform);
    let rules = certified_rules_for_developer_dir(developer_dir);
    let effective_settings = apply_product_type_sticker_defaults(target, eff_platform);
    let eval_settings = effective_settings
        .as_ref()
        .unwrap_or(&target.build_settings);
    let (evaluated, mut issues) = rule_eval::evaluate_actool_layer_a(
        rules.as_deref(),
        LAYER_A_SETTINGS,
        eval_settings,
        eff_platform,
    );
    let mut out = Vec::new();
    let mut saw_compress_pngs = false;
    let mut compress_pngs = eff_platform != ApplePlatform::MacOs;
    for (name, tokens) in evaluated {
        if name == "ASSETCATALOG_COMPILER_COMPRESS_PNGS" {
            saw_compress_pngs = true;
            compress_pngs = tokens.iter().any(|t| t == "--compress-pngs");
            continue;
        }
        if name == "ASSETCATALOG_OTHER_FLAGS"
            && let Err(bad) = validate_actool_other_flag_tokens(&tokens)
        {
            issues.push((name, bad));
            continue;
        }
        if matches!(
            name.as_str(),
            "ASSETCATALOG_COMPILER_COMPLICATION_NAME"
                | "ASSETCATALOG_COMPILER_STICKER_PACK_IDENTIFIER_PREFIX"
        ) && let Some(val) = tokens.get(1)
            && val.starts_with('-')
        {
            issues.push((name, val.clone()));
            continue;
        }
        out.extend(tokens);
    }
    if !saw_compress_pngs
        && !issues
            .iter()
            .any(|(k, _)| k == "ASSETCATALOG_COMPILER_COMPRESS_PNGS")
    {
        match fallback_compress_pngs(&target.build_settings, eff_platform) {
            Ok(v) => compress_pngs = v,
            Err(issue) => issues.push(issue),
        }
    } else if !issues
        .iter()
        .any(|(k, _)| k == "ASSETCATALOG_COMPILER_COMPRESS_PNGS" || k == "COMPRESS_PNG_FILES")
        && let Err(issue) =
            validate_compress_png_files_setting(&target.build_settings, eff_platform)
    {
        // `COMPRESS_PNG_FILES` also governs loose PNG copying (`CopyPNGFile.xcspec`), so invalid,
        // unresolved, or ambiguous empty values on default-YES platforms must fail closed even
        // when `ASSETCATALOG_COMPILER_COMPRESS_PNGS` was set explicitly.
        issues.push(issue);
    }
    if issues.is_empty() {
        Ok(EvaluatedActoolLayerA {
            extra_flags: out,
            compress_pngs,
        })
    } else {
        Err(issues)
    }
}

pub(crate) fn extra_actool_flags_for_developer_dir(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
) -> Result<Vec<String>, Vec<(String, String)>> {
    evaluate_actool_layer_a_for_developer_dir(target, platform, developer_dir)
        .map(|ev| ev.extra_flags)
}

/// Whether `actool` should pass `--compress-pngs` for `target` on `platform`
/// (`ASSETCATALOG_COMPILER_COMPRESS_PNGS` -> `$(COMPRESS_PNG_FILES)` -> `NO` on macOS, `YES` on
/// embedded platforms).
pub(crate) fn compress_pngs_for_developer_dir(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
) -> Result<bool, Vec<(String, String)>> {
    evaluate_actool_layer_a_for_developer_dir(target, platform, developer_dir)
        .map(|ev| ev.compress_pngs)
}

/// [`compress_pngs_for_developer_dir`] collapsing invalid values to the platform default
/// (preflight rejects invalid values via [`issues_for_developer_dir`] before compilation).
pub(crate) fn compress_pngs_opt_for_developer_dir(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
) -> bool {
    compress_pngs_for_developer_dir(target, platform, developer_dir).unwrap_or_else(|_| {
        super::eligibility::effective_target_platform(target, platform) != ApplePlatform::MacOs
    })
}

#[cfg(test)]
pub(crate) fn extra_actool_flags(
    target: &ResolvedPbxTarget,
) -> Result<Vec<String>, Vec<(String, String)>> {
    extra_actool_flags_for_developer_dir(target, ApplePlatform::IosSimulator, None)
}

#[cfg(test)]
pub(crate) fn extra_actool_flags_for_platform(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Result<Vec<String>, Vec<(String, String)>> {
    extra_actool_flags_for_developer_dir(target, platform, None)
}

/// [`extra_actool_flags_for_developer_dir`] collapsing invalid values to an empty `Vec`
/// (preflight rejects invalid values via [`issues_for_developer_dir`] before compilation).
pub(crate) fn extra_actool_flags_opt_for_developer_dir(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
) -> Vec<String> {
    extra_actool_flags_for_developer_dir(target, platform, developer_dir).unwrap_or_default()
}

fn product_type_standalone_icon_default(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Result<Option<&'static str>, String> {
    if let Some(spec) = crate::product_spec::resolve(&target.product_type, platform)
        && let Some(prop) =
            spec.effective_prop("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", platform)
    {
        return parse_standalone_icon_behavior(prop);
    }
    Ok(None)
}

/// Effective `--standalone-icon-behavior` flag argument for `target` on `platform`:
/// - `Ok(None)` when `"default"` (omits `--standalone-icon-behavior`, matching
///   `AssetCatalogCompiler.xcspec`),
/// - `Ok(Some("all"))` or `Ok(Some("none"))` when explicitly configured or inherited from
///   `product_spec::resolve(&target.product_type, platform)`,
/// - `Err(raw)` for any unrecognized/unresolved value, or when the evaluated setting is empty
///   (`""`, ambiguous between explicit `""` and evaluated `$(inherited)`) on a product type whose
///   default is non-default (`all` or `none`).
pub(crate) fn standalone_icon_behavior(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Result<Option<&'static str>, String> {
    let product_default = product_type_standalone_icon_default(target, platform);
    if let Some(raw) = setting_values::scalar_or_explicit_empty(
        &target.build_settings,
        "ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR",
    ) {
        if raw.is_empty() {
            // `target.build_settings` stores already-evaluated values where `$(inherited)` with
            // nothing below it collapses to `""`. When the product-type default is `default`/none,
            // both explicit `""` and `$(inherited)` omit `--standalone-icon-behavior`. When the
            // product-type default is non-default (`none` for App Clips, `all` for App Extensions),
            // explicit `""` and `$(inherited)` disagree, so fail closed instead of guessing.
            return match product_default {
                Ok(None) => Ok(None),
                Ok(Some(non_default)) => Err(format!(
                    "<empty or inherited; product-type default is {non_default}>"
                )),
                Err(bad) => Err(bad),
            };
        }
        return parse_standalone_icon_behavior(&raw);
    }
    product_default
}

/// [`standalone_icon_behavior`] collapsing invalid values to `None` (preflight rejects invalid
/// values via [`issues`] before compilation).
pub(crate) fn standalone_icon_behavior_opt(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Option<&'static str> {
    standalone_icon_behavior(target, platform).ok().flatten()
}

fn parse_standalone_icon_behavior(raw: &str) -> Result<Option<&'static str>, String> {
    match raw.trim() {
        "default" => Ok(None),
        "all" => Ok(Some("all")),
        "none" => Ok(Some("none")),
        other => Err(other.to_string()),
    }
}

/// Overlay `DarwinProductTypes.xcspec` sticker `DefaultBuildProperties` onto `target.build_settings`
/// for Layer A `AssetCatalogCompiler.xcspec` evaluation (expanding `$(PRODUCT_BUNDLE_IDENTIFIER)`
/// in `ASSETCATALOG_COMPILER_STICKER_PACK_IDENTIFIER_PREFIX` from `target.bundle_id`) without
/// cloning `build_settings` for ordinary targets that neither inherit nor set sticker options.
fn apply_product_type_sticker_defaults(
    target: &ResolvedPbxTarget,
    eff_platform: ApplePlatform,
) -> Option<std::collections::BTreeMap<String, String>> {
    let s = &target.build_settings;
    let spec = crate::product_spec::resolve(&target.product_type, eff_platform);
    let mut overlay: Option<std::collections::BTreeMap<String, String>> = None;
    let bid = target.bundle_id.trim();

    for key in [
        "ASSETCATALOG_COMPILER_INCLUDE_STICKER_CONTENT",
        "ASSETCATALOG_COMPILER_TARGET_STICKERS_ICON_ROLE",
    ] {
        if setting_values::scalar_or_explicit_empty(s, key).is_none()
            && let Some(val) = spec
                .as_ref()
                .and_then(|sp| sp.effective_prop(key, eff_platform))
        {
            overlay
                .get_or_insert_with(|| s.clone())
                .insert(key.to_string(), val.to_string());
        }
    }

    let prefix_key = "ASSETCATALOG_COMPILER_STICKER_PACK_IDENTIFIER_PREFIX";
    if let Some(raw) = setting_values::scalar_or_explicit_empty(s, prefix_key) {
        if raw.contains("$(PRODUCT_BUNDLE_IDENTIFIER)") && !bid.is_empty() {
            overlay.get_or_insert_with(|| s.clone()).insert(
                prefix_key.to_string(),
                raw.replace("$(PRODUCT_BUNDLE_IDENTIFIER)", bid),
            );
        }
    } else if let Some(prod_prefix) = spec
        .as_ref()
        .and_then(|sp| sp.effective_prop(prefix_key, eff_platform))
        && (!bid.is_empty() || !prod_prefix.contains("$(PRODUCT_BUNDLE_IDENTIFIER)"))
    {
        overlay.get_or_insert_with(|| s.clone()).insert(
            prefix_key.to_string(),
            prod_prefix.replace("$(PRODUCT_BUNDLE_IDENTIFIER)", bid),
        );
    }

    overlay
}

/// Product-type default of `ENABLE_ON_DEMAND_RESOURCES` from `product_spec::resolve`
/// (`com.apple.product-type.application` sets `$(__IS_NOT_MACOS)` -> `YES` on non-macOS, while
/// App Clips, watchOS apps, macOS apps, frameworks and extensions default to `NO`).
pub(crate) fn enable_on_demand_resources_product_default(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
) -> Result<bool, String> {
    let Some(spec) = crate::product_spec::resolve(&target.product_type, platform) else {
        return Ok(false);
    };
    let Some(prop) = spec.effective_prop("ENABLE_ON_DEMAND_RESOURCES", platform) else {
        return Ok(false);
    };
    if prop.eq_ignore_ascii_case("YES") {
        Ok(true)
    } else if prop.eq_ignore_ascii_case("NO") {
        Ok(false)
    } else {
        Err(prop.to_string())
    }
}

/// Whether any `.xcassets` catalog or `.spriteatlas` directory on `target` contains a
/// `Contents.json` entry with non-empty `properties.on-demand-resource-tags`.
///
/// Verified against real Xcode `27.2` `actool`: when no catalog or sprite-atlas asset carries
/// `on-demand-resource-tags`, `--enable-on-demand-resources NO` and `YES` produce identical
/// `Assets.car` and `partial-info.plist`. When tags are present and ODR is enabled (including via
/// the iOS Application product-type default), `actool --enable-on-demand-resources YES` splits
/// tagged assets into asset packs, which the Direct engine does not assemble.
pub(crate) fn target_xcassets_have_odr_tags(target: &ResolvedPbxTarget) -> bool {
    let roots = target
        .resources
        .iter()
        .filter_map(|item| match item {
            PbxResourceItem::XcAssets(dir) => Some(dir.as_path()),
            _ => None,
        })
        .chain(target.sprite_atlases.iter().map(PathBuf::as_path));
    roots
        .into_iter()
        .any(|dir| match fs::symlink_metadata(dir) {
            Ok(meta) if meta.file_type().is_symlink() => true,
            Ok(meta) if meta.is_dir() => dir_contains_odr_tags(dir, 0),
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
        })
}

fn dir_contains_odr_tags(dir: &Path, depth: usize) -> bool {
    if depth > MAX_XCASSETS_WALK_DEPTH {
        // Depth ceiling exceeded: fail closed rather than silently skipping nested catalogs.
        return true;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        // Unreadable existing catalog directory fails closed.
        return true;
    };
    for entry_res in rd {
        let Ok(ent) = entry_res else {
            return true;
        };
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return true;
        };
        let ft = meta.file_type();
        let is_contents_json = path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("Contents.json"));
        if ft.is_symlink() {
            if is_contents_json {
                // Symlinked `Contents.json` fails closed.
                return true;
            }
            // Ordinary symlinked asset files (e.g. a symlinked `.png` inside an `.imageset`)
            // cannot hold `Contents.json` ODR tags; symlinked directories, non-regular targets,
            // and broken/unreadable symlinks fail closed.
            if !fs::metadata(&path).is_ok_and(|m| m.is_file()) {
                return true;
            }
            continue;
        }
        if ft.is_dir() {
            if dir_contains_odr_tags(&path, depth + 1) {
                return true;
            }
        } else if is_contents_json && contents_json_has_odr_tags(&path) {
            // Non-regular entries (such as FIFOs) named `Contents.json` also enter
            // `contents_json_has_odr_tags` and fail closed via `read_bounded_regular_bytes`
            // without blocking.
            return true;
        }
    }
    false
}

fn contents_json_has_odr_tags(path: &Path) -> bool {
    let Ok(bytes) = read_bounded_regular_bytes(path, MAX_CONTENTS_JSON_BYTES, None) else {
        // Symlink, FIFO/non-regular file, oversized file, or I/O error fails closed.
        return true;
    };
    let Ok(raw) = std::str::from_utf8(&bytes) else {
        // Non-UTF-8 Contents.json fails closed.
        return true;
    };
    // Skip full JSON parsing only when neither the literal key nor any `\uXXXX` JSON Unicode
    // escape (such as `on\u002ddemand-resource-tags`) is present.
    if !raw.contains("on-demand-resource-tags") && !raw.contains("\\u") {
        return false;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        // Malformed Contents.json fails closed.
        return true;
    };
    let Some(tags) = val
        .get("properties")
        .and_then(|p| p.get("on-demand-resource-tags"))
    else {
        return false;
    };
    match tags {
        serde_json::Value::Null => false,
        serde_json::Value::Array(items) => !items.is_empty(),
        serde_json::Value::String(s) => !s.trim().is_empty(),
        _ => true,
    }
}

/// AssetCatalog settings on `target` that the Direct engine cannot reproduce on `platform`,
/// loading certified Layer A rules scoped to `developer_dir` (or the active Xcode when `None`).
pub(crate) fn issues_for_developer_dir(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
) -> Vec<(String, String)> {
    let s = &target.build_settings;
    let mut out = Vec::new();

    if let Err(bad) = standalone_icon_behavior(target, platform) {
        out.push((
            "ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR".to_string(),
            bad,
        ));
    }

    if let Err(layer_a_issues) =
        extra_actool_flags_for_developer_dir(target, platform, developer_dir)
    {
        out.extend(layer_a_issues);
    }

    let mut actool_odr_explicitly_disabled = false;
    match setting_values::boolean(s, "ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES") {
        Ok(Some(true)) => {
            let raw = setting_values::scalar(s, "ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES")
                .unwrap_or_else(|| "YES".to_string());
            out.push((
                "ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES".to_string(),
                raw,
            ));
        }
        Ok(Some(false)) => {
            actool_odr_explicitly_disabled = true;
        }
        Err(bad) => {
            out.push((
                "ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES".to_string(),
                bad,
            ));
        }
        Ok(None) => {}
    }

    // Always evaluate `ENABLE_ON_DEMAND_RESOURCES` independently of
    // `ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES = NO` (since `ENABLE_ON_DEMAND_RESOURCES`
    // also governs non-catalog ODR packaging, initial-install tags, and prefetch order). Setting
    // `ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES = NO` silences only the catalog-level
    // `on-demand-resource-tags` scan on the product-type default.
    let mut odr_explicitly_disabled = false;
    match setting_values::boolean(s, "ENABLE_ON_DEMAND_RESOURCES") {
        Ok(Some(true)) => {
            let raw = setting_values::scalar(s, "ENABLE_ON_DEMAND_RESOURCES")
                .unwrap_or_else(|| "YES".to_string());
            out.push(("ENABLE_ON_DEMAND_RESOURCES".to_string(), raw));
        }
        Ok(Some(false)) => {
            odr_explicitly_disabled = true;
        }
        Err(bad) => {
            out.push(("ENABLE_ON_DEMAND_RESOURCES".to_string(), bad));
        }
        Ok(None) => match enable_on_demand_resources_product_default(target, platform) {
            Ok(true) => {
                if !actool_odr_explicitly_disabled && target_xcassets_have_odr_tags(target) {
                    out.push((
                        "ENABLE_ON_DEMAND_RESOURCES".to_string(),
                        "YES (product-type default with on-demand-resource-tags)".to_string(),
                    ));
                }
            }
            Ok(false) => {}
            Err(bad) => {
                out.push(("ENABLE_ON_DEMAND_RESOURCES".to_string(), bad));
            }
        },
    }

    if !odr_explicitly_disabled {
        for key in [
            "ON_DEMAND_RESOURCES_INITIAL_INSTALL_TAGS",
            "ON_DEMAND_RESOURCES_PREFETCH_ORDER",
        ] {
            if let Some(val) = setting_values::scalar(s, key) {
                out.push((key.to_string(), val));
            }
        }
    }

    // Domain-extension AssetCatalogCompiler options are active only on their respective Apple
    // platform domains (`appletvos-shared`, `xros-shared`), resolved from the target's effective
    // SDK/platform (watchOS `ASSETCATALOG_COMPILER_COMPLICATION_NAME` is handled in Layer A above).
    let eff_platform = super::eligibility::effective_target_platform(target, platform);
    if matches!(eff_platform, ApplePlatform::TvOs | ApplePlatform::VisionOs)
        && let Some(val) =
            setting_values::scalar(s, "ASSETCATALOG_COMPILER_FLATTENED_APP_ICON_PATH")
    {
        out.push((
            "ASSETCATALOG_COMPILER_FLATTENED_APP_ICON_PATH".to_string(),
            val,
        ));
    }
    if eff_platform == ApplePlatform::TvOs {
        for key in [
            "ASSETCATALOG_COMPILER_LEADERBOARD_IDENTIFIER_PREFIX",
            "ASSETCATALOG_COMPILER_LEADERBOARD_SET_IDENTIFIER_PREFIX",
        ] {
            if let Some(val) = setting_values::scalar(s, key) {
                out.push((key.to_string(), val));
            }
        }
    }

    out
}

#[cfg(test)]
pub(crate) fn issues(target: &ResolvedPbxTarget, platform: ApplePlatform) -> Vec<(String, String)> {
    issues_for_developer_dir(target, platform, None)
}

#[cfg(test)]
#[path = "actool_settings_tests.rs"]
mod tests;
