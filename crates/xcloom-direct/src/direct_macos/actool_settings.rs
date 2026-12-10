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
    "ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS",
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

/// Evaluate admitted Layer A `AssetCatalogCompiler.xcspec` extra flags for `target`
/// (`ASSETCATALOG_OTHER_FLAGS`, `ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE`,
/// `ASSETCATALOG_COMPILER_SKIP_APP_STORE_DEPLOYMENT`, and
/// `ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS`), loading hash-certified rules scoped
/// to `developer_dir` (or the active Xcode when `None`).
///
/// Fails closed with `Err(issues)` on any invalid value, unresolved macro, uncertified rule, or
/// engine-owned flag inside `ASSETCATALOG_OTHER_FLAGS`, collecting EVERY issue deterministically
/// without short-circuiting.
pub(crate) fn extra_actool_flags_for_developer_dir(
    target: &ResolvedPbxTarget,
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
) -> Result<Vec<String>, Vec<(String, String)>> {
    let eff_platform = super::eligibility::effective_target_platform(target, platform);
    let rules = certified_rules_for_developer_dir(developer_dir);
    let (evaluated, mut issues) = rule_eval::evaluate_actool_layer_a(
        rules.as_deref(),
        LAYER_A_SETTINGS,
        &target.build_settings,
        eff_platform,
    );
    let mut out = Vec::new();
    for (name, tokens) in evaluated {
        if name == "ASSETCATALOG_OTHER_FLAGS"
            && let Err(bad) = validate_actool_other_flag_tokens(&tokens)
        {
            issues.push((name, bad));
            continue;
        }
        if name == "ASSETCATALOG_COMPILER_COMPLICATION_NAME"
            && let Some(val) = tokens.get(1)
            && val.starts_with('-')
        {
            issues.push((name, val.clone()));
            continue;
        }
        out.extend(tokens);
    }
    if issues.is_empty() {
        Ok(out)
    } else {
        Err(issues)
    }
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
mod tests {
    use super::*;
    use crate::direct_macos::eligibility::tests::target;

    #[test]
    fn standalone_icon_behavior_resolves_explicit_and_product_type_defaults() {
        let mut app = target(&[]);
        app.product_type = "com.apple.product-type.application".into();
        assert_eq!(
            standalone_icon_behavior(&app, ApplePlatform::IosSimulator),
            Ok(None)
        );

        let mut clip = target(&[]);
        clip.product_type = "com.apple.product-type.application.on-demand-install-capable".into();
        assert_eq!(
            standalone_icon_behavior(&clip, ApplePlatform::IosSimulator),
            Ok(Some("none"))
        );

        let mut appex = target(&[]);
        appex.product_type = "com.apple.product-type.app-extension".into();
        assert_eq!(
            standalone_icon_behavior(&appex, ApplePlatform::IosSimulator),
            Ok(Some("all"))
        );

        let mut msg_ext = target(&[]);
        msg_ext.product_type = "com.apple.product-type.app-extension.messages".into();
        assert_eq!(
            standalone_icon_behavior(&msg_ext, ApplePlatform::IosSimulator),
            Ok(None)
        );

        // Explicit setting overrides product-type default.
        let mut clip_override =
            target(&[("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", "all")]);
        clip_override.product_type =
            "com.apple.product-type.application.on-demand-install-capable".into();
        assert_eq!(
            standalone_icon_behavior(&clip_override, ApplePlatform::IosSimulator),
            Ok(Some("all"))
        );

        // Explicit `default` overrides app-extension `all`.
        let mut appex_default =
            target(&[("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", "default")]);
        appex_default.product_type = "com.apple.product-type.app-extension".into();
        assert_eq!(
            standalone_icon_behavior(&appex_default, ApplePlatform::IosSimulator),
            Ok(None)
        );

        // Evaluated empty string `""` (ambiguous between explicit `""` and evaluated
        // `$(inherited)`) stays `Ok(None)` on an Application (whose product-type default is
        // already `default`), and FAILS CLOSED (`Err`) on product types with a non-default
        // product-type default (App Clip `none`, App Extension `all`).
        let mut app_empty = target(&[("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", "")]);
        app_empty.product_type = "com.apple.product-type.application".into();
        assert_eq!(
            standalone_icon_behavior(&app_empty, ApplePlatform::IosSimulator),
            Ok(None)
        );
        let mut clip_empty = target(&[("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", "")]);
        clip_empty.product_type =
            "com.apple.product-type.application.on-demand-install-capable".into();
        assert!(
            standalone_icon_behavior(&clip_empty, ApplePlatform::IosSimulator).is_err(),
            "empty/inherited standalone icon behavior on App Clip must fail closed"
        );
        assert!(issues(&clip_empty, ApplePlatform::IosSimulator)
            .iter()
            .any(|(k, _)| k == "ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR"));
        let mut appex_empty = target(&[("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", "  ")]);
        appex_empty.product_type = "com.apple.product-type.app-extension".into();
        assert!(
            standalone_icon_behavior(&appex_empty, ApplePlatform::IosSimulator).is_err(),
            "empty/inherited standalone icon behavior on App Extension must fail closed"
        );
        let mut clip_inherited = target(&[(
            "ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR",
            "$(inherited)",
        )]);
        clip_inherited.product_type =
            "com.apple.product-type.application.on-demand-install-capable".into();
        assert_eq!(
            standalone_icon_behavior(&clip_inherited, ApplePlatform::IosSimulator),
            Ok(Some("none"))
        );

        // Invalid or unresolved values fail closed.
        for bad in ["bogus", "ALL", "$(CUSTOM_ICON_BEHAVIOR)"] {
            let t = target(&[("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", bad)]);
            assert_eq!(
                standalone_icon_behavior(&t, ApplePlatform::IosSimulator),
                Err(bad.to_string())
            );
            assert_eq!(
                issues(&t, ApplePlatform::IosSimulator),
                vec![(
                    "ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR".to_string(),
                    bad.to_string()
                )]
            );
        }
    }

    #[test]
    fn odr_guard_respects_product_type_defaults_and_catalog_tags() {
        let td = tempfile::tempdir().unwrap();
        let cat = td.path().join("Assets.xcassets");
        let img = cat.join("Level1.imageset");
        fs::create_dir_all(&img).unwrap();
        fs::write(
            cat.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(
            img.join("Contents.json"),
            r#"{"images":[],"info":{"author":"xcode","version":1},"properties":{"on-demand-resource-tags":["level1"]}}"#,
        )
        .unwrap();

        // iOS Application inherits ENABLE_ON_DEMAND_RESOURCES = $(__IS_NOT_MACOS) -> YES.
        let mut ios_app = target(&[]);
        ios_app.product_type = "com.apple.product-type.application".into();
        assert_eq!(
            enable_on_demand_resources_product_default(&ios_app, ApplePlatform::IosSimulator),
            Ok(true)
        );
        assert_eq!(
            enable_on_demand_resources_product_default(&ios_app, ApplePlatform::MacOs),
            Ok(false)
        );
        // Without ODR tags in catalogs, iOS app is eligible.
        assert!(issues(&ios_app, ApplePlatform::IosSimulator).is_empty());

        // With ODR tags in catalog, iOS app fails closed via product-type default; macOS app and
        // App Clip (both defaulting ENABLE_ON_DEMAND_RESOURCES = NO) stay eligible.
        ios_app
            .resources
            .push(PbxResourceItem::XcAssets(cat.clone()));
        assert_eq!(
            issues(&ios_app, ApplePlatform::IosSimulator),
            vec![(
                "ENABLE_ON_DEMAND_RESOURCES".to_string(),
                "YES (product-type default with on-demand-resource-tags)".to_string()
            )]
        );
        assert!(issues(&ios_app, ApplePlatform::MacOs).is_empty());

        let mut clip = target(&[]);
        clip.product_type = "com.apple.product-type.application.on-demand-install-capable".into();
        clip.resources.push(PbxResourceItem::XcAssets(cat.clone()));
        assert_eq!(
            enable_on_demand_resources_product_default(&clip, ApplePlatform::IosSimulator),
            Ok(false)
        );
        assert!(issues(&clip, ApplePlatform::IosSimulator).is_empty());

        // Explicitly setting ENABLE_ON_DEMAND_RESOURCES = NO silences the product-type default
        // and suppresses ODR install/prefetch tag lists.
        let mut ios_app_disabled = target(&[
            ("ENABLE_ON_DEMAND_RESOURCES", "NO"),
            ("ON_DEMAND_RESOURCES_INITIAL_INSTALL_TAGS", "level1"),
            ("ON_DEMAND_RESOURCES_PREFETCH_ORDER", "level1"),
        ]);
        ios_app_disabled.product_type = "com.apple.product-type.application".into();
        ios_app_disabled
            .resources
            .push(PbxResourceItem::XcAssets(cat.clone()));
        assert!(issues(&ios_app_disabled, ApplePlatform::IosSimulator).is_empty());

        // `ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES = NO` silences ONLY the catalog-level
        // tag scan on the product-type default; explicit `ENABLE_ON_DEMAND_RESOURCES = YES` (or
        // invalid) and ODR initial-install/prefetch tag lists are still evaluated and reported.
        let mut actool_odr_off_default_app =
            target(&[("ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES", "NO")]);
        actool_odr_off_default_app.product_type = "com.apple.product-type.application".into();
        actool_odr_off_default_app
            .resources
            .push(PbxResourceItem::XcAssets(cat.clone()));
        assert!(issues(&actool_odr_off_default_app, ApplePlatform::IosSimulator).is_empty());

        let mut actool_off_but_odr_on = target(&[
            ("ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES", "NO"),
            ("ENABLE_ON_DEMAND_RESOURCES", "YES"),
            ("ON_DEMAND_RESOURCES_INITIAL_INSTALL_TAGS", "level1"),
            ("ON_DEMAND_RESOURCES_PREFETCH_ORDER", "level1"),
        ]);
        actool_off_but_odr_on.product_type = "com.apple.product-type.application".into();
        let combined_issues = issues(&actool_off_but_odr_on, ApplePlatform::IosSimulator);
        assert!(
            combined_issues
                .iter()
                .any(|(k, _)| k == "ENABLE_ON_DEMAND_RESOURCES"),
            "ENABLE_ON_DEMAND_RESOURCES=YES must still fail closed when ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES=NO: {combined_issues:?}"
        );
        assert!(
            combined_issues
                .iter()
                .any(|(k, _)| k == "ON_DEMAND_RESOURCES_INITIAL_INSTALL_TAGS")
                && combined_issues
                    .iter()
                    .any(|(k, _)| k == "ON_DEMAND_RESOURCES_PREFETCH_ORDER"),
            "ODR tag lists must still fail closed unless ENABLE_ON_DEMAND_RESOURCES=NO: {combined_issues:?}"
        );

        let actool_off_bad_odr = target(&[
            ("ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES", "NO"),
            ("ENABLE_ON_DEMAND_RESOURCES", "bogus"),
        ]);
        assert!(issues(&actool_off_bad_odr, ApplePlatform::IosSimulator)
            .iter()
            .any(|(k, v)| k == "ENABLE_ON_DEMAND_RESOURCES" && v == "bogus"));

        // Tagged `.spriteatlas` (via `target.sprite_atlases`) and lowercase `contents.json` are
        // both scanned and fail closed under the iOS Application product-type default.
        let atlas = td.path().join("Sprites.spriteatlas");
        fs::create_dir_all(&atlas).unwrap();
        fs::write(
            atlas.join("contents.json"),
            r#"{"info":{"author":"xcode","version":1},"properties":{"on-demand-resource-tags":["sprites"]}}"#,
        )
        .unwrap();
        let mut atlas_app = target(&[]);
        atlas_app.product_type = "com.apple.product-type.application".into();
        atlas_app.sprite_atlases.push(atlas);
        assert_eq!(
            issues(&atlas_app, ApplePlatform::IosSimulator),
            vec![(
                "ENABLE_ON_DEMAND_RESOURCES".to_string(),
                "YES (product-type default with on-demand-resource-tags)".to_string()
            )]
        );
        let _ = cat;
    }

    #[test]
    fn odr_tag_scanner_fails_closed_on_fifo_oversized_symlink_depth_and_unicode_escapes() {
        use std::time::Duration;

        // 1. JSON Unicode escape (`on\u002ddemand-resource-tags`) is detected.
        let td = tempfile::tempdir().unwrap();
        let unicode_cat = td.path().join("Unicode.xcassets");
        let ds = unicode_cat.join("Pack.dataset");
        fs::create_dir_all(&ds).unwrap();
        fs::write(
            unicode_cat.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(
            ds.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1},"properties":{"on\u002ddemand-resource-tags":["pack-a"]}}"#,
        )
        .unwrap();
        let mut t_unicode = target(&[]);
        t_unicode
            .resources
            .push(PbxResourceItem::XcAssets(unicode_cat));
        assert!(target_xcassets_have_odr_tags(&t_unicode));

        // 2. Oversized Contents.json (> MAX_CONTENTS_JSON_BYTES) fails closed.
        let big_cat = td.path().join("Big.xcassets");
        fs::create_dir_all(&big_cat).unwrap();
        let big_bytes = vec![b' '; (MAX_CONTENTS_JSON_BYTES as usize) + 16];
        fs::write(big_cat.join("Contents.json"), big_bytes).unwrap();
        let mut t_big = target(&[]);
        t_big.resources.push(PbxResourceItem::XcAssets(big_cat));
        assert!(target_xcassets_have_odr_tags(&t_big));

        // 3. Excessive nesting (> MAX_XCASSETS_WALK_DEPTH) fails closed.
        let deep_cat = td.path().join("Deep.xcassets");
        let mut cur = deep_cat.clone();
        for i in 0..=(MAX_XCASSETS_WALK_DEPTH + 1) {
            cur = cur.join(format!("d{i}"));
        }
        fs::create_dir_all(&cur).unwrap();
        let mut t_deep = target(&[]);
        t_deep.resources.push(PbxResourceItem::XcAssets(deep_cat));
        assert!(target_xcassets_have_odr_tags(&t_deep));

        // 4. FIFO and symlinked entries fail closed without hanging.
        #[cfg(unix)]
        {
            let fifo_cat = td.path().join("Fifo.xcassets");
            let fifo_ds = fifo_cat.join("Pipe.dataset");
            fs::create_dir_all(&fifo_ds).unwrap();
            xcloom_test_support::mkfifo(&fifo_ds.join("Contents.json"));
            let mut t_fifo = target(&[]);
            t_fifo.resources.push(PbxResourceItem::XcAssets(fifo_cat));
            let res = xcloom_test_support::hang_guard(
                Duration::from_secs(30),
                "target_xcassets_have_odr_tags on FIFO Contents.json",
                move || target_xcassets_have_odr_tags(&t_fifo),
            );
            assert!(res, "FIFO Contents.json must fail closed without hanging");

            let sym_cat = td.path().join("Sym.xcassets");
            fs::create_dir_all(&sym_cat).unwrap();
            let real_dir = td.path().join("OutsideDir");
            fs::create_dir_all(&real_dir).unwrap();
            std::os::unix::fs::symlink(&real_dir, sym_cat.join("LinkedGroup")).unwrap();
            let mut t_sym = target(&[]);
            t_sym.resources.push(PbxResourceItem::XcAssets(sym_cat));
            assert!(
                target_xcassets_have_odr_tags(&t_sym),
                "symlinked subdir inside .xcassets must fail closed"
            );

            // Symlinked `Contents.json` fails closed.
            let sym_json_cat = td.path().join("SymJson.xcassets");
            fs::create_dir_all(&sym_json_cat).unwrap();
            let outside_json = td.path().join("outside.json");
            fs::write(&outside_json, r#"{"info":{"author":"xcode","version":1}}"#).unwrap();
            std::os::unix::fs::symlink(&outside_json, sym_json_cat.join("Contents.json")).unwrap();
            let mut t_sym_json = target(&[]);
            t_sym_json
                .resources
                .push(PbxResourceItem::XcAssets(sym_json_cat));
            assert!(
                target_xcassets_have_odr_tags(&t_sym_json),
                "symlinked Contents.json must fail closed"
            );

            // Ordinary symlinked asset file (e.g. `.png` inside an `.imageset`) is allowed.
            let sym_png_cat = td.path().join("SymPng.xcassets");
            let img_set = sym_png_cat.join("Logo.imageset");
            fs::create_dir_all(&img_set).unwrap();
            fs::write(
                sym_png_cat.join("Contents.json"),
                r#"{"info":{"author":"xcode","version":1}}"#,
            )
            .unwrap();
            fs::write(
                img_set.join("Contents.json"),
                r#"{"images":[{"filename":"logo.png","idiom":"universal"}],"info":{"author":"xcode","version":1}}"#,
            )
            .unwrap();
            let shared_png = td.path().join("shared-logo.png");
            fs::write(&shared_png, b"fake-png-bytes").unwrap();
            std::os::unix::fs::symlink(&shared_png, img_set.join("logo.png")).unwrap();
            let mut t_sym_png = target(&[]);
            t_sym_png
                .resources
                .push(PbxResourceItem::XcAssets(sym_png_cat));
            assert!(
                !target_xcassets_have_odr_tags(&t_sym_png),
                "ordinary symlinked .png inside .imageset must not fail closed"
            );
        }
    }

    #[test]
    fn assetcatalog_other_flags_admits_safe_flags_and_denies_engine_owned_flags() {
        assert_eq!(LAYER_A_SETTINGS, rule_eval::ACTOOL_LAYER_A_CANONICAL_ORDER);
        // Verify ENGINE_OWNED_ACTOOL_FLAGS stays strictly sorted and deduplicated.
        for pair in ENGINE_OWNED_ACTOOL_FLAGS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "ENGINE_OWNED_ACTOOL_FLAGS must be strictly sorted/unique: {} vs {}",
                pair[0],
                pair[1]
            );
        }

        // Home Assistant's exact `ASSETCATALOG_OTHER_FLAGS` passes cleanly.
        let ha = target(&[(
            "ASSETCATALOG_OTHER_FLAGS",
            "$(inherited) --enable-icon-stack-fallback-generation=disabled",
        )]);
        assert_eq!(
            extra_actool_flags(&ha),
            Ok(vec![
                "--enable-icon-stack-fallback-generation=disabled".to_string()
            ])
        );
        assert!(issues(&ha, ApplePlatform::IosSimulator).is_empty());

        // Two-token form for a known value-taking flag + non-path value is admitted, and a
        // standalone no-value flag is admitted.
        let two_tok = target(&[(
            "ASSETCATALOG_OTHER_FLAGS",
            "--enable-icon-stack-fallback-generation disabled --some-bool-toggle",
        )]);
        assert_eq!(
            extra_actool_flags(&two_tok),
            Ok(vec![
                "--enable-icon-stack-fallback-generation".to_string(),
                "disabled".to_string(),
                "--some-bool-toggle".to_string(),
            ])
        );

        // Every engine-owned/printing/daemon-IPC flag, malformed flag (`-`, `--`, uppercase),
        // positional arg after a non-value flag, dangling value flag, response file, unresolved
        // macro, or case-insensitive external path/extension fails closed.
        for bad in [
            "--compile /tmp/x",
            "--compile=/tmp/x",
            "--car-filename Custom.car",
            "--dump-assets",
            "--print-asset-tag-combinations",
            "--print-diagnostic-categories",
            "--quit",
            "--quit-all-idle-servers",
            "--clear-shared-memory",
            "--show-shared-memory",
            "--bundle Foo",
            "--environment KEY=VAL",
            "--persona default",
            "--sending-client-environment",
            "--include-language en",
            "--export-build-intermediary /tmp/x",
            "--output-partial-info-plist /tmp/p.plist",
            "--output-format xml1",
            "--errors",
            "--warnings",
            "--notices",
            "--app-icon OtherIcon",
            "--accent-color Red",
            "--widget-background-color Blue",
            "--platform iphoneos",
            "--minimum-deployment-target 16.0",
            "--target-device ipad",
            "--enable-on-demand-resources YES",
            "--asset-pack-output-specifications /tmp/odr.plist",
            "--output-info-plist /tmp/info.plist",
            "--generate-swift-asset-symbols /tmp/Symbols.swift",
            "--generate-objc-asset-symbols /tmp/Symbols",
            "--export-dependency-info /tmp/dep.txt",
            "-",
            "--",
            "-- ExtraCatalog",
            "---weird",
            "-x",
            "--COMPILE=/tmp/x",
            "--custom-flag=",
            "--unknown-bool-flag PositionalCatalog",
            "--enable-icon-stack-fallback-generation",
            "--enable-icon-stack-fallback-generation --another-flag",
            "@extra.rsp",
            "$(UNRESOLVED_ACTOOL_FLAG)",
            "/tmp/Extra.xcassets",
            "--custom-flag=/tmp/secret.plist",
            "--custom-flag=../outside.json",
            "--custom-flag=ASSETS.XCASSETS",
            "--custom-flag=Info.PLIST",
            "--custom-flag=data.JSON",
            "--custom-flag=App.ICON",
            "--custom-flag=Sprites.SPRITEATLAS",
            "--custom-flag=Pack.XCSTICKERS",
            "--custom-flag=Assets.CAR",
            "--custom-flag=Symbols.SWIFT",
            "--custom-flag=Header.H",
            "--custom-flag=Impl.M",
            "--custom-flag=Localizable.STRINGS",
            "--custom-flag=notes.TXT",
            "--custom-flag=deps.D",
            "--custom-flag=.",
            "--custom-flag=~",
        ] {
            let t = target(&[("ASSETCATALOG_OTHER_FLAGS", bad)]);
            assert!(
                extra_actool_flags(&t).is_err(),
                "ASSETCATALOG_OTHER_FLAGS={bad:?} must fail closed"
            );
            let iss = issues(&t, ApplePlatform::IosSimulator);
            assert!(
                iss.iter().any(|(k, _)| k == "ASSETCATALOG_OTHER_FLAGS"),
                "ASSETCATALOG_OTHER_FLAGS={bad:?} must report an issue: {iss:?}"
            );
        }

        // Invalid values and explicit `""` on default-YES / non-empty-default Layer A AssetCatalog
        // options fail closed too.
        for (k, bad) in [
            ("ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE", "turbo"),
            ("ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE", ""),
            ("ASSETCATALOG_COMPILER_SKIP_APP_STORE_DEPLOYMENT", "MAYBE"),
            (
                "ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS",
                "$(UNRESOLVED)",
            ),
            ("ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS", ""),
        ] {
            let t = target(&[(k, bad)]);
            assert!(
                issues(&t, ApplePlatform::IosSimulator)
                    .iter()
                    .any(|(ik, _)| ik == k),
                "{k}={bad:?} must fail closed"
            );
        }

        // Collecting issues across multiple Layer A AssetCatalog options MUST NOT short-circuit
        // on the first failure (both invalid mode AND denied `ASSETCATALOG_OTHER_FLAGS` reported).
        let multi = target(&[
            ("ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE", "turbo"),
            ("ASSETCATALOG_OTHER_FLAGS", "--compile /tmp/x"),
        ]);
        let multi_issues = issues(&multi, ApplePlatform::IosSimulator);
        assert!(
            multi_issues
                .iter()
                .any(|(k, _)| k == "ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE")
                && multi_issues
                    .iter()
                    .any(|(k, _)| k == "ASSETCATALOG_OTHER_FLAGS"),
            "expected both issues without short-circuit: {multi_issues:?}"
        );
    }
}
