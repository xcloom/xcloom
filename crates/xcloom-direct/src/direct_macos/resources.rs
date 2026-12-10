use super::*;
use crate::pbxproj_build::{
    compile_xcstrings_to_lproj, display_rel, ensure_safe_bundle_leaf_name, unique_cache_tmp_path,
};
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value as PlistValue};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_sign::write_entitlements_plist_file;

pub(super) struct ActoolResult {
    #[allow(dead_code)]
    pub(super) key: String,
    pub(super) partial_info_plist: Dictionary,
    pub(super) generated_symbols_swift: Option<PathBuf>,
}

/// Whether `actool --generate-swift-asset-symbols` should run for this target.
/// Matches Xcode `AssetCatalogCompiler.xcspec`: `ASSETCATALOG_COMPILER_GENERATE_ASSET_SYMBOLS`
/// defaults to `YES` when unset, and is disabled when explicitly empty, `NO`, `0`, or `false`.
pub(super) fn target_generates_swift_asset_symbols(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
) -> bool {
    target
        .build_settings
        .get("ASSETCATALOG_COMPILER_GENERATE_ASSET_SYMBOLS")
        .map(|v| {
            let t = v.trim();
            !t.is_empty()
                && !t.eq_ignore_ascii_case("NO")
                && t != "0"
                && !t.eq_ignore_ascii_case("false")
        })
        .unwrap_or(true)
}

/// Whether `actool --generate-swift-asset-symbol-extensions` should emit SwiftUI/UIKit/AppKit
/// framework extensions in addition to `ColorResource`/`ImageResource`.
/// Matches Xcode `AssetCatalogCompiler.xcspec`:
/// `ASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS` defaults to `NO` (enabled only
/// when explicitly `YES`/`1`/`true`).
pub(super) fn target_generates_swift_asset_symbol_extensions(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
) -> bool {
    target
        .build_settings
        .get("ASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS")
        .is_some_and(|v| {
            let t = v.trim();
            t.eq_ignore_ascii_case("YES") || t == "1" || t.eq_ignore_ascii_case("true")
        })
}

pub(super) fn target_generates_string_catalog_symbols(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
) -> bool {
    target
        .build_settings
        .get("STRING_CATALOG_GENERATE_SYMBOLS")
        .is_some_and(|v| {
            let t = v.trim();
            t.eq_ignore_ascii_case("YES") || t == "1" || t.eq_ignore_ascii_case("true")
        })
}

pub(super) fn target_xcstrings_files(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for item in &target.resources {
        if let crate::pbxproj_build::PbxResourceItem::XcStrings(p) = item
            && p.is_file()
            && !out.contains(p)
        {
            out.push(p.clone());
        }
    }
    out
}

pub(crate) fn resolve_asset_catalog_optimization(
    build_settings: &BTreeMap<String, String>,
) -> Option<&'static str> {
    let raw = build_settings
        .get("ASSETCATALOG_COMPILER_OPTIMIZATION")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())?;
    match raw.to_ascii_lowercase().as_str() {
        "space" => Some("space"),
        "time" => Some("time"),
        _ => None,
    }
}

/// Resolve the effective `--app-icon` name for a target:
/// 1. Explicit `ASSETCATALOG_COMPILER_APPICON_NAME` build setting when non-empty.
/// 2. For application / watch-app / App Clip / Messages targets containing an Xcode 26/27
///    layered `.icon` (`wrapper.icon`) bundle without an explicit setting, infer the icon stem
///    (preferring `"AppIcon"`, else the single `.icon` bundle stem) so `actool --app-icon`
///    always compiles `Assets.car` + loose icon PNGs + `CFBundleIcons` partial Info.plist.
pub(crate) fn resolve_target_app_icon_name(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
    catalogs: &[PathBuf],
) -> Option<String> {
    if let Some(explicit) = target
        .build_settings
        .get("ASSETCATALOG_COMPILER_APPICON_NAME")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(explicit.to_string());
    }
    let is_app_like = target.product_type == "com.apple.product-type.application"
        || target.is_watch_app()
        || target.is_app_clip()
        || target.is_messages_app();
    if !is_app_like {
        return None;
    }
    let icon_stems: Vec<String> = catalogs
        .iter()
        .filter(|c| {
            c.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("icon"))
        })
        .filter_map(|c| c.file_stem().and_then(|s| s.to_str()))
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
        .collect();
    if let Some(app_icon) = icon_stems
        .iter()
        .find(|s| s.eq_ignore_ascii_case("AppIcon"))
    {
        return Some(app_icon.clone());
    }
    if icon_stems.len() == 1 {
        return Some(icon_stems[0].clone());
    }
    None
}

/// Resolve alternate app icon settings for a target:
/// - `ASSETCATALOG_COMPILER_INCLUDE_ALL_APPICON_ASSETS = YES|1|true` -> `include_all = true`
/// - `ASSETCATALOG_COMPILER_ALTERNATE_APPICON_NAMES` -> sorted, deduplicated list of alternate
///   icon names (space- or comma-separated, matching Xcode's `actool --alternate-app-icon`).
pub(crate) fn resolve_target_alternate_app_icons(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
    catalogs: &[PathBuf],
) -> (bool, Vec<String>) {
    let include_all = target
        .build_settings
        .get("ASSETCATALOG_COMPILER_INCLUDE_ALL_APPICON_ASSETS")
        .is_some_and(|v| {
            let t = v.trim();
            t.eq_ignore_ascii_case("YES") || t == "1" || t.eq_ignore_ascii_case("true")
        });
    let primary_icon = resolve_target_app_icon_name(target, catalogs);
    let mut names: BTreeSet<String> = BTreeSet::new();
    if let Some(raw) = target
        .build_settings
        .get("ASSETCATALOG_COMPILER_ALTERNATE_APPICON_NAMES")
    {
        let normalized = raw.replace(',', " ");
        let tokens = crate::pbxproj_build::split_shell_words(&normalized);
        for tok in tokens {
            let trimmed = tok.trim();
            if trimmed.is_empty() || primary_icon.as_deref() == Some(trimmed) {
                continue;
            }
            if catalogs.is_empty()
                || xcloom_car::catalog_contains_named_set(catalogs, trimmed, "appiconset")
            {
                names.insert(trimmed.to_string());
            }
        }
    }
    (include_all, names.into_iter().collect())
}

pub(super) struct ActoolRequest<'a> {
    pub(super) catalogs: &'a [PathBuf],
    pub(super) source_root: &'a Path,
    pub(super) dest_bundle_dir: Option<&'a Path>,
    pub(super) min_os: &'a str,
    pub(super) app_icon_name: Option<&'a str>,
    pub(super) accent_color_name: Option<&'a str>,
    pub(super) widget_bg_color_name: Option<&'a str>,
    pub(super) device_families: &'a [String],
    pub(super) dev_lang: &'a str,
    /// Generate `GeneratedAssetSymbols.swift` via `actool --generate-swift-asset-symbols`.
    /// Enabled by default for Xcode native targets (gated by
    /// `ASSETCATALOG_COMPILER_GENERATE_ASSET_SYMBOLS`) and for SwiftPM targets containing Swift
    /// sources and `.xcassets` catalogs (with `generate_swift_asset_symbol_extensions: false`,
    /// matching Xcode's SwiftPM `actool` invocation).
    pub(super) generate_swift_asset_symbols: bool,
    /// Value forwarded to `actool --generate-swift-asset-symbol-extensions` (`YES` or `NO`).
    /// Xcode native targets default to `false` (controlled by
    /// `ASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS`).
    pub(super) generate_swift_asset_symbol_extensions: bool,
    /// Optional `ASSETCATALOG_COMPILER_OPTIMIZATION` mode (`"space"` or `"time"`).
    pub(super) asset_optimization: Option<&'a str>,
}

fn resolve_catalog_named_set<'a>(
    catalogs: &[PathBuf],
    raw_name: Option<&'a str>,
    suffix: &str,
) -> Option<&'a str> {
    let trimmed = raw_name.map(str::trim).filter(|s| !s.is_empty())?;
    xcloom_car::catalog_contains_named_set(catalogs, trimmed, suffix).then_some(trimmed)
}

pub(super) fn resolve_catalog_app_icon<'a>(
    catalogs: &[PathBuf],
    raw_name: Option<&'a str>,
) -> Option<&'a str> {
    let trimmed = raw_name.map(str::trim).filter(|s| !s.is_empty())?;
    xcloom_car::APP_ICON_SET_DIR_EXTS
        .iter()
        .any(|ext| xcloom_car::catalog_contains_named_set(catalogs, trimmed, ext))
        .then_some(trimmed)
}

/// Whether `catalogs` contain a resolved primary app icon or any app-icon set directory matching
/// [`xcloom_car::APP_ICON_SET_DIR_EXTS`] (`*.appiconset`, `*.stickersiconset`, `*.brandassets`,
/// `*.iconstack`, `*.solidimagestack`). Used to decide when
/// `ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR = all|none` must delegate to Apple `actool`
/// instead of `xcloom-car` (iconless catalogs such as color-only widget extensions are unaffected
/// by `--standalone-icon-behavior` and stay on the `xcloom-car` fast path). Fails closed (`true`,
/// delegating to `actool`) on unreadable directories, excessive nesting (`> 16`), or symlinked
/// directories.
pub(super) fn catalogs_contain_any_app_icon(
    catalogs: &[PathBuf],
    app_icon_name: Option<&str>,
) -> bool {
    if resolve_catalog_app_icon(catalogs, app_icon_name).is_some() {
        return true;
    }
    fn walk(dir: &Path, depth: usize) -> bool {
        if depth > 16 {
            return true;
        }
        let Ok(rd) = fs::read_dir(dir) else {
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
            if ft.is_symlink() {
                // Ordinary symlinked asset files (e.g. a symlinked `.png`) cannot be an app-icon
                // set directory; symlinked directories and broken/non-regular symlinks fail closed.
                if !fs::metadata(&path).is_ok_and(|m| m.is_file()) {
                    return true;
                }
                continue;
            }
            if !ft.is_dir() {
                continue;
            }
            if let Some(ext) = path.extension().and_then(|s| s.to_str())
                && xcloom_car::APP_ICON_SET_DIR_EXTS
                    .iter()
                    .any(|want| ext.eq_ignore_ascii_case(want))
            {
                return true;
            }
            if walk(&path, depth + 1) {
                return true;
            }
        }
        false
    }
    catalogs.iter().any(|c| match fs::symlink_metadata(c) {
        Ok(meta) if meta.file_type().is_symlink() => true,
        Ok(meta) if meta.is_dir() => walk(c, 0),
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    })
}

fn resolve_catalog_color<'a>(catalogs: &[PathBuf], raw_name: Option<&'a str>) -> Option<&'a str> {
    resolve_catalog_named_set(catalogs, raw_name, "colorset")
}

fn rust_car_fast_path_enabled() -> bool {
    !std::env::var("XCLOOM_DIRECT_USE_RUST_CAR")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off"
            )
        })
}

#[cfg(test)]
pub(super) fn try_compile_xcassets_with_rust_car(
    req: &ActoolRequest<'_>,
    include_all_app_icons: bool,
    alternate_app_icon_names: &[String],
    standalone_icon_behavior: Option<&str>,
    stage_out: &Path,
    stage_partial: &Path,
    platform: ApplePlatform,
) -> bool {
    if resolve_actool_backend_tag(
        req.catalogs,
        req.app_icon_name,
        req.asset_optimization,
        standalone_icon_behavior,
        &[],
    ) != "rust-car"
    {
        return false;
    }
    try_compile_xcassets_with_rust_car_selected(
        req,
        include_all_app_icons,
        alternate_app_icon_names,
        stage_out,
        stage_partial,
        xcloom_core::config::SdkTarget::from_platform(platform),
    )
}

fn try_compile_xcassets_with_rust_car_selected(
    req: &ActoolRequest<'_>,
    include_all_app_icons: bool,
    alternate_app_icon_names: &[String],
    stage_out: &Path,
    stage_partial: &Path,
    sdk_target: xcloom_core::config::SdkTarget,
) -> bool {
    let catalogs = req.catalogs;
    let resolved_app_icon =
        resolve_catalog_named_set(catalogs, req.app_icon_name, "appiconset").map(str::to_string);
    let opts = xcloom_car::CompileXcassetsOptions {
        platform: sdk_target.sdk_platform_name().to_string(),
        minimum_deployment_target: req.min_os.to_string(),
        app_icon_name: resolved_app_icon,
    };
    let t_car = std::time::Instant::now();
    match xcloom_car::compile_xcassets_multi_with_icon_policy(
        catalogs,
        stage_out,
        &opts,
        false,
        xcloom_car::AppIconCompilePolicy {
            include_all_app_icons,
            alternate_app_icon_names,
            auto_detect_primary_icon: false,
        },
    ) {
        Ok(compiled) => {
            if crate::direct_profile_enabled() {
                eprintln!(
                    "[direct-profile] xcassets mode=rust-car catalogs={} renditions={} ms={}",
                    catalogs.len(),
                    compiled.rendition_count,
                    t_car.elapsed().as_millis()
                );
            }
            let mut partial = compiled.partial_info_plist;
            if let Some(accent) = resolve_catalog_color(catalogs, req.accent_color_name) {
                partial.insert(
                    "NSAccentColorName".to_string(),
                    PlistValue::String(accent.to_string()),
                );
            }
            if let Some(wbg) = resolve_catalog_color(catalogs, req.widget_bg_color_name) {
                partial.insert(
                    "NSWidgetBackgroundColorName".to_string(),
                    PlistValue::String(wbg.to_string()),
                );
            }
            if write_entitlements_plist_file(stage_partial, &partial).is_ok() {
                true
            } else {
                let _ = fs::remove_dir_all(stage_out);
                let _ = fs::create_dir_all(stage_out);
                let _ = fs::remove_file(stage_partial);
                false
            }
        }
        Err(err) => {
            if crate::direct_profile_enabled() {
                let first_line = err.to_string().lines().next().unwrap_or("").to_string();
                eprintln!(
                    "[direct-profile] xcassets mode=actool-fallback catalogs={} probe_ms={} reason={}",
                    catalogs.len(),
                    t_car.elapsed().as_millis(),
                    first_line
                );
            }
            // Clean any partial outputs before falling back cleanly to Apple `actool`.
            let _ = fs::remove_dir_all(stage_out);
            let _ = fs::create_dir_all(stage_out);
            let _ = fs::remove_file(stage_partial);
            false
        }
    }
}

/// Single canonical backend selector shared by CAS key construction and catalog execution so each
/// compile walks `.xcassets` at most once.
///
/// Delegates `ASSETCATALOG_COMPILER_OPTIMIZATION=space` (Release size parity via deepmap2/HEVC),
/// non-default `ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR` (`all`/`none`) on catalogs with
/// an app icon (which changes loose PNG emission and `CFBundleIconFiles` in partial Info.plist),
/// non-empty Layer A `actool` extra flags (`ASSETCATALOG_OTHER_FLAGS`,
/// `ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE`, etc.), and any non-`.xcassets` catalog (`.icon`
/// Icon Composer bundles, `.xcstickers`, `.spriteatlas`) directly to Apple `actool` so output
/// matches Xcode exactly.
pub(super) fn resolve_actool_backend_tag(
    catalogs: &[PathBuf],
    app_icon_name: Option<&str>,
    asset_optimization: Option<&str>,
    standalone_icon_behavior: Option<&str>,
    extra_flags: &[String],
) -> &'static str {
    if !rust_car_fast_path_enabled()
        || asset_optimization == Some("space")
        || !extra_flags.is_empty()
    {
        return "actool";
    }
    let all_xcassets = catalogs.iter().all(|c| {
        c.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xcassets"))
    });
    if !all_xcassets {
        return "actool";
    }
    if standalone_icon_behavior.is_some() && catalogs_contain_any_app_icon(catalogs, app_icon_name)
    {
        return "actool";
    }
    "rust-car"
}

pub(super) fn fold_standalone_icon_behavior_into_actool_key(
    base_key: String,
    standalone_icon_behavior: Option<&str>,
) -> String {
    let Some(behavior) = standalone_icon_behavior
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "default")
    else {
        return base_key;
    };
    let mut h = Sha256::new();
    h.update(b"xcloom-actool-standalone-icon-v1\0");
    h.update(base_key.as_bytes());
    h.update(b"\0");
    h.update(behavior.as_bytes());
    hex::encode(h.finalize())
}

pub(super) fn fold_alternate_icons_into_actool_key(
    base_key: String,
    include_all_app_icons: bool,
    alternate_app_icon_names: &[String],
) -> String {
    if !include_all_app_icons && alternate_app_icon_names.is_empty() {
        return base_key;
    }
    let mut h = Sha256::new();
    h.update(b"xcloom-actool-alt-icons-v1\0");
    h.update(base_key.as_bytes());
    h.update(b"\0");
    h.update([u8::from(include_all_app_icons)]);
    let mut sorted: Vec<&str> = alternate_app_icon_names
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    sorted.sort_unstable();
    sorted.dedup();
    for name in sorted {
        h.update(b"\0");
        h.update(name.as_bytes());
    }
    hex::encode(h.finalize())
}

#[cfg(test)]
pub(super) fn build_actool_compile_args(
    req: &ActoolRequest<'_>,
    platform: ApplePlatform,
    stage_out: &Path,
    stage_partial: &Path,
    include_all_app_icons: bool,
    effective_alt_icons: &[String],
    standalone_icon_behavior: Option<&str>,
) -> Vec<String> {
    let opts = TargetActoolIconOptions {
        include_all_app_icons,
        alternate_app_icon_names: effective_alt_icons.to_vec(),
        standalone_icon_behavior: standalone_icon_behavior.map(str::to_string),
        extra_flags: Vec::new(),
    };
    build_actool_compile_args_for_options(
        req,
        xcloom_core::config::SdkTarget::from_platform(platform),
        stage_out,
        stage_partial,
        &opts,
    )
}

pub(super) fn build_actool_compile_args_for_options(
    req: &ActoolRequest<'_>,
    sdk_target: xcloom_core::config::SdkTarget,
    stage_out: &Path,
    stage_partial: &Path,
    opts: &TargetActoolIconOptions,
) -> Vec<String> {
    let mut compile_args = vec![
        "--compile".to_string(),
        stage_out.display().to_string(),
        "--platform".to_string(),
        sdk_target.sdk_platform_name().to_string(),
        "--minimum-deployment-target".to_string(),
        req.min_os.to_string(),
        "--output-partial-info-plist".to_string(),
        stage_partial.display().to_string(),
    ];
    // Matches Xcode platform defaults: MacOSX.platform sets COMPRESS_PNG_FILES = NO while
    // embedded platforms (iOS/tvOS/watchOS/visionOS) default to YES (`CopyPNGFile.xcspec`).
    if sdk_target.platform != ApplePlatform::MacOs {
        compile_args.push("--compress-pngs".to_string());
    }
    compile_args.extend([
        "--enable-on-demand-resources".to_string(),
        "NO".to_string(),
        "--development-region".to_string(),
        req.dev_lang.to_string(),
        "--notices".to_string(),
        "--warnings".to_string(),
        "--errors".to_string(),
        "--output-format".to_string(),
        "human-readable-text".to_string(),
    ]);
    if let Some(opt) = req.asset_optimization {
        compile_args.push("--optimization".to_string());
        compile_args.push(opt.to_string());
    }
    if let Some(behavior) = opts
        .standalone_icon_behavior
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "default")
    {
        compile_args.push("--standalone-icon-behavior".to_string());
        compile_args.push(behavior.to_string());
    }
    for dev in req.device_families {
        compile_args.push("--target-device".into());
        compile_args.push(dev.clone());
    }
    if let Some(icon) = resolve_catalog_app_icon(req.catalogs, req.app_icon_name) {
        compile_args.push("--app-icon".into());
        compile_args.push(icon.to_string());
    }
    if opts.include_all_app_icons {
        compile_args.push("--include-all-app-icons".into());
    }
    for alt_icon in &opts.alternate_app_icon_names {
        compile_args.push("--alternate-app-icon".into());
        compile_args.push(alt_icon.clone());
    }
    if let Some(accent) = resolve_catalog_color(req.catalogs, req.accent_color_name) {
        compile_args.push("--accent-color".into());
        compile_args.push(accent.to_string());
    }
    if let Some(wbg) = resolve_catalog_color(req.catalogs, req.widget_bg_color_name) {
        compile_args.push("--widget-background-color".into());
        compile_args.push(wbg.to_string());
    }
    compile_args.extend(opts.extra_flags.iter().cloned());
    for cat in req.catalogs {
        compile_args.push(cat.display().to_string());
    }
    compile_args
}

/// Oracle-only helper calling [`resolve_target_actool_icon_options`] and
/// [`build_actool_compile_args_for_options`] directly for real-`xcodebuild` T1 differential tests.
#[cfg(feature = "oracle-tests")]
pub fn oracle_build_actool_compile_args(
    settings: &std::collections::BTreeMap<String, String>,
    catalog: &Path,
    platform: ApplePlatform,
) -> Vec<String> {
    let target = super::objc_fw::oracle_minimal_target(
        settings,
        vec![crate::pbxproj_build::PbxResourceItem::XcAssets(
            catalog.to_path_buf(),
        )],
    );
    let catalogs = vec![catalog.to_path_buf()];
    let icon_opts = resolve_target_actool_icon_options(&target, &catalogs, platform);
    let device_families = vec!["iphone".to_string()];
    let req = ActoolRequest {
        catalogs: &catalogs,
        source_root: catalog.parent().unwrap_or_else(|| Path::new("/tmp")),
        app_icon_name: None,
        accent_color_name: None,
        widget_bg_color_name: None,
        min_os: "17.0",
        device_families: &device_families,
        dev_lang: "en",
        generate_swift_asset_symbols: false,
        generate_swift_asset_symbol_extensions: false,
        asset_optimization: None,
        dest_bundle_dir: Some(Path::new("/tmp/out")),
    };
    build_actool_compile_args_for_options(
        &req,
        xcloom_core::config::SdkTarget::from_platform(platform),
        Path::new("/tmp/out"),
        Path::new("/tmp/partial.plist"),
        &icon_opts,
    )
}

#[cfg(test)]
pub(super) fn build_actool_symbols_args(
    req: &ActoolRequest<'_>,
    platform: ApplePlatform,
    stage_sym_out: &Path,
    stage_symbols: &Path,
) -> Vec<String> {
    build_actool_symbols_args_with_extra(
        req,
        xcloom_core::config::SdkTarget::from_platform(platform),
        stage_sym_out,
        stage_symbols,
        &[],
    )
}

pub(super) fn build_actool_symbols_args_with_extra(
    req: &ActoolRequest<'_>,
    sdk_target: xcloom_core::config::SdkTarget,
    stage_sym_out: &Path,
    stage_symbols: &Path,
    extra_flags: &[String],
) -> Vec<String> {
    let mut sym_args = vec![
        "--compile".to_string(),
        stage_sym_out.display().to_string(),
        "--bundle-identifier".to_string(),
        "com.xcloom.actool".to_string(),
        "--platform".to_string(),
        sdk_target.sdk_platform_name().to_string(),
        "--minimum-deployment-target".to_string(),
        req.min_os.to_string(),
        "--generate-swift-asset-symbols".to_string(),
        stage_symbols.display().to_string(),
        "--generate-swift-asset-symbol-extensions".to_string(),
        if req.generate_swift_asset_symbol_extensions {
            "YES"
        } else {
            "NO"
        }
        .to_string(),
        "--development-region".to_string(),
        req.dev_lang.to_string(),
        "--errors".to_string(),
        "--output-format".to_string(),
        "human-readable-text".to_string(),
    ];
    for dev in req.device_families {
        sym_args.push("--target-device".into());
        sym_args.push(dev.clone());
    }
    sym_args.extend(extra_flags.iter().cloned());
    for cat in req.catalogs {
        sym_args.push(cat.display().to_string());
    }
    sym_args
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct TargetActoolIconOptions {
    pub(super) include_all_app_icons: bool,
    pub(super) alternate_app_icon_names: Vec<String>,
    pub(super) standalone_icon_behavior: Option<String>,
    pub(super) extra_flags: Vec<String>,
}

/// Canonical resolver for a target's alternate-icon, standalone-icon, and Layer A extra actool
/// flags (`ASSETCATALOG_OTHER_FLAGS`, `ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE`, etc.).
///
/// Shared by every target-owned actool compile site (`app_build.rs`, `non_app.rs`,
/// `bundle/staging.rs`, `spm_build/pbx_overlap.rs`, `watch.rs`, `tests_build.rs`) so precompile
/// and bundle-staging steps cannot drift on flags or CAS keys.
pub(super) fn resolve_target_actool_icon_options_for_developer_dir(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
    catalogs: &[PathBuf],
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
) -> TargetActoolIconOptions {
    let (include_all_app_icons, alternate_app_icon_names) =
        resolve_target_alternate_app_icons(target, catalogs);
    let standalone_icon_behavior =
        super::actool_settings::standalone_icon_behavior_opt(target, platform).map(str::to_string);
    let extra_flags = super::actool_settings::extra_actool_flags_opt_for_developer_dir(
        target,
        platform,
        developer_dir,
    );
    TargetActoolIconOptions {
        include_all_app_icons,
        alternate_app_icon_names,
        standalone_icon_behavior,
        extra_flags,
    }
}

#[cfg(any(test, feature = "oracle-tests"))]
pub(super) fn resolve_target_actool_icon_options(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
    catalogs: &[PathBuf],
    platform: ApplePlatform,
) -> TargetActoolIconOptions {
    resolve_target_actool_icon_options_for_developer_dir(target, catalogs, platform, None)
}

/// Compile a PBX/XcodeGen target's `.xcassets` catalogs through the canonical icon-option
/// resolver so precompile and bundle staging always compute identical actool arguments and CAS
/// keys.
pub(super) fn compile_target_xcassets_actool_cached(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
    req: &ActoolRequest<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<ActoolResult> {
    let icon_opts = resolve_target_actool_icon_options_for_developer_dir(
        target,
        req.catalogs,
        ctx.tc.platform,
        Some(ctx.tc.developer_dir.as_path()),
    );
    compile_xcassets_actool_cached_with_options(req, &icon_opts, ctx)
}

pub(super) fn compute_effective_actool_cas_key(
    req: &ActoolRequest<'_>,
    icon_opts: &TargetActoolIconOptions,
    sdk_target: xcloom_core::config::SdkTarget,
    xcode_product_build: &str,
    stat_cache: Option<&StatHashCache>,
) -> Result<(String, &'static str)> {
    let effective_alt_icons: Vec<String> = {
        let mut set = BTreeSet::new();
        for name in &icon_opts.alternate_app_icon_names {
            let trimmed = name.trim();
            if !trimmed.is_empty()
                && req.app_icon_name.map(str::trim) != Some(trimmed)
                && xcloom_car::catalog_contains_named_set(req.catalogs, trimmed, "appiconset")
            {
                set.insert(trimmed.to_string());
            }
        }
        set.into_iter().collect()
    };
    let backend_tag = resolve_actool_backend_tag(
        req.catalogs,
        req.app_icon_name,
        req.asset_optimization,
        icon_opts.standalone_icon_behavior.as_deref(),
        &icon_opts.extra_flags,
    );
    let base_key = compute_actool_cache_key_for_inputs(
        &ActoolKeyInputs {
            catalogs: req.catalogs,
            source_root: req.source_root,
            app_icon_name: req.app_icon_name,
            accent_color_name: req.accent_color_name,
            widget_bg_color_name: req.widget_bg_color_name,
            sdk_target,
            min_os: req.min_os,
            xcode_product_build,
            device_families: req.device_families,
            dev_lang: req.dev_lang,
            generate_swift_asset_symbols: req.generate_swift_asset_symbols,
            generate_swift_asset_symbol_extensions: req.generate_swift_asset_symbol_extensions,
            asset_optimization: req.asset_optimization,
            extra_flags: &icon_opts.extra_flags,
            backend_tag,
        },
        stat_cache,
    )?;
    let alt_key = fold_alternate_icons_into_actool_key(
        base_key,
        icon_opts.include_all_app_icons,
        &effective_alt_icons,
    );
    let key = fold_standalone_icon_behavior_into_actool_key(
        alt_key,
        icon_opts.standalone_icon_behavior.as_deref(),
    );
    Ok((key, backend_tag))
}

pub(super) fn compile_xcassets_actool_cached(
    req: &ActoolRequest<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<ActoolResult> {
    compile_xcassets_actool_cached_with_options(req, &TargetActoolIconOptions::default(), ctx)
}

fn compile_xcassets_actool_cached_with_options(
    req: &ActoolRequest<'_>,
    opts: &TargetActoolIconOptions,
    ctx: &DirectBuildCtx<'_>,
) -> Result<ActoolResult> {
    let ActoolRequest {
        catalogs,
        source_root: _,
        dest_bundle_dir,
        min_os: _,
        app_icon_name,
        accent_color_name: _,
        widget_bg_color_name: _,
        device_families: _,
        dev_lang: _,
        generate_swift_asset_symbols,
        generate_swift_asset_symbol_extensions: _,
        asset_optimization: _,
    } = *req;
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    let effective_alt_icons: Vec<String> = {
        let mut set = BTreeSet::new();
        for name in &opts.alternate_app_icon_names {
            let trimmed = name.trim();
            if !trimmed.is_empty()
                && app_icon_name.map(str::trim) != Some(trimmed)
                && xcloom_car::catalog_contains_named_set(catalogs, trimmed, "appiconset")
            {
                set.insert(trimmed.to_string());
            }
        }
        set.into_iter().collect()
    };
    let icon_opts = TargetActoolIconOptions {
        include_all_app_icons: opts.include_all_app_icons,
        alternate_app_icon_names: effective_alt_icons.clone(),
        standalone_icon_behavior: opts.standalone_icon_behavior.clone(),
        extra_flags: opts.extra_flags.clone(),
    };
    let sdk_target = tc.sdk_target();
    let (key, backend_tag) = compute_effective_actool_cas_key(
        req,
        &icon_opts,
        sdk_target,
        &tc.xcode_product_build,
        Some(ctx.stat_cache),
    )?;
    let cas_entry = cache_dir.join("actool").join(&key);
    let cas_outputs = cas_entry.join("outputs");
    let cas_partial = cas_entry.join("partial-info.plist");
    let cas_symbols = cas_entry.join("GeneratedAssetSymbols.swift");

    let cas_complete = |entry_symbols: &Path| {
        cas_outputs.is_dir()
            && cas_partial.is_file()
            && (!generate_swift_asset_symbols || entry_symbols.is_file())
    };
    if !cas_complete(&cas_symbols) && cas_entry.is_dir() {
        // An unsealed entry missing one of its outputs (written before seals existed) would
        // otherwise keep reading as a miss; move it aside so the rebuild can publish.
        let _ = xcloom_core::cas_entry::quarantine(&cas_entry, "incomplete actool entry");
    }
    // A catalog this build already handled (the bundle step after an overlapped precompile) is
    // checked, not counted again as a reuse.
    let reusable = if counters.actool_key_seen(&key) {
        cas_valid_dir(&cas_entry)
    } else {
        cas_hit_dir(&cas_entry)
    };
    if reusable && cas_complete(&cas_symbols) {
        counters.record_actool(&key, true);
        if ctx.global_cache_dir == Some(cache_dir) {
            counters.record_global_use("actool", &key);
        }
    } else {
        counters.record_actool(&key, false);
        let t_produce = std::time::Instant::now();
        let stage_root = cache_dir.join("actool").join(format!(
            ".work-{}-{}",
            std::process::id(),
            NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let stage_out = stage_root.join("outputs");
        let stage_sym_out = stage_root.join(".sym-out");
        let stage_partial = stage_root.join("partial-info.plist");
        let stage_symbols = stage_root.join("GeneratedAssetSymbols.swift");
        fs::create_dir_all(&stage_out)?;
        if generate_swift_asset_symbols {
            fs::create_dir_all(&stage_sym_out)?;
        }

        // Xcode's `actool` treats `--generate-swift-asset-symbols` (which requires
        // `--bundle-identifier`) as a mutually-exclusive mode that skips writing `Assets.car`.
        // When Swift asset symbols are requested, run both invocations in parallel so `Assets.car`,
        // `partial-info.plist`, and `GeneratedAssetSymbols.swift` land atomically in the same CAS
        // entry with zero extra critical-path latency.
        let compile_args = build_actool_compile_args_for_options(
            req,
            sdk_target,
            &stage_out,
            &stage_partial,
            &icon_opts,
        );
        let sym_args = if generate_swift_asset_symbols {
            build_actool_symbols_args_with_extra(
                req,
                sdk_target,
                &stage_sym_out,
                &stage_symbols,
                &icon_opts.extra_flags,
            )
        } else {
            Vec::new()
        };

        let run_compile_catalog = || -> Result<()> {
            let _permit = ctx.budget.map(|b| b.acquire_c_slot());
            if backend_tag == "rust-car"
                && try_compile_xcassets_with_rust_car_selected(
                    req,
                    icon_opts.include_all_app_icons,
                    &icon_opts.alternate_app_icon_names,
                    &stage_out,
                    &stage_partial,
                    sdk_target,
                )
            {
                return Ok(());
            }
            run_direct_tool_ctx(&tc.actool_bin, &compile_args, None, ctx, "actool")
        };

        let (compile_res, sym_res) = if generate_swift_asset_symbols {
            std::thread::scope(|s| {
                let sym_h = s.spawn(|| {
                    let _permit = ctx.budget.map(|b| b.acquire_c_slot());
                    run_direct_tool_ctx(&tc.actool_bin, &sym_args, None, ctx, "actool-symbols")
                });
                let comp_r = run_compile_catalog();
                let sym_r = sym_h
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("actool-symbols thread panicked")));
                (comp_r, sym_r)
            })
        } else {
            (run_compile_catalog(), Ok(()))
        };
        let _ = fs::remove_dir_all(&stage_sym_out);
        if let Err(err) = compile_res {
            let _ = fs::remove_dir_all(&stage_root);
            return Err(err);
        }
        if generate_swift_asset_symbols {
            if let Err(sym_err) = sym_res {
                let _ = fs::remove_dir_all(&stage_root);
                return Err(sym_err.context("actool Swift asset symbol generation failed"));
            }
            if !stage_symbols.is_file() {
                // `actool` writes no symbols file for catalogs without colors or images; an
                // empty file marks the entry complete (it is not passed to `swiftc`).
                fs::write(&stage_symbols, b"")?;
            }
        } else {
            let _ = fs::remove_file(&stage_symbols);
        }
        if !stage_partial.is_file() {
            write_entitlements_plist_file(&stage_partial, &Dictionary::new())?;
        }
        let commit_res = atomic_commit_dir_to_cas(
            &stage_root,
            &cas_entry,
            PublishMeta::measured(t_produce.elapsed().as_millis() as u64, 1),
        );
        let _ = fs::remove_dir_all(&stage_root);
        commit_res?;
    }

    if let Some(dest) = dest_bundle_dir {
        materialize_actool_outputs(cache_dir, &key, dest)?;
    }
    let partial = if cas_partial.is_file() {
        read_plist_preserving_format(&cas_partial)
            .map(|(d, _)| d)
            .unwrap_or_default()
    } else {
        Dictionary::new()
    };
    let generated_symbols_swift = generate_swift_asset_symbols
        .then(|| {
            cas_symbols
                .is_file()
                .then(|| cas_symbols.clone())
                .filter(|p| fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false))
        })
        .flatten()
        .map(|p| materialize_cas_output(ctx, &p))
        .transpose()?;
    Ok(ActoolResult {
        key,
        partial_info_plist: partial,
        generated_symbols_swift,
    })
}

pub(super) fn materialize_actool_outputs(
    cache_dir: &Path,
    key: &str,
    dest_bundle_dir: &Path,
) -> Result<()> {
    let cas_outputs = cache_dir.join("actool").join(key).join("outputs");
    fs::create_dir_all(dest_bundle_dir)?;
    let mut entries: Vec<PathBuf> = fs::read_dir(&cas_outputs)?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for src in entries {
        if let Some(fname) = src.file_name() {
            clone_or_copy_entry(&src, &dest_bundle_dir.join(fname))?;
        }
    }
    Ok(())
}

/// Helper running `f` over `items` concurrently via `std::thread::scope` (bounded by worker count)
/// while preserving exact input-order results and deterministic error reporting (lowest failing index).
fn run_resource_items_parallel<T, R, F>(
    items: &[T],
    ctx: &DirectBuildCtx<'_>,
    f: F,
) -> Result<Vec<R>>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> Result<R> + Sync,
{
    if items.len() <= 1 {
        return items.iter().map(&f).collect();
    }
    let workers = ctx
        .budget
        .map(|b| b.total)
        .unwrap_or_else(super::perf_core_jobs)
        .max(1)
        .min(items.len());
    if workers <= 1 {
        return items.iter().map(&f).collect();
    }
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Option<Result<R>>>> = (0..items.len())
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    std::thread::scope(|s| {
        for _ in 0..workers {
            let next_ref = &next_idx;
            let res_ref = &results;
            let f_ref = &f;
            s.spawn(move || loop {
                let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                if idx >= items.len() {
                    break;
                }
                let r = f_ref(&items[idx]);
                *res_ref[idx].lock().unwrap() = Some(r);
            });
        }
    });
    let mut out = Vec::with_capacity(items.len());
    for slot in results {
        let r = slot
            .into_inner()
            .unwrap()
            .ok_or_else(|| anyhow::anyhow!("resource compiler worker exited without result"))??;
        out.push(r);
    }
    Ok(out)
}

pub(super) struct CompiledIbtoolCas {
    pub(super) keys: Vec<String>,
    /// `(lproj_opt, cas_entry)` entries to copy into `dest_bundle_dir` in deterministic order.
    staged_copies: Vec<(Option<String>, PathBuf)>,
}

fn ibtool_lproj_from_path(ib: &Path) -> Option<String> {
    ib.parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .filter(|n| n.ends_with(".lproj"))
        .map(str::to_string)
}

pub(super) fn compile_ibtool_to_cas(
    ib_files: &[PathBuf],
    source_root: &Path,
    module_name: &str,
    min_os: &str,
    device_families: &[String],
    ctx: &DirectBuildCtx<'_>,
) -> Result<CompiledIbtoolCas> {
    let entries: Vec<(Option<String>, PathBuf)> = ib_files
        .iter()
        .map(|ib| (ibtool_lproj_from_path(ib), ib.clone()))
        .collect();
    compile_ibtool_entries_to_cas(
        &entries,
        source_root,
        module_name,
        min_os,
        device_families,
        ctx,
    )
}

fn validate_ibtool_output_dir(dir: &Path, ib: &Path, is_storyboard: bool) -> Result<Vec<PathBuf>> {
    let mut storyboards = Vec::new();
    let mut has_nib = false;
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let p = ent.path();
        if is_storyboard {
            if p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("storyboardc"))
            {
                storyboards.push(p);
            }
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("nib"))
        {
            has_nib = true;
        }
    }
    if is_storyboard {
        storyboards.sort();
        if storyboards.is_empty() {
            bail!(
                "ibtool compiled {} without producing a .storyboardc bundle in {}",
                ib.display(),
                dir.display()
            );
        }
    } else if !has_nib {
        bail!(
            "ibtool compiled {} without producing a .nib output in {}",
            ib.display(),
            dir.display()
        );
    }
    Ok(storyboards)
}

pub(super) fn compile_ibtool_entries_to_cas(
    ib_entries: &[(Option<String>, PathBuf)],
    source_root: &Path,
    module_name: &str,
    min_os: &str,
    device_families: &[String],
    ctx: &DirectBuildCtx<'_>,
) -> Result<CompiledIbtoolCas> {
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    if ib_entries.is_empty() {
        return Ok(CompiledIbtoolCas {
            keys: Vec::new(),
            staged_copies: Vec::new(),
        });
    }
    let ibtool = tc.ibtool_bin.as_ref().ok_or_else(|| {
        crate::unsupported::DirectUnsupportedError::prefixed(
            "unsupported direct-engine build rule [interface-builder]: ibtool not found in Xcode DEVELOPER_DIR"
                .to_string(),
        )
    })?;

    struct CompiledIbOne {
        key: String,
        cas_entry: PathBuf,
        lproj_opt: Option<String>,
        is_storyboard: bool,
        storyboards: Vec<PathBuf>,
    }

    let compiled_items = run_resource_items_parallel(
        ib_entries,
        ctx,
        |(lproj_opt, ib)| -> Result<CompiledIbOne> {
            let rel = display_rel(ib, source_root);
            let ext = ib
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_storyboard = ext == "storyboard";
            let (ib_len, ib_sha) = ctx
                .stat_cache
                .hash_file(ib)
                .with_context(|| format!("hashing {}", ib.display()))?;
            let mut h = Sha256::new();
            h.update(b"xcloom-direct-ibtool-v4\0");
            h.update(rel.as_bytes());
            h.update(b"\0");
            if let Some(lp) = lproj_opt.as_deref() {
                h.update(lp.as_bytes());
            }
            h.update(b"\0");
            h.update(module_name.as_bytes());
            h.update(b"\0");
            h.update(tc.sdk_target().sdk_platform_name().as_bytes());
            h.update(b"\0");
            h.update(min_os.as_bytes());
            h.update(b"\0");
            h.update(tc.xcode_product_build.as_bytes());
            h.update(b"\0");
            for dev in device_families {
                h.update(dev.as_bytes());
                h.update(b",");
            }
            h.update(ib_len.to_le_bytes());
            h.update(ib_sha);
            let key = hex::encode(h.finalize());
            let cas_entry = cache_dir.join("ibtool").join(&key);

            if cas_hit_dir(&cas_entry) {
                counters.hit();
            } else {
                counters.miss_resource("Interface Builder (ibtool)");
                let stage = cache_dir.join("ibtool").join(format!(
                    ".work-{}-{}",
                    std::process::id(),
                    NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir_all(&stage)?;
                let mut args = vec![
                    "--errors".into(),
                    "--warnings".into(),
                    "--notices".into(),
                    "--module".into(),
                    module_name.to_string(),
                    "--minimum-deployment-target".into(),
                    min_os.to_string(),
                    "--auto-activate-custom-fonts".into(),
                    "--compilation-directory".into(),
                    stage.display().to_string(),
                ];
                for dev in device_families {
                    args.push("--target-device".into());
                    args.push(dev.clone());
                }
                args.push(ib.display().to_string());
                let res = {
                    let _permit = ctx.budget.map(|b| b.acquire_c_slot());
                    run_direct_tool_ctx(ibtool, &args, None, ctx, "ibtool --compile")
                };
                if let Err(err) = res {
                    let _ = fs::remove_dir_all(&stage);
                    return Err(err);
                }
                if let Err(err) = validate_ibtool_output_dir(&stage, ib, is_storyboard) {
                    let _ = fs::remove_dir_all(&stage);
                    return Err(err);
                }
                let commit_res =
                    atomic_commit_dir_to_cas(&stage, &cas_entry, PublishMeta::default());
                let _ = fs::remove_dir_all(&stage);
                commit_res?;
            }

            let storyboards = validate_ibtool_output_dir(&cas_entry, ib, is_storyboard)?;
            Ok(CompiledIbOne {
                key,
                cas_entry,
                lproj_opt: lproj_opt.clone(),
                is_storyboard,
                storyboards,
            })
        },
    )?;

    let mut keys = Vec::new();
    let mut staged_copies: Vec<(Option<String>, PathBuf)> = Vec::new();
    let mut compiled_storyboards_by_lproj: BTreeMap<Option<String>, Vec<(String, PathBuf)>> =
        BTreeMap::new();

    for item in compiled_items {
        if item.is_storyboard {
            let entry = compiled_storyboards_by_lproj
                .entry(item.lproj_opt)
                .or_default();
            for sbc in item.storyboards {
                entry.push((item.key.clone(), sbc));
            }
        } else {
            staged_copies.push((item.lproj_opt, item.cas_entry));
        }
        keys.push(item.key);
    }

    type IbLinkGroup = (Option<String>, Vec<(String, PathBuf)>);
    let link_groups: Vec<IbLinkGroup> = compiled_storyboards_by_lproj
        .into_iter()
        .map(|(lp, mut items)| {
            items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            (lp, items)
        })
        .collect();

    let linked = run_resource_items_parallel(
        &link_groups,
        ctx,
        |(lproj_opt, items)| -> Result<(String, Option<String>, PathBuf)> {
            let mut lh = Sha256::new();
            lh.update(b"xcloom-direct-ibtool-link-v1\0");
            lh.update(module_name.as_bytes());
            lh.update(b"\0");
            lh.update(tc.sdk_target().sdk_platform_name().as_bytes());
            lh.update(b"\0");
            lh.update(min_os.as_bytes());
            lh.update(b"\0");
            lh.update(tc.xcode_product_build.as_bytes());
            lh.update(b"\0");
            for dev in device_families {
                lh.update(dev.as_bytes());
                lh.update(b",");
            }
            lh.update(b"\0");
            if let Some(lp) = lproj_opt {
                lh.update(lp.as_bytes());
            }
            lh.update(b"\0");
            for (ckey, sbc_path) in items {
                lh.update(ckey.as_bytes());
                lh.update(b":");
                if let Some(fname) = sbc_path.file_name().and_then(|s| s.to_str()) {
                    lh.update(fname.as_bytes());
                }
                lh.update(b"\0");
            }
            let link_key = hex::encode(lh.finalize());
            let link_cas_entry = cache_dir.join("ibtool-link").join(&link_key);

            if cas_hit_dir(&link_cas_entry) {
                counters.hit();
            } else {
                counters.miss_resource("Interface Builder link (ibtool)");
                let stage = cache_dir.join("ibtool-link").join(format!(
                    ".work-{}-{}",
                    std::process::id(),
                    NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir_all(&stage)?;
                let mut args = vec![
                    "--errors".into(),
                    "--warnings".into(),
                    "--notices".into(),
                    "--module".into(),
                    module_name.to_string(),
                    "--minimum-deployment-target".into(),
                    min_os.to_string(),
                    "--auto-activate-custom-fonts".into(),
                ];
                for dev in device_families {
                    args.push("--target-device".into());
                    args.push(dev.clone());
                }
                args.push("--link".into());
                args.push(stage.display().to_string());
                for (_, sbc_path) in items {
                    args.push(sbc_path.display().to_string());
                }
                let res = {
                    let _permit = ctx.budget.map(|b| b.acquire_c_slot());
                    run_direct_tool_ctx(ibtool, &args, None, ctx, "ibtool --link")
                };
                if let Err(err) = res {
                    let _ = fs::remove_dir_all(&stage);
                    return Err(err);
                }
                let commit_res =
                    atomic_commit_dir_to_cas(&stage, &link_cas_entry, PublishMeta::default());
                let _ = fs::remove_dir_all(&stage);
                commit_res?;
            }
            Ok((link_key, lproj_opt.clone(), link_cas_entry))
        },
    )?;

    for (link_key, lproj_opt, link_cas_entry) in linked {
        staged_copies.push((lproj_opt, link_cas_entry));
        keys.push(link_key);
    }

    Ok(CompiledIbtoolCas {
        keys,
        staged_copies,
    })
}

pub(super) fn materialize_ibtool_cas(
    compiled: &CompiledIbtoolCas,
    dest_bundle_dir: &Path,
) -> Result<()> {
    for (lproj_opt, cas_entry) in &compiled.staged_copies {
        let target_out_dir = if let Some(lproj) = lproj_opt {
            let d = dest_bundle_dir.join(lproj);
            fs::create_dir_all(&d)?;
            d
        } else {
            fs::create_dir_all(dest_bundle_dir)?;
            dest_bundle_dir.to_path_buf()
        };
        let mut entries: Vec<PathBuf> = fs::read_dir(cas_entry)?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for src in entries {
            if let Some(fname) = src.file_name() {
                clone_or_copy_entry(&src, &target_out_dir.join(fname))?;
            }
        }
    }
    Ok(())
}

pub(super) fn compile_ibtool_cached(
    ib_files: &[PathBuf],
    source_root: &Path,
    dest_bundle_dir: &Path,
    module_name: &str,
    min_os: &str,
    device_families: &[String],
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<String>> {
    let compiled = compile_ibtool_to_cas(
        ib_files,
        source_root,
        module_name,
        min_os,
        device_families,
        ctx,
    )?;
    materialize_ibtool_cas(&compiled, dest_bundle_dir)?;
    Ok(compiled.keys)
}

pub(super) fn compile_ibtool_entries_cached(
    ib_entries: &[(Option<String>, PathBuf)],
    source_root: &Path,
    dest_bundle_dir: &Path,
    module_name: &str,
    min_os: &str,
    device_families: &[String],
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<String>> {
    let compiled = compile_ibtool_entries_to_cas(
        ib_entries,
        source_root,
        module_name,
        min_os,
        device_families,
        ctx,
    )?;
    materialize_ibtool_cas(&compiled, dest_bundle_dir)?;
    Ok(compiled.keys)
}

fn metal_min_os_flag_for_toolchain(tc: &MacosDirectToolchain, min_os: &str) -> Option<String> {
    let ver = min_os.trim();
    (!ver.is_empty()).then(|| tc.sdk_target().metal_min_os_flag(ver))
}

#[cfg(test)]
fn metal_sdk_name(platform: ApplePlatform) -> &'static str {
    match platform {
        ApplePlatform::Ios => "iphoneos",
        ApplePlatform::IosSimulator => "iphonesimulator",
        ApplePlatform::MacOs => "macosx",
        ApplePlatform::WatchOs => "watchos",
        ApplePlatform::TvOs => "appletvos",
        ApplePlatform::VisionOs => "xros",
    }
}

/// Resolve the executable `metal` compiler for `tc`.
///
/// Xcode 26/27 ships Metal as a Cryptex-mounted `MetalToolchain`; invoking
/// `XcodeDefault.xctoolchain/usr/bin/metal` directly fails with "missing Metal Toolchain" while
/// `xcrun --sdk <sdk> --find metal` resolves the mounted `Metal.xctoolchain/usr/bin/metal`.
/// Non-XcodeDefault custom binaries (such as unit-test stubs) are honored directly.
fn resolve_metal_compiler_bin(tc: &MacosDirectToolchain) -> Result<PathBuf> {
    let custom_non_default = tc.metal_bin.as_ref().filter(|p| {
        let s = p.to_string_lossy();
        !s.contains("XcodeDefault.xctoolchain")
    });
    if let Some(p) = custom_non_default {
        return Ok(p.clone());
    }
    static CACHE: std::sync::OnceLock<std::sync::Mutex<BTreeMap<(PathBuf, String), PathBuf>>> =
        std::sync::OnceLock::new();
    let sdk_name = tc.sdk_target().sdk_platform_name().to_string();
    let cache_key = (tc.developer_dir.clone(), sdk_name.clone());
    let map = CACHE.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()));
    if let Some(cached) = map
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cache_key)
        .filter(|p| p.is_file())
        .cloned()
    {
        return Ok(cached);
    }
    if let Ok(out) = Command::new("/usr/bin/xcrun")
        .env("DEVELOPER_DIR", &tc.developer_dir)
        .args(["--sdk", &sdk_name, "--find", "metal"])
        .output()
        && out.status.success()
    {
        let resolved = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if resolved.is_file() {
            map.lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(cache_key, resolved.clone());
            return Ok(resolved);
        }
    }
    tc.metal_bin
        .clone()
        .ok_or_else(|| anyhow::anyhow!("metal compiler not found in Xcode DEVELOPER_DIR"))
}

/// Sanitize a SwiftPM package or target name into an RFC-1034 / CFBundleIdentifier component,
/// matching Xcode's SwiftPM resource bundle identifier synthesis (`<lower_pkg>.<Target>.resources`).
pub(super) fn sanitize_spm_bundle_id_component(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if out.is_empty() {
        "bundle".to_string()
    } else {
        out
    }
}

pub(super) fn spm_resource_bundle_id(package_name: &str, target_name: &str) -> String {
    let pkg_id = sanitize_spm_bundle_id_component(&package_name.to_ascii_lowercase());
    let tgt_id = sanitize_spm_bundle_id_component(target_name);
    format!("{pkg_id}.{tgt_id}.resources")
}

pub(super) fn build_spm_resource_bundle_info_plist_from_manifest(
    package_name: &str,
    target_name: &str,
    min_os: &str,
    device_families: &[String],
    platform: ApplePlatform,
    host_os_build: &str,
    sdk_manifest: &xcloom_core::toolchain::SdkManifest,
) -> Dictionary {
    let mut binfo = Dictionary::new();
    let trimmed_build_os = host_os_build.trim();
    if !trimmed_build_os.is_empty() {
        binfo.insert(
            "BuildMachineOSBuild".into(),
            PlistValue::String(trimmed_build_os.into()),
        );
    }
    binfo.insert(
        "CFBundleDevelopmentRegion".into(),
        PlistValue::String("en".into()),
    );
    binfo.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String(spm_resource_bundle_id(package_name, target_name)),
    );
    binfo.insert(
        "CFBundleInfoDictionaryVersion".into(),
        PlistValue::String("6.0".into()),
    );
    binfo.insert(
        "CFBundleName".into(),
        PlistValue::String(format!("{package_name}_{target_name}")),
    );
    binfo.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("BNDL".into()),
    );
    let sdk_target = xcloom_core::config::SdkTarget::from_platform_and_sdk_name(
        platform,
        &sdk_manifest.platform,
    );
    binfo.insert(
        "CFBundleSupportedPlatforms".into(),
        PlistValue::Array(vec![PlistValue::String(
            sdk_target.cf_bundle_supported_platform().into(),
        )]),
    );
    for (dt_k, dt_v) in sdk_manifest.dt_info_plist_entries(min_os) {
        binfo.insert(dt_k, PlistValue::String(dt_v));
    }
    if matches!(platform, ApplePlatform::Ios | ApplePlatform::IosSimulator) {
        let mut fam_vals: Vec<PlistValue> = Vec::new();
        for f in device_families {
            match f.trim().to_ascii_lowercase().as_str() {
                "iphone" | "1" if !fam_vals.contains(&PlistValue::Integer(1.into())) => {
                    fam_vals.push(PlistValue::Integer(1.into()));
                }
                "ipad" | "2" if !fam_vals.contains(&PlistValue::Integer(2.into())) => {
                    fam_vals.push(PlistValue::Integer(2.into()));
                }
                _ => {}
            }
        }
        if fam_vals.is_empty() {
            fam_vals.push(PlistValue::Integer(1.into()));
            fam_vals.push(PlistValue::Integer(2.into()));
        }
        binfo.insert("UIDeviceFamily".into(), PlistValue::Array(fam_vals));
    }
    binfo
}

/// Build an Xcode-parity `Info.plist` dictionary for a SwiftPM resource bundle
/// (`<Package>_<Target>.bundle/Info.plist`), matching Xcode's `CFBundleIdentifier`
/// (`<lower_package>.<Target>.resources`), `CFBundleSupportedPlatforms`, `UIDeviceFamily`,
/// `MinimumOSVersion`, `BuildMachineOSBuild`, and `DT*` SDK metadata.
pub(super) fn build_spm_resource_bundle_info_plist(
    package_name: &str,
    target_name: &str,
    min_os: &str,
    device_families: &[String],
    tc: &MacosDirectToolchain,
) -> Dictionary {
    build_spm_resource_bundle_info_plist_from_manifest(
        package_name,
        target_name,
        min_os,
        device_families,
        tc.platform,
        &tc.host_os_build,
        &tc.sdk_manifest,
    )
}

/// Serialize a bundle `Info.plist` honoring Xcode's platform default (`binary` on iOS, watchOS,
/// tvOS, and visionOS; `xml` on macOS) and explicit `INFOPLIST_OUTPUT_FORMAT` overrides.
pub(super) fn should_write_binary_info_plist(
    platform: ApplePlatform,
    output_format_setting: Option<&str>,
) -> bool {
    match output_format_setting
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("xml" | "xml1") => false,
        Some("binary" | "binary1") => true,
        _ => platform != ApplePlatform::MacOs,
    }
}

pub(super) fn write_bundle_info_plist_file(
    path: &Path,
    dict: &Dictionary,
    platform: ApplePlatform,
    output_format_setting: Option<&str>,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // SwiftPM resource bundles can copy a read-only (0444) Info.plist from a package
    // checkout before we synthesize the bundle Info.plist; unlink it so overwriting succeeds.
    if fs::symlink_metadata(path).is_ok_and(|m| !m.is_dir()) {
        let _ = fs::remove_file(path);
    }
    if should_write_binary_info_plist(platform, output_format_setting) {
        let mut buf = Vec::new();
        plist::to_writer_binary(&mut buf, &PlistValue::Dictionary(dict.clone()))
            .with_context(|| format!("serializing binary Info.plist {}", path.display()))?;
        fs::write(path, &buf)
            .with_context(|| format!("writing binary Info.plist {}", path.display()))?;
        Ok(())
    } else {
        write_entitlements_plist_file(path, dict)
    }
}

/// `settings`: the target's build settings (empty for SwiftPM targets, which have none of the
/// `MTL_*` settings).
pub(super) fn compile_metal_to_cas(
    metal_files: &[PathBuf],
    settings: &BTreeMap<String, String>,
    source_root: &Path,
    min_os: &str,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Option<(String, PathBuf)>> {
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    if metal_files.is_empty() {
        return Ok(None);
    }
    let metal = resolve_metal_compiler_bin(tc)?;
    let setting_args = super::metal_settings::setting_args(settings, tc.platform, source_root)
        .map_err(|(k, v)| {
            anyhow::anyhow!("{k} = {v} is not a Metal setting value the engine knows")
        })?;
    validate_direct_flags_with_policy(
        &setting_args,
        crate::flag_policy::FlagDialect::Clang,
        source_root,
        ctx.flag_policy,
        "MTL_HEADER_SEARCH_PATHS / MTL_COMPILER_FLAGS",
    )?;
    let mut h = Sha256::new();
    h.update(b"xcloom-direct-metal-v4\0");
    if super::metal_settings::records_source_paths(&setting_args) {
        // Debug info records the sources' paths: no sharing across checkouts.
        h.update(b"root:");
        h.update(source_root.as_os_str().as_encoded_bytes());
        h.update(b"\0");
    }
    for a in &setting_args {
        h.update(b"arg:");
        h.update(crate::pbxproj_build::normalize_cache_key_arg(a, source_root).as_bytes());
        h.update(b"\0");
    }
    h.update(tc.sdk_target().sdk_platform_name().as_bytes());
    h.update(b"\0");
    h.update(min_os.as_bytes());
    h.update(b"\0");
    h.update(tc.xcode_product_build.as_bytes());
    h.update(b"\0");
    let mut sorted: Vec<(String, PathBuf)> = metal_files
        .iter()
        .map(|p| (display_rel(p, source_root), p.clone()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut include_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for (rel, p) in &sorted {
        h.update(rel.as_bytes());
        h.update(b"\0");
        let (len, dig) = ctx
            .stat_cache
            .hash_file(p)
            .with_context(|| format!("reading {}", p.display()))?;
        h.update(len.to_le_bytes());
        h.update(dig);
        if let Some(parent) = p.parent() {
            include_dirs.insert(parent.to_path_buf());
        }
    }
    // Every file the compile can include (next to the sources and under
    // MTL_HEADER_SEARCH_PATHS), so a header edit misses the cache; the build receipt lists the
    // same files (`metal_settings::header_inputs`).
    for hp in super::metal_settings::header_inputs(settings, metal_files, source_root) {
        h.update(b"hdr:");
        h.update(display_rel(&hp, source_root).as_bytes());
        h.update(b"\0");
        let (len, dig) = ctx
            .stat_cache
            .hash_file(&hp)
            .with_context(|| format!("reading {}", hp.display()))?;
        h.update(len.to_le_bytes());
        h.update(dig);
    }
    let key = hex::encode(h.finalize());
    let cas_lib = cache_dir.join("metal").join(&key).join("default.metallib");

    if cas_hit_file(&cas_lib) {
        counters.hit();
    } else {
        counters.miss_resource("Metal shader library");
        let t_produce = std::time::Instant::now();
        let stage = cache_dir.join("metal").join(format!(
            ".work-{}-{}",
            std::process::id(),
            NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&stage)?;
        let out_lib = stage.join("default.metallib");
        let mut args = vec!["-isysroot".into(), tc.sdk_path.display().to_string()];
        if let Some(min_flag) = metal_min_os_flag_for_toolchain(tc, min_os) {
            args.push(min_flag);
        }
        args.extend(setting_args.iter().cloned());
        for inc in &include_dirs {
            args.push("-I".into());
            args.push(inc.display().to_string());
        }
        for (_, p) in &sorted {
            args.push(p.display().to_string());
        }
        args.push("-o".into());
        args.push(out_lib.display().to_string());
        let res = {
            let _permit = ctx.budget.map(|b| b.acquire_c_slot());
            run_direct_tool_ctx(&metal, &args, None, ctx, "metal")
        };
        if let Err(err) = res {
            let _ = fs::remove_dir_all(&stage);
            return Err(err);
        }
        let commit_res = atomic_commit_file_to_cas(
            &out_lib,
            &cas_lib,
            PublishMeta::measured(t_produce.elapsed().as_millis() as u64, 1),
        );
        let _ = fs::remove_dir_all(&stage);
        commit_res?;
    }

    Ok(Some((key, cas_lib)))
}

pub(super) fn materialize_metal_cas(cas_lib: &Path, dest_bundle_dir: &Path) -> Result<()> {
    fs::create_dir_all(dest_bundle_dir)?;
    clone_or_copy_entry(cas_lib, &dest_bundle_dir.join("default.metallib"))
}

pub(super) fn compile_metal_cached(
    metal_files: &[PathBuf],
    source_root: &Path,
    dest_bundle_dir: &Path,
    min_os: &str,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Option<String>> {
    let no_settings = BTreeMap::new();
    let Some((key, cas_lib)) =
        compile_metal_to_cas(metal_files, &no_settings, source_root, min_os, ctx)?
    else {
        return Ok(None);
    };
    materialize_metal_cas(&cas_lib, dest_bundle_dir)?;
    Ok(Some(key))
}

#[cfg(test)]
mod resource_parity_tests {
    use super::*;

    use xcloom_core::toolchain::SdkManifest;

    fn test_manifest(platform: ApplePlatform) -> SdkManifest {
        SdkManifest {
            platform: metal_sdk_name(platform).to_string(),
            canonical_name: format!("{}27.2", metal_sdk_name(platform)),
            sdk_version: "27.2".to_string(),
            sdk_build_version: "24B8118".to_string(),
            dt_xcode: Some("2720".to_string()),
            dt_xcode_build: Some("27B52".to_string()),
            xcode_is_beta: false,
            default_deployment_target: "18.0".to_string(),
            min_deployment_target: Some("18.0".to_string()),
            max_deployment_target: Some("27.2".to_string()),
            build_version_platform_id: 7,
            swift_interface_compiler_version: None,
            swift_concurrency_min_target: None,
            swift_os_runtime_min_target: None,
            swift_compat_not_needed_starting_in: BTreeMap::new(),
        }
    }

    #[test]
    fn spm_resource_bundle_info_plist_matches_xcode_keys_and_binary_format() {
        let manifest = test_manifest(ApplePlatform::IosSimulator);
        let dict = build_spm_resource_bundle_info_plist_from_manifest(
            "FactoryCore",
            "FactoryCore",
            "18.0",
            &["iphone".into(), "ipad".into()],
            ApplePlatform::IosSimulator,
            "25G83",
            &manifest,
        );
        assert_eq!(
            dict.get("BuildMachineOSBuild").and_then(|v| v.as_string()),
            Some("25G83")
        );
        assert_eq!(
            dict.get("CFBundleIdentifier").and_then(|v| v.as_string()),
            Some("factorycore.FactoryCore.resources")
        );
        assert_eq!(
            dict.get("CFBundleName").and_then(|v| v.as_string()),
            Some("FactoryCore_FactoryCore")
        );
        assert_eq!(
            dict.get("MinimumOSVersion").and_then(|v| v.as_string()),
            Some("18.0")
        );
        assert_eq!(
            dict.get("DTPlatformName").and_then(|v| v.as_string()),
            Some("iphonesimulator")
        );
        assert_eq!(
            dict.get("CFBundleSupportedPlatforms")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_string()),
            Some("iPhoneSimulator")
        );
        assert_eq!(
            dict.get("UIDeviceFamily")
                .and_then(|v| v.as_array())
                .map(Vec::len),
            Some(2)
        );

        let td = tempfile::tempdir().unwrap();
        let ios_plist = td.path().join("ios-Info.plist");
        write_bundle_info_plist_file(&ios_plist, &dict, ApplePlatform::IosSimulator, None).unwrap();
        let raw = fs::read(&ios_plist).unwrap();
        assert!(
            raw.starts_with(b"bplist00"),
            "iOS bundle Info.plist must default to Apple binary plist"
        );

        let xml_override = td.path().join("xml-Info.plist");
        write_bundle_info_plist_file(
            &xml_override,
            &dict,
            ApplePlatform::IosSimulator,
            Some("xml"),
        )
        .unwrap();
        assert!(fs::read(&xml_override).unwrap().starts_with(b"<?xml"));

        let mac_plist = td.path().join("mac-Info.plist");
        write_bundle_info_plist_file(&mac_plist, &dict, ApplePlatform::MacOs, None).unwrap();
        assert!(fs::read(&mac_plist).unwrap().starts_with(b"<?xml"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ro_bin = td.path().join("ro-bin-Info.plist");
            fs::write(&ro_bin, b"stale").unwrap();
            fs::set_permissions(&ro_bin, fs::Permissions::from_mode(0o444)).unwrap();
            write_bundle_info_plist_file(&ro_bin, &dict, ApplePlatform::IosSimulator, None)
                .unwrap();
            assert!(fs::read(&ro_bin).unwrap().starts_with(b"bplist00"));

            let ro_xml = td.path().join("ro-xml-Info.plist");
            fs::write(&ro_xml, b"stale").unwrap();
            fs::set_permissions(&ro_xml, fs::Permissions::from_mode(0o444)).unwrap();
            write_bundle_info_plist_file(&ro_xml, &dict, ApplePlatform::MacOs, None).unwrap();
            assert!(fs::read(&ro_xml).unwrap().starts_with(b"<?xml"));
        }
    }
}

pub(super) fn compile_xcstrings_to_cas_entry(
    xcstrings_path: &Path,
    source_root: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(String, PathBuf)> {
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    let rel = display_rel(xcstrings_path, source_root);
    let (len, dig) = ctx
        .stat_cache
        .hash_file(xcstrings_path)
        .with_context(|| format!("reading {}", xcstrings_path.display()))?;
    let mut h = Sha256::new();
    h.update(b"xcloom-direct-xcstrings-v3\0");
    h.update(rel.as_bytes());
    h.update(b"\0");
    h.update(tc.xcode_product_build.as_bytes());
    h.update(b"\0");
    h.update(len.to_le_bytes());
    h.update(dig);
    // The two compilers produce different `.strings` output; never share an entry between them.
    h.update(if tc.xcstringstool_bin.is_some() {
        b"\0backend=xcstringstool".as_slice()
    } else {
        b"\0backend=xcloom-xcstrings".as_slice()
    });
    let key = hex::encode(h.finalize());
    let cas_entry = cache_dir.join("xcstrings").join(&key);

    if cas_hit_dir(&cas_entry) {
        counters.hit();
        if ctx.global_cache_dir == Some(cache_dir) {
            counters.record_global_use("xcstrings", &key);
        }
    } else {
        counters.miss_resource("String Catalog (.xcstrings)");
        let stage = cache_dir.join("xcstrings").join(format!(
            ".work-{}-{}",
            std::process::id(),
            NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&stage)?;
        {
            let _permit = ctx.budget.map(|b| b.acquire_c_slot());
            if let Some(ref tool) = tc.xcstringstool_bin {
                let args = vec![
                    "compile".into(),
                    "--output-directory".into(),
                    stage.display().to_string(),
                    "--serialization-format".into(),
                    "binary".into(),
                    xcstrings_path.display().to_string(),
                ];
                // Xcode fails the build when `xcstringstool compile` rejects a catalog; so do
                // we, instead of quietly compiling it another way under the same key.
                if let Err(err) = run_direct_tool_ctx(tool, &args, None, ctx, "xcstringstool") {
                    let _ = fs::remove_dir_all(&stage);
                    return Err(err.context(format!(
                        "xcstringstool compile failed for {}",
                        xcstrings_path.display()
                    )));
                }
            } else {
                let _ = compile_xcstrings_to_lproj(xcstrings_path, &stage)?;
            }
        }
        let commit_res = atomic_commit_dir_to_cas(&stage, &cas_entry, PublishMeta::default());
        let _ = fs::remove_dir_all(&stage);
        commit_res?;
    }

    Ok((key, cas_entry))
}

pub(super) fn materialize_xcstrings_cas_entry(
    cas_entry: &Path,
    dest_bundle_dir: &Path,
) -> Result<()> {
    fs::create_dir_all(dest_bundle_dir)?;
    let mut entries: Vec<PathBuf> = fs::read_dir(cas_entry)?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for src in entries {
        let Some(fname) = src.file_name() else {
            continue;
        };
        let is_lproj_dir = src.is_dir() && fname.to_str().is_some_and(|n| n.ends_with(".lproj"));
        if is_lproj_dir {
            // Merge compiled `.strings`/`.stringsdict` inside `<lang>.lproj` without removing
            // sibling localized files (e.g. `InfoPlist.strings`, `Localizable.strings`, `.nib`).
            let dst_lproj = dest_bundle_dir.join(fname);
            fs::create_dir_all(&dst_lproj)?;
            ensure_tree_owner_writable(&dst_lproj);
            let mut children: Vec<PathBuf> =
                fs::read_dir(&src)?.flatten().map(|e| e.path()).collect();
            children.sort();
            for child in children {
                if let Some(cfname) = child.file_name() {
                    clone_or_copy_entry(&child, &dst_lproj.join(cfname))?;
                }
            }
        } else {
            clone_or_copy_entry(&src, &dest_bundle_dir.join(fname))?;
        }
    }
    Ok(())
}

pub(super) fn compile_xcstrings_cached(
    xcstrings_path: &Path,
    source_root: &Path,
    dest_bundle_dir: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<String> {
    let (key, cas_entry) = compile_xcstrings_to_cas_entry(xcstrings_path, source_root, ctx)?;
    materialize_xcstrings_cas_entry(&cas_entry, dest_bundle_dir)?;
    Ok(key)
}

pub(super) fn compute_xcstrings_symbols_cache_key_with_stat_cache(
    xcstrings_path: &Path,
    source_root: &Path,
    xcode_product_build: &str,
    generate_symbols: bool,
    stat_cache: Option<&StatHashCache>,
) -> Result<String> {
    let rel = display_rel(xcstrings_path, source_root);
    let (file_len, file_sha) = if let Some(sc) = stat_cache {
        sc.hash_file(xcstrings_path)
            .with_context(|| format!("hashing {}", xcstrings_path.display()))?
    } else {
        let bytes = fs::read(xcstrings_path)
            .with_context(|| format!("reading {}", xcstrings_path.display()))?;
        (bytes.len() as u64, Sha256::digest(&bytes).into())
    };
    let mut h = Sha256::new();
    h.update(b"xcloom-direct-xcstrings-symbols-v2\0");
    h.update(rel.as_bytes());
    h.update(b"\0");
    h.update(xcode_product_build.as_bytes());
    h.update(b"\0");
    h.update([u8::from(generate_symbols)]);
    h.update(file_len.to_le_bytes());
    h.update(file_sha);
    Ok(hex::encode(h.finalize()))
}

#[cfg(test)]
pub(super) fn compute_xcstrings_symbols_cache_key(
    xcstrings_path: &Path,
    source_root: &Path,
    xcode_product_build: &str,
    generate_symbols: bool,
) -> Result<String> {
    compute_xcstrings_symbols_cache_key_with_stat_cache(
        xcstrings_path,
        source_root,
        xcode_product_build,
        generate_symbols,
        None,
    )
}

/// Generate Swift string-catalog symbol extensions (`GeneratedStringSymbols_<Table>.swift`) via
/// `xcstringstool generate-symbols --language swift`, cached content-addressed under
/// `<cache_dir>/xcstrings-symbols/<sha256>/`.
pub(super) fn generate_xcstrings_swift_symbols_cached(
    xcstrings_paths: &[PathBuf],
    source_root: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<PathBuf>> {
    if xcstrings_paths.is_empty() {
        return Ok(Vec::new());
    }
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    let per_catalog: Vec<Vec<PathBuf>> = run_resource_items_parallel(
        xcstrings_paths,
        ctx,
        |xcstrings_path| -> Result<Vec<PathBuf>> {
            if !xcstrings_path.is_file() {
                return Ok(Vec::new());
            }
            let key = compute_xcstrings_symbols_cache_key_with_stat_cache(
                xcstrings_path,
                source_root,
                &tc.xcode_product_build,
                true,
                Some(ctx.stat_cache),
            )?;
            let cas_entry = cache_dir.join("xcstrings-symbols").join(&key);
            if cas_hit_dir(&cas_entry) {
                counters.hit();
                if ctx.global_cache_dir == Some(cache_dir) {
                    counters.record_global_use("xcstrings-symbols", &key);
                }
            } else {
                let Some(ref tool) = tc.xcstringstool_bin else {
                    bail!(
                        "STRING_CATALOG_GENERATE_SYMBOLS=YES requires xcstringstool under {}",
                        tc.developer_dir.display()
                    );
                };
                counters.miss_resource("String Catalog symbols (.xcstrings)");
                let stage = cache_dir.join("xcstrings-symbols").join(format!(
                    ".work-{}-{}",
                    std::process::id(),
                    NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir_all(&stage)?;
                let run_res = {
                    let _permit = ctx.budget.map(|b| b.acquire_c_slot());
                    let args = vec![
                        "generate-symbols".to_string(),
                        xcstrings_path.display().to_string(),
                        "--output-directory".to_string(),
                        stage.display().to_string(),
                        "--language".to_string(),
                        "swift".to_string(),
                    ];
                    run_direct_tool_ctx(tool, &args, None, ctx, "xcstringstool generate-symbols")
                };
                if let Err(err) = run_res {
                    let _ = fs::remove_dir_all(&stage);
                    return Err(err);
                }
                let commit_res =
                    atomic_commit_dir_to_cas(&stage, &cas_entry, PublishMeta::default());
                let _ = fs::remove_dir_all(&stage);
                commit_res?;
            }
            let mut swift_files: Vec<PathBuf> = fs::read_dir(&cas_entry)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
                })
                .collect();
            swift_files.sort();
            Ok(swift_files)
        },
    )?;
    let mut generated_swift: Vec<PathBuf> = Vec::new();
    for swift_files in per_catalog {
        for sf in swift_files {
            if !generated_swift.contains(&sf) {
                generated_swift.push(sf);
            }
        }
    }
    generated_swift
        .iter()
        .map(|p| materialize_cas_output(ctx, p))
        .collect()
}

/// Two-argument deployment-target flag pair for Xcode's `momc` (`--<platform>-deployment-target`
/// followed by `<min_os>` as a separate argv element; Apple's `momc` silently ignores the
/// single-token `=<min_os>` form).
pub(super) fn momc_deployment_target_args(platform: ApplePlatform, min_os: &str) -> [String; 2] {
    let flag = match platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator => "--iphoneos-deployment-target",
        ApplePlatform::MacOs => "--macosx-deployment-target",
        ApplePlatform::WatchOs => "--watchos-deployment-target",
        ApplePlatform::TvOs => "--appletvos-deployment-target",
        ApplePlatform::VisionOs => "--xros-deployment-target",
    };
    [flag.to_string(), min_os.to_string()]
}

/// Compile Core Data `.xcdatamodeld` / `.xcdatamodel` bundles into `.momd` / `.mom` via Xcode's
/// `momc`, cached content-addressed under `<cache_dir>/momc/<sha256>/`.
pub(super) fn compile_momc_to_cas(
    models: &[PathBuf],
    source_root: &Path,
    module_name: &str,
    min_os: &str,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<(String, PathBuf, String)>> {
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    if models.is_empty() {
        return Ok(Vec::new());
    }
    let momc = tc
        .momc_bin
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("momc not found in Xcode DEVELOPER_DIR"))?;
    run_resource_items_parallel(models, ctx, |model| -> Result<(String, PathBuf, String)> {
        if !model.exists() {
            bail!("Core Data model does not exist: {}", model.display());
        }
        let stem = model
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("invalid Core Data model name: {}", model.display()))?;
        let ext = model
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let out_name = if ext == "xcdatamodeld" {
            format!("{stem}.momd")
        } else {
            format!("{stem}.mom")
        };

        let rel = display_rel(model, source_root);
        let mut model_files: Vec<(String, PathBuf)> = Vec::new();
        if model.is_dir() {
            collect_dir_files_sorted(model, &rel, &mut model_files)?;
        } else {
            model_files.push((rel.clone(), model.clone()));
        }
        model_files.sort_by(|a, b| a.0.cmp(&b.0));

        let mut h = Sha256::new();
        h.update(b"xcloom-direct-momc-v2\0");
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(module_name.as_bytes());
        h.update(b"\0");
        h.update(tc.sdk_target().sdk_platform_name().as_bytes());
        h.update(b"\0");
        h.update(min_os.as_bytes());
        h.update(b"\0");
        h.update(tc.xcode_product_build.as_bytes());
        h.update(b"\0");
        for (f_rel, f_path) in &model_files {
            let (len, dig) = ctx
                .stat_cache
                .hash_file(f_path)
                .with_context(|| format!("reading Core Data model file {}", f_path.display()))?;
            h.update(f_rel.as_bytes());
            h.update(b"\0");
            h.update(len.to_le_bytes());
            h.update(dig);
        }
        let key = hex::encode(h.finalize());
        let cas_entry = cache_dir.join("momc").join(&key);

        if cas_entry.join(&out_name).exists() {
            counters.hit();
        } else {
            counters.miss_resource("CoreData model (momc)");
            let stage = cache_dir.join("momc").join(format!(
                ".work-{}-{}",
                std::process::id(),
                NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&stage)?;
            let out_target = stage.join(&out_name);
            let [dt_flag, dt_ver] = momc_deployment_target_args(tc.platform, min_os);
            let args = vec![
                format!("--sdkroot={}", tc.sdk_path.display()),
                dt_flag,
                dt_ver,
                "--action".into(),
                "compile".into(),
                "--module".into(),
                module_name.to_string(),
                model.display().to_string(),
                out_target.display().to_string(),
            ];
            let res = {
                let _permit = ctx.budget.map(|b| b.acquire_c_slot());
                run_direct_tool_ctx(momc, &args, None, ctx, &format!("momc ({stem})"))
            };
            if let Err(err) = res {
                let _ = fs::remove_dir_all(&stage);
                return Err(err);
            }
            if !out_target.exists() {
                let _ = fs::remove_dir_all(&stage);
                bail!(
                    "momc succeeded for {} but did not produce {}",
                    model.display(),
                    out_target.display()
                );
            }
            let commit_res = atomic_commit_dir_to_cas(&stage, &cas_entry, PublishMeta::default());
            let _ = fs::remove_dir_all(&stage);
            commit_res?;
        }

        Ok((key, cas_entry, out_name))
    })
}

pub(super) fn materialize_momc_cas(
    compiled: &[(String, PathBuf, String)],
    dest_bundle_dir: &Path,
) -> Result<()> {
    if compiled.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dest_bundle_dir)?;
    for (_, cas_entry, out_name) in compiled {
        clone_or_copy_entry(&cas_entry.join(out_name), &dest_bundle_dir.join(out_name))?;
    }
    Ok(())
}

/// Compile Core Data `.xcdatamodeld` / `.xcdatamodel` bundles into `.momd` / `.mom` via Xcode's
/// `momc`, cached content-addressed under `<cache_dir>/momc/<sha256>/`.
pub(super) fn compile_momc_cached(
    models: &[PathBuf],
    source_root: &Path,
    dest_bundle_dir: &Path,
    module_name: &str,
    min_os: &str,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<String>> {
    let compiled = compile_momc_to_cas(models, source_root, module_name, min_os, ctx)?;
    materialize_momc_cas(&compiled, dest_bundle_dir)?;
    Ok(compiled.into_iter().map(|(k, _, _)| k).collect())
}

/// Generated Swift/ObjC source files produced by `momc --action generate`, `coremlc generate`, or
/// `intentbuilderc generate`.
#[derive(Debug, Clone, Default)]
pub(super) struct GeneratedModelSources {
    pub(super) swift_files: Vec<PathBuf>,
    pub(super) objc_m_files: Vec<PathBuf>,
    pub(super) objc_header_dirs: Vec<PathBuf>,
}

impl GeneratedModelSources {
    /// The same sources cloned out of the cache roots (see [`materialize_cas_output`]).
    pub(super) fn materialized(self, ctx: &DirectBuildCtx<'_>) -> Result<Self> {
        let map = |v: Vec<PathBuf>| -> Result<Vec<PathBuf>> {
            v.iter().map(|p| materialize_cas_output(ctx, p)).collect()
        };
        Ok(Self {
            swift_files: map(self.swift_files)?,
            objc_m_files: map(self.objc_m_files)?,
            objc_header_dirs: map(self.objc_header_dirs)?,
        })
    }

    pub(super) fn extend(&mut self, other: Self) {
        for sf in other.swift_files {
            if !self.swift_files.contains(&sf) {
                self.swift_files.push(sf);
            }
        }
        for mf in other.objc_m_files {
            if !self.objc_m_files.contains(&mf) {
                self.objc_m_files.push(mf);
            }
        }
        for hd in other.objc_header_dirs {
            if !self.objc_header_dirs.contains(&hd) {
                self.objc_header_dirs.push(hd);
            }
        }
    }

    pub(super) fn objc_pbx_sources(&self) -> Vec<crate::pbxproj_build::PbxSourceFile> {
        self.objc_m_files
            .iter()
            .filter_map(|p| {
                let lang = crate::pbxproj_build::SourceLanguage::from_path(p)?;
                Some(crate::pbxproj_build::PbxSourceFile {
                    path: p.clone(),
                    language: lang,
                    compiler_flags: Vec::new(),
                })
            })
            .collect()
    }
}

pub(super) fn target_effective_swift_version_for_codegen(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
) -> Option<String> {
    target
        .build_settings
        .get("SWIFT_VERSION")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|raw| {
            let norm = normalize_xcode_swift_language_mode(raw);
            if norm.contains('.') {
                norm
            } else {
                format!("{norm}.0")
            }
        })
}

pub(super) fn collect_generated_sources_from_dir(
    dir: &Path,
    out: &mut GeneratedModelSources,
) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    collect_dir_files_sorted(dir, "", &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut header_dirs: Vec<PathBuf> = Vec::new();
    for (_, p) in files {
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "swift" => {
                if !out.swift_files.contains(&p) {
                    out.swift_files.push(p);
                }
            }
            "m" | "mm" | "c" | "cpp" | "cc" | "cxx" => {
                if !out.objc_m_files.contains(&p) {
                    out.objc_m_files.push(p);
                }
            }
            "h" | "hh" | "hpp" | "hxx" => {
                if let Some(parent) = p.parent() {
                    let pb = parent.to_path_buf();
                    if !header_dirs.contains(&pb) {
                        header_dirs.push(pb);
                    }
                }
            }
            _ => {}
        }
    }
    for hd in header_dirs {
        if !out.objc_header_dirs.contains(&hd) {
            out.objc_header_dirs.push(hd);
        }
    }
    Ok(())
}

/// Generate Swift / Objective-C NSManagedObject subclass & property sources from Core Data
/// `.xcdatamodeld` / `.xcdatamodel` bundles (`codeGenerationType="class"` / `"category"`) via
/// Xcode's `momc --action generate`, cached content-addressed under `<cache_dir>/momc-gen/<sha256>/`.
pub(super) fn generate_momc_sources_cached(
    models: &[PathBuf],
    source_root: &Path,
    module_name: &str,
    min_os: &str,
    swift_version: Option<&str>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<GeneratedModelSources> {
    let mut out = GeneratedModelSources::default();
    if models.is_empty() {
        return Ok(out);
    }
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    let momc = tc
        .momc_bin
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("momc not found in Xcode DEVELOPER_DIR"))?;

    let swift_ver_flag = swift_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let norm = normalize_xcode_swift_language_mode(s);
            if norm.contains('.') {
                norm
            } else {
                format!("{norm}.0")
            }
        });

    for model in models {
        if !model.exists() {
            bail!("Core Data model does not exist: {}", model.display());
        }
        let stem = model
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("invalid Core Data model name: {}", model.display()))?;
        let rel = display_rel(model, source_root);
        let mut model_files: Vec<(String, PathBuf)> = Vec::new();
        if model.is_dir() {
            collect_dir_files_sorted(model, &rel, &mut model_files)?;
        } else {
            model_files.push((rel.clone(), model.clone()));
        }
        model_files.sort_by(|a, b| a.0.cmp(&b.0));

        let mut h = Sha256::new();
        h.update(b"xcloom-direct-momc-gen-v2\0");
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(module_name.as_bytes());
        h.update(b"\0");
        h.update(tc.sdk_target().sdk_platform_name().as_bytes());
        h.update(b"\0");
        h.update(min_os.as_bytes());
        h.update(b"\0");
        h.update(swift_ver_flag.as_deref().unwrap_or("").as_bytes());
        h.update(b"\0");
        h.update(tc.xcode_product_build.as_bytes());
        h.update(b"\0");
        for (f_rel, f_path) in &model_files {
            let (len, dig) = ctx
                .stat_cache
                .hash_file(f_path)
                .with_context(|| format!("reading Core Data model file {}", f_path.display()))?;
            h.update(f_rel.as_bytes());
            h.update(b"\0");
            h.update(len.to_le_bytes());
            h.update(dig);
        }
        let key = hex::encode(h.finalize());
        let cas_entry = cache_dir.join("momc-gen").join(&key);

        if cas_entry.join(".done").is_file() {
            counters.hit();
            if ctx.global_cache_dir == Some(cache_dir) {
                counters.record_global_use("momc-gen", &key);
            }
        } else {
            counters.miss_resource("CoreData codegen (momc)");
            let stage = cache_dir.join("momc-gen").join(format!(
                ".work-{}-{}",
                std::process::id(),
                NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&stage)?;
            let [dt_flag, dt_ver] = momc_deployment_target_args(tc.platform, min_os);
            let mut args = vec![
                format!("--sdkroot={}", tc.sdk_path.display()),
                dt_flag,
                dt_ver,
                "--action".into(),
                "generate".into(),
                "--module".into(),
                module_name.to_string(),
            ];
            if let Some(ref sv) = swift_ver_flag {
                args.push("--swift-version".into());
                args.push(sv.clone());
            }
            args.push(model.display().to_string());
            args.push(stage.display().to_string());
            let res = run_direct_tool_ctx(
                momc,
                &args,
                None,
                ctx,
                &format!("momc --action generate ({stem})"),
            );
            if let Err(err) = res {
                let _ = fs::remove_dir_all(&stage);
                return Err(err);
            }
            fs::write(stage.join(".done"), b"ok")?;
            let commit_res = atomic_commit_dir_to_cas(&stage, &cas_entry, PublishMeta::default());
            let _ = fs::remove_dir_all(&stage);
            commit_res?;
        }

        collect_generated_sources_from_dir(&cas_entry, &mut out)?;
    }

    out.swift_files.sort();
    out.objc_m_files.sort();
    out.objc_header_dirs.sort();
    out.materialized(ctx)
}

/// Compile Core Data `.xcmappingmodel` bundles into `.cdm` via Xcode's `mapc`, cached
/// content-addressed under `<cache_dir>/mapc/<sha256>/`.
pub(super) fn compile_mapc_to_cas(
    mapping_models: &[PathBuf],
    source_root: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<(PathBuf, String)>> {
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    if mapping_models.is_empty() {
        return Ok(Vec::new());
    }
    let mapc = tc
        .mapc_bin
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("mapc not found in Xcode DEVELOPER_DIR"))?;
    run_resource_items_parallel(mapping_models, ctx, |model| -> Result<(PathBuf, String)> {
        if !model.exists() {
            bail!(
                "Core Data mapping model does not exist: {}",
                model.display()
            );
        }
        let stem = model
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("invalid Core Data mapping model name: {}", model.display())
            })?;
        ensure_safe_bundle_leaf_name(stem, "Core Data mapping model name")?;
        let out_name = format!("{stem}.cdm");

        let rel = display_rel(model, source_root);
        let mut model_files: Vec<(String, PathBuf)> = Vec::new();
        if model.is_dir() {
            collect_dir_files_sorted(model, &rel, &mut model_files)?;
        } else {
            model_files.push((rel.clone(), model.clone()));
        }
        model_files.sort_by(|a, b| a.0.cmp(&b.0));

        let mut h = Sha256::new();
        h.update(b"xcloom-direct-mapc-v1\0");
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(tc.sdk_target().sdk_platform_name().as_bytes());
        h.update(b"\0");
        h.update(tc.xcode_product_build.as_bytes());
        h.update(b"\0");
        for (f_rel, f_path) in &model_files {
            let (len, dig) = ctx.stat_cache.hash_file(f_path).with_context(|| {
                format!("hashing Core Data mapping model file {}", f_path.display())
            })?;
            h.update(f_rel.as_bytes());
            h.update(b"\0");
            h.update(len.to_le_bytes());
            h.update(dig);
        }
        let key = hex::encode(h.finalize());
        let cas_entry = cache_dir.join("mapc").join(&key);

        if cas_entry.join(&out_name).exists() {
            counters.hit();
            if ctx.global_cache_dir == Some(cache_dir) {
                counters.record_global_use("mapc", &key);
            }
        } else {
            counters.miss_resource("CoreData mapping model (mapc)");
            let stage = cache_dir.join("mapc").join(format!(
                ".work-{}-{}",
                std::process::id(),
                NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&stage)?;
            let out_target = stage.join(&out_name);
            let args = vec![
                model.display().to_string(),
                out_target.display().to_string(),
                "--mapc-no-warnings".into(),
            ];
            let res = {
                let _permit = ctx.budget.map(|b| b.acquire_c_slot());
                run_direct_tool_ctx(mapc, &args, None, ctx, &format!("mapc ({stem})"))
            };
            if let Err(err) = res {
                let _ = fs::remove_dir_all(&stage);
                return Err(err);
            }
            if !out_target.exists() {
                let _ = fs::remove_dir_all(&stage);
                bail!(
                    "mapc succeeded for {} but did not produce {}",
                    model.display(),
                    out_target.display()
                );
            }
            let commit_res = atomic_commit_dir_to_cas(&stage, &cas_entry, PublishMeta::default());
            let _ = fs::remove_dir_all(&stage);
            commit_res?;
        }

        Ok((cas_entry, out_name))
    })
}

pub(super) fn materialize_mapc_cas(
    compiled: &[(PathBuf, String)],
    dest_bundle_dir: &Path,
) -> Result<()> {
    if compiled.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dest_bundle_dir)?;
    for (cas_entry, out_name) in compiled {
        clone_or_copy_entry(&cas_entry.join(out_name), &dest_bundle_dir.join(out_name))?;
    }
    Ok(())
}

/// Compile Core Data `.xcmappingmodel` bundles into `.cdm` via Xcode's `mapc`, cached
/// content-addressed under `<cache_dir>/mapc/<sha256>/`.
pub(super) fn compile_mapc_cached(
    mapping_models: &[PathBuf],
    source_root: &Path,
    dest_bundle_dir: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<()> {
    let compiled = compile_mapc_to_cas(mapping_models, source_root, ctx)?;
    materialize_mapc_cas(&compiled, dest_bundle_dir)
}

#[derive(Debug, Clone)]
pub(super) struct DsymJob {
    pub(super) bundle_name: String,
    pub(super) exec_name: String,
    pub(super) bundle_id: String,
    pub(super) short_version: String,
    pub(super) macho_path: PathBuf,
}

/// Generate a `<bundle_name>.dSYM` bundle for an unstripped Mach-O executable using `dsymutil`,
/// preserving Apple's exact `Contents/Resources/DWARF/<exec_name>` + `Info.plist` layout and
/// caching content-addressed in `<cache_dir>/dsym/<key>/<bundle_name>.dSYM` by input Mach-O SHA-256.
pub(super) fn generate_dsym_cached(
    job: &DsymJob,
    dest_products_dir: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<PathBuf> {
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    let dsymutil = tc
        .dsymutil_bin
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("dsymutil not found in Xcode toolchain or /usr/bin"))?;
    let (_, macho_sha256) = ctx.stat_cache.hash_file(&job.macho_path).with_context(|| {
        format!(
            "reading unstripped Mach-O for dSYM: {}",
            job.macho_path.display()
        )
    })?;
    let dsym_leaf = format!("{}.dSYM", job.bundle_name);
    let safe_exec_name = if job.exec_name.trim().is_empty() {
        job.bundle_name
            .split('.')
            .next()
            .unwrap_or("bin")
            .to_string()
    } else {
        job.exec_name.clone()
    };

    let mut h = Sha256::new();
    h.update(b"xcloom-direct-dsym-v2\0");
    h.update(tc.xcode_product_build.as_bytes());
    h.update(b"\0");
    h.update(dsym_leaf.as_bytes());
    h.update(b"\0");
    h.update(safe_exec_name.as_bytes());
    h.update(b"\0");
    h.update(job.bundle_id.as_bytes());
    h.update(b"\0");
    h.update(job.short_version.as_bytes());
    h.update(b"\0");
    h.update(macho_sha256);
    let key = hex::encode(h.finalize());

    let cas_entry = cache_dir.join("dsym").join(&key);
    let cas_dsym = cas_entry.join(&dsym_leaf);
    if cas_dsym.join("Contents/Resources/DWARF").is_dir() {
        counters.hit();
        if ctx.global_cache_dir == Some(cache_dir) {
            counters.record_global_use("dsym", &key);
        }
    } else {
        counters.miss();
        counters.record_miss_example("dSYM generation (dsymutil)");
        let stage = cache_dir.join("dsym").join(format!(
            ".work-{}-{}",
            std::process::id(),
            NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let stage_in_dir = stage.join(".in");
        fs::create_dir_all(&stage_in_dir)?;
        // Clone the unstripped binary under its real executable leaf name so `dsymutil` emits
        // `Contents/Resources/DWARF/<exec_name>` and `Relocations/<arch>/<exec_name>.yml` instead of `bin`.
        let staged_in_bin = stage_in_dir.join(&safe_exec_name);
        clone_or_copy_entry(&job.macho_path, &staged_in_bin)?;
        let staged_dsym = stage.join(&dsym_leaf);
        let args = vec![
            staged_in_bin.display().to_string(),
            "-o".into(),
            staged_dsym.display().to_string(),
        ];
        let res = run_direct_tool_ctx(
            dsymutil,
            &args,
            None,
            ctx,
            &format!("dsymutil ({})", job.bundle_name),
        );
        let _ = fs::remove_dir_all(&stage_in_dir);
        if let Err(err) = res {
            let _ = fs::remove_dir_all(&stage);
            return Err(err);
        }
        if !staged_dsym.join("Contents/Resources/DWARF").is_dir() {
            let _ = fs::remove_dir_all(&stage);
            bail!(
                "dsymutil completed for {} without emitting DWARF payload in {}",
                job.macho_path.display(),
                staged_dsym.display()
            );
        }
        // Align `Contents/Info.plist` `CFBundleIdentifier` and `CFBundleShortVersionString` with Xcode.
        let dsym_plist = staged_dsym.join("Contents/Info.plist");
        if dsym_plist.is_file()
            && let Ok((mut dict, fmt)) = read_plist_preserving_format(&dsym_plist)
        {
            let mut changed = false;
            if !job.bundle_id.is_empty() {
                dict.insert(
                    "CFBundleIdentifier".into(),
                    PlistValue::String(format!("com.apple.xcode.dsym.{}", job.bundle_id)),
                );
                changed = true;
            }
            if !job.short_version.is_empty() {
                dict.insert(
                    "CFBundleShortVersionString".into(),
                    PlistValue::String(job.short_version.clone()),
                );
                changed = true;
            }
            if changed {
                let _ = xcloom_core::plist_ext::write_plist_with_format(&dsym_plist, &dict, fmt);
            }
        }
        let commit_res = atomic_commit_dir_to_cas(&stage, &cas_entry, PublishMeta::default());
        let _ = fs::remove_dir_all(&stage);
        commit_res?;
    }

    fs::create_dir_all(dest_products_dir)?;
    let dst_dsym = dest_products_dir.join(&dsym_leaf);
    clone_or_copy_entry(&cas_dsym, &dst_dsym)?;
    Ok(dst_dsym)
}

/// Combine multiple single-architecture Mach-O slices (e.g. `arm64` + `arm64_32` for watchOS)
/// into a universal fat Mach-O executable using `lipo -create`, cached in CAS by input digests.
pub(super) fn lipo_universal_cached(
    slices: &[(&str, &Path)],
    out_path: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(String, PathBuf)> {
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    if slices.is_empty() {
        bail!("lipo_universal_cached called with zero architecture slices");
    }
    if slices.len() == 1 {
        let (_, sha) = ctx.stat_cache.hash_file(slices[0].1)?;
        let key = hex::encode(sha);
        clone_or_copy_entry(slices[0].1, out_path)?;
        set_exec_permissions(out_path)?;
        return Ok((key, slices[0].1.to_path_buf()));
    }
    let lipo_bin = tc
        .lipo_bin
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("lipo not found in Xcode toolchain or /usr/bin"))?;
    let mut h = Sha256::new();
    h.update(b"xcloom-direct-lipo-v2\0");
    let mut sorted: Vec<(&str, &Path, u64, [u8; 32])> = Vec::with_capacity(slices.len());
    for &(arch, path) in slices {
        let (len, d) = ctx.stat_cache.hash_file(path)?;
        sorted.push((arch, path, len, d));
    }
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    for (arch, _, len, d) in &sorted {
        h.update(arch.as_bytes());
        h.update(b"\0");
        h.update(len.to_le_bytes());
        h.update(d);
    }
    let key = hex::encode(h.finalize());
    let cas_bin = cache_dir.join("lipo").join(&key).join("bin");
    if cas_hit_file(&cas_bin) {
        counters.hit();
        if ctx.global_cache_dir == Some(cache_dir) {
            counters.record_global_use("lipo", &key);
        }
    } else {
        counters.miss_link("universal binary (lipo)");
        let tmp_out = unique_cache_tmp_path(&cache_dir.join("lipo"), &key, "bin");
        if let Some(parent) = tmp_out.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut args: Vec<String> = vec!["-create".into()];
        for (_, p, _, _) in &sorted {
            args.push(p.display().to_string());
        }
        args.push("-output".into());
        args.push(tmp_out.display().to_string());
        if let Err(e) = run_direct_tool_ctx(lipo_bin, &args, None, ctx, "lipo -create") {
            let _ = fs::remove_file(&tmp_out);
            return Err(e);
        }
        set_exec_permissions(&tmp_out)?;
        atomic_commit_file_to_cas(&tmp_out, &cas_bin, PublishMeta::default())?;
        let _ = fs::remove_file(&tmp_out);
    }
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    clone_or_copy_entry(&cas_bin, out_path)?;
    set_exec_permissions(out_path)?;
    Ok((key, cas_bin))
}
