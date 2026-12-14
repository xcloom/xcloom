//! Asset catalog (`actool` + pure-Rust `xcloom-car`) compilation, icon/accent resolution,
//! and asset-symbol Swift generation.

use super::super::keys::{
    atomic_commit_dir_to_cas, cas_hit_dir, cas_valid_dir, compute_actool_cache_key_for_inputs,
    materialize_cas_output, ActoolKeyInputs,
};
use super::super::toolchain::run_direct_tool_ctx;
use super::super::DirectBuildCtx;
use super::make_cas_stage_dir;
use crate::spm_graph::StatHashCache;
use anyhow::Result;
use plist::{Dictionary, Value as PlistValue};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_sign::write_entitlements_plist_file;

pub(in crate::direct_macos) struct ActoolResult {
    #[allow(dead_code)]
    pub(in crate::direct_macos) key: String,
    pub(in crate::direct_macos) partial_info_plist: Dictionary,
    pub(in crate::direct_macos) generated_symbols_swift: Option<PathBuf>,
}

/// Whether `actool --generate-swift-asset-symbols` should run for this target.
/// Matches Xcode `AssetCatalogCompiler.xcspec`: `ASSETCATALOG_COMPILER_GENERATE_ASSET_SYMBOLS`
/// defaults to `YES` when unset, and is disabled when explicitly empty, `NO`, `0`, or `false`.
pub(in crate::direct_macos) fn target_generates_swift_asset_symbols(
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
pub(in crate::direct_macos) fn target_generates_swift_asset_symbol_extensions(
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

pub(in crate::direct_macos) fn target_generates_string_catalog_symbols(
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

pub(in crate::direct_macos) fn target_xcstrings_files(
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

pub(in crate::direct_macos) struct ActoolRequest<'a> {
    pub(in crate::direct_macos) catalogs: &'a [PathBuf],
    pub(in crate::direct_macos) source_root: &'a Path,
    pub(in crate::direct_macos) dest_bundle_dir: Option<&'a Path>,
    pub(in crate::direct_macos) min_os: &'a str,
    pub(in crate::direct_macos) app_icon_name: Option<&'a str>,
    pub(in crate::direct_macos) accent_color_name: Option<&'a str>,
    pub(in crate::direct_macos) widget_bg_color_name: Option<&'a str>,
    pub(in crate::direct_macos) device_families: &'a [String],
    pub(in crate::direct_macos) dev_lang: &'a str,
    /// Generate `GeneratedAssetSymbols.swift` via `actool --generate-swift-asset-symbols`.
    /// Enabled by default for Xcode native targets (gated by
    /// `ASSETCATALOG_COMPILER_GENERATE_ASSET_SYMBOLS`) and for SwiftPM targets containing Swift
    /// sources and `.xcassets` catalogs (with `generate_swift_asset_symbol_extensions: false`,
    /// matching Xcode's SwiftPM `actool` invocation).
    pub(in crate::direct_macos) generate_swift_asset_symbols: bool,
    /// Value forwarded to `actool --generate-swift-asset-symbol-extensions` (`YES` or `NO`).
    /// Xcode native targets default to `false` (controlled by
    /// `ASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS`).
    pub(in crate::direct_macos) generate_swift_asset_symbol_extensions: bool,
    /// Optional `ASSETCATALOG_COMPILER_OPTIMIZATION` mode (`"space"` or `"time"`).
    pub(in crate::direct_macos) asset_optimization: Option<&'a str>,
}

fn resolve_catalog_named_set<'a>(
    catalogs: &[PathBuf],
    raw_name: Option<&'a str>,
    suffix: &str,
) -> Option<&'a str> {
    let trimmed = raw_name.map(str::trim).filter(|s| !s.is_empty())?;
    xcloom_car::catalog_contains_named_set(catalogs, trimmed, suffix).then_some(trimmed)
}

pub(in crate::direct_macos) fn resolve_catalog_app_icon<'a>(
    catalogs: &[PathBuf],
    raw_name: Option<&'a str>,
) -> Option<&'a str> {
    let trimmed = raw_name.map(str::trim).filter(|s| !s.is_empty())?;
    xcloom_car::APP_ICON_SET_DIR_EXTS
        .iter()
        .any(|ext| xcloom_car::catalog_contains_named_set(catalogs, trimmed, ext))
        .then_some(trimmed)
}

fn catalogs_contain_dir_ext(catalogs: &[PathBuf], exts: &[&str]) -> bool {
    fn walk(dir: &Path, depth: usize, exts: &[&str]) -> bool {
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
                // Ordinary symlinked asset files (e.g. a symlinked `.png`) cannot be a matching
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
                && exts.iter().any(|want| ext.eq_ignore_ascii_case(want))
            {
                return true;
            }
            if walk(&path, depth + 1, exts) {
                return true;
            }
        }
        false
    }
    catalogs.iter().any(|c| match fs::symlink_metadata(c) {
        Ok(meta) if meta.file_type().is_symlink() => true,
        Ok(meta) if meta.is_dir() => walk(c, 0, exts),
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    })
}

/// Whether `catalogs` contain a resolved primary app icon or any app-icon set directory matching
/// [`xcloom_car::APP_ICON_SET_DIR_EXTS`] (`*.appiconset`, `*.stickersiconset`, `*.brandassets`,
/// `*.iconstack`, `*.solidimagestack`). Used to decide when
/// `ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR = all|none` must delegate to Apple `actool`
/// instead of `xcloom-car` (iconless catalogs such as color-only widget extensions are unaffected
/// by `--standalone-icon-behavior` and stay on the `xcloom-car` fast path). Fails closed (`true`,
/// delegating to `actool`) on unreadable directories, excessive nesting (`> 16`), or symlinked
/// directories.
pub(in crate::direct_macos) fn catalogs_contain_any_app_icon(
    catalogs: &[PathBuf],
    app_icon_name: Option<&str>,
) -> bool {
    resolve_catalog_app_icon(catalogs, app_icon_name).is_some()
        || catalogs_contain_dir_ext(catalogs, xcloom_car::APP_ICON_SET_DIR_EXTS)
}

/// Directory extensions inside `.xcassets` that represent iMessage Sticker Pack content
/// (`xcloom-car` does not emit `.stickerpack` / `.stickersiconset` runtime bundles, so catalogs
/// containing any of these delegate directly to Apple `actool`).
const STICKER_ASSET_DIR_EXTS: &[&str] = &[
    "stickerpack",
    "stickersiconset",
    "sticker",
    "stickersequence",
];

/// Whether any catalog in `catalogs` contains sticker asset directories (`.stickerpack`,
/// `.stickersiconset`, `.sticker`, `.stickersequence`). Fails closed (`true`, delegating to
/// Apple `actool`) on unreadable directories, excessive nesting (`> 16`), or symlinked dirs.
pub(in crate::direct_macos) fn catalogs_contain_sticker_content(catalogs: &[PathBuf]) -> bool {
    catalogs_contain_dir_ext(catalogs, STICKER_ASSET_DIR_EXTS)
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
pub(in crate::direct_macos) fn try_compile_xcassets_with_rust_car(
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
        false,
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
            // Apple `actool` omits `CFBundleIcons~ipad.CFBundlePrimaryIcon.CFBundleIconName` when
            // `--target-device ipad` is not passed (iPhone-only targets).
            if !req
                .device_families
                .iter()
                .any(|f| f.eq_ignore_ascii_case("ipad"))
                && let Some(PlistValue::Dictionary(ipad_icons)) =
                    partial.get_mut("CFBundleIcons~ipad")
            {
                ipad_icons.remove("CFBundleAlternateIcons");
                if let Some(PlistValue::Dictionary(primary)) =
                    ipad_icons.get_mut("CFBundlePrimaryIcon")
                {
                    primary.remove("CFBundleIconName");
                }
            }
            // Apple `actool` emits `NSAccentColorName` / `NSWidgetBackgroundColorName` only when
            // the colorset defines at least one color entry (skipping empty template colorsets,
            // which `xcloom-car` omits from `compiled.facet_names`).
            for (plist_key, raw_color) in [
                ("NSAccentColorName", req.accent_color_name),
                ("NSWidgetBackgroundColorName", req.widget_bg_color_name),
            ] {
                if let Some(color) = resolve_catalog_color(catalogs, raw_color)
                    && compiled.facet_names.iter().any(|n| n == color)
                {
                    partial.insert(plist_key.to_string(), PlistValue::String(color.to_string()));
                }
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
pub(in crate::direct_macos) fn resolve_actool_backend_tag(
    catalogs: &[PathBuf],
    app_icon_name: Option<&str>,
    asset_optimization: Option<&str>,
    standalone_icon_behavior: Option<&str>,
    extra_flags: &[String],
    compress_pngs_override: bool,
) -> &'static str {
    if !rust_car_fast_path_enabled()
        || asset_optimization == Some("space")
        || !extra_flags.is_empty()
        || compress_pngs_override
    {
        return "actool";
    }
    let all_xcassets = catalogs.iter().all(|c| {
        c.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xcassets"))
    });
    if !all_xcassets || catalogs_contain_sticker_content(catalogs) {
        return "actool";
    }
    if standalone_icon_behavior.is_some() && catalogs_contain_any_app_icon(catalogs, app_icon_name)
    {
        return "actool";
    }
    "rust-car"
}

pub(in crate::direct_macos) fn fold_standalone_icon_behavior_into_actool_key(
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

pub(in crate::direct_macos) fn fold_alternate_icons_into_actool_key(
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

fn fold_compress_pngs_into_actool_key(
    base_key: String,
    effective_compress_pngs: bool,
    default_compress_pngs: bool,
) -> String {
    if effective_compress_pngs == default_compress_pngs {
        return base_key;
    }
    let mut h = Sha256::new();
    h.update(b"xcloom-actool-compress-pngs-v1\0");
    h.update(base_key.as_bytes());
    h.update(b"\0");
    h.update([u8::from(effective_compress_pngs)]);
    hex::encode(h.finalize())
}

pub(in crate::direct_macos) fn build_actool_compile_args_for_options(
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
    // Matches Xcode `AssetCatalogCompiler.xcspec`: `ASSETCATALOG_COMPILER_COMPRESS_PNGS`
    // defaults to `$(COMPRESS_PNG_FILES)` (`NO` on macOS, `YES` on embedded platforms).
    if opts
        .compress_pngs
        .unwrap_or(sdk_target.platform != ApplePlatform::MacOs)
    {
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
    let target = super::super::objc_fw::oracle_minimal_target(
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

pub(in crate::direct_macos) fn build_actool_symbols_args_with_extra(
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
pub(in crate::direct_macos) struct TargetActoolIconOptions {
    pub(in crate::direct_macos) include_all_app_icons: bool,
    pub(in crate::direct_macos) alternate_app_icon_names: Vec<String>,
    pub(in crate::direct_macos) standalone_icon_behavior: Option<String>,
    pub(in crate::direct_macos) extra_flags: Vec<String>,
    pub(in crate::direct_macos) compress_pngs: Option<bool>,
}

/// Canonical resolver for a target's alternate-icon, standalone-icon, and Layer A extra actool
/// flags (`ASSETCATALOG_OTHER_FLAGS`, `ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE`,
/// `ASSETCATALOG_COMPILER_COMPRESS_PNGS`, etc.).
///
/// Shared by every target-owned actool compile site (`app_build.rs`, `non_app.rs`,
/// `bundle/staging.rs`, `spm_build/pbx_overlap.rs`, `watch.rs`, `tests_build.rs`) so precompile
/// and bundle-staging steps cannot drift on flags or CAS keys.
pub(in crate::direct_macos) fn resolve_target_actool_icon_options_for_developer_dir(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
    catalogs: &[PathBuf],
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
) -> TargetActoolIconOptions {
    let (include_all_app_icons, alternate_app_icon_names) =
        resolve_target_alternate_app_icons(target, catalogs);
    let standalone_icon_behavior =
        super::super::actool_settings::standalone_icon_behavior_opt(target, platform)
            .map(str::to_string);
    let extra_flags = super::super::actool_settings::extra_actool_flags_opt_for_developer_dir(
        target,
        platform,
        developer_dir,
    );
    let compress_pngs = Some(
        super::super::actool_settings::compress_pngs_opt_for_developer_dir(
            target,
            platform,
            developer_dir,
        ),
    );
    TargetActoolIconOptions {
        include_all_app_icons,
        alternate_app_icon_names,
        standalone_icon_behavior,
        extra_flags,
        compress_pngs,
    }
}

#[cfg(any(test, feature = "oracle-tests"))]
pub(in crate::direct_macos) fn resolve_target_actool_icon_options(
    target: &crate::pbxproj_build::ResolvedPbxTarget,
    catalogs: &[PathBuf],
    platform: ApplePlatform,
) -> TargetActoolIconOptions {
    resolve_target_actool_icon_options_for_developer_dir(target, catalogs, platform, None)
}

/// Compile a PBX/XcodeGen target's `.xcassets` catalogs through the canonical icon-option
/// resolver so precompile and bundle staging always compute identical actool arguments and CAS
/// keys.
pub(in crate::direct_macos) fn compile_target_xcassets_actool_cached(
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

pub(in crate::direct_macos) fn compute_effective_actool_cas_key(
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
    let default_compress_pngs = sdk_target.platform != ApplePlatform::MacOs;
    let effective_compress_pngs = icon_opts.compress_pngs.unwrap_or(default_compress_pngs);
    let compress_pngs_override = effective_compress_pngs != default_compress_pngs;
    let backend_tag = resolve_actool_backend_tag(
        req.catalogs,
        req.app_icon_name,
        req.asset_optimization,
        icon_opts.standalone_icon_behavior.as_deref(),
        &icon_opts.extra_flags,
        compress_pngs_override,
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
    let standalone_key = fold_standalone_icon_behavior_into_actool_key(
        alt_key,
        icon_opts.standalone_icon_behavior.as_deref(),
    );
    let key = fold_compress_pngs_into_actool_key(
        standalone_key,
        effective_compress_pngs,
        default_compress_pngs,
    );
    Ok((key, backend_tag))
}

pub(in crate::direct_macos) fn compile_xcassets_actool_cached(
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
        compress_pngs: opts.compress_pngs,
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
        let stage_root = make_cas_stage_dir(cache_dir, "actool")?;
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

pub(in crate::direct_macos) fn materialize_actool_outputs(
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
