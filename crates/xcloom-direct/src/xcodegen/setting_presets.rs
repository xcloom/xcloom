//! Built-in XcodeGen 2.46.0 `SettingPresets` (`Configs/`, `Platforms/`, `Products/`,
//! `Product_Platform/`) applied according to `options.settingPresets` (`all | project | targets | none`).

use super::{lookup_config_map_ci, YamlValue};
use std::collections::BTreeMap;

/// Returns `(apply_project_presets, apply_target_presets)` for `options.settingPresets`
/// matching XcodeGen 2.46.0's `SettingPreset` enum (`all | project | targets | none`).
pub(super) fn xcodegen_setting_presets_flags(val: Option<&YamlValue>) -> (bool, bool) {
    match val {
        None | Some(YamlValue::Null) => (true, true),
        Some(YamlValue::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "all" => (true, true),
            "project" => (true, false),
            "targets" => (false, true),
            _ => (false, false),
        },
        _ => (false, false),
    }
}

/// Built-in project-level `SettingPresets` (`Configs/debug.yml`, XcodeGen 2.46.0) applied before
/// user project `settings:` when `options.settingPresets` includes `project` (`all` or `project`).
pub(super) fn xcodegen_project_setting_presets(
    configs: &BTreeMap<String, String>,
    active_config: &str,
) -> BTreeMap<String, String> {
    let mut presets = BTreeMap::new();
    let is_debug = match lookup_config_map_ci(configs, active_config) {
        Some(kind) => kind.eq_ignore_ascii_case("debug"),
        None => active_config.eq_ignore_ascii_case("debug"),
    };
    if is_debug {
        presets.insert("ENABLE_TESTABILITY".into(), "YES".into());
        presets.insert(
            "GCC_PREPROCESSOR_DEFINITIONS".into(),
            "$(inherited) DEBUG=1".into(),
        );
        presets.insert("SWIFT_ACTIVE_COMPILATION_CONDITIONS".into(), "DEBUG".into());
    }
    presets
}

/// Built-in target-level `SettingPresets` emitted by XcodeGen 2.46.0 (`Platforms/*.yml`,
/// `Products/*.yml`, `Product_Platform/*.yml`) before merging user `settings:`.
///
/// Mirrors XcodeGen's preset layering without altering `.xcodeproj`'s empty `Ld.xcspec` default:
/// - `Platforms/iOS.yml` -> `LD_RUNPATH_SEARCH_PATHS`, `TARGETED_DEVICE_FAMILY = 1,2`
/// - `Platforms/macOS.yml` -> `LD_RUNPATH_SEARCH_PATHS`, `COMBINE_HIDPI_IMAGES = YES`
/// - `Platforms/{tvOS,visionOS,watchOS}.yml` -> `LD_RUNPATH_SEARCH_PATHS` / `TARGETED_DEVICE_FAMILY` / `SKIP_INSTALL`
/// - `Products/{app-extension*,tv-app-extension,watchkit2-extension,bundle.*-test,framework*,library.static}.yml`
///   (note: `extensionkit-extension` has no product preset in XcodeGen 2.46.0)
/// - `Product_Platform/application_*.yml` -> `ASSETCATALOG_COMPILER_APPICON_NAME`
/// - `Product_Platform/{app-extension,bundle.unit-test}_macOS.yml` -> macOS rpath overrides
pub(super) fn xcodegen_target_setting_presets(
    raw_target_type: &str,
    product_type: &str,
    platform_hint: &str,
) -> BTreeMap<String, String> {
    let mut presets = BTreeMap::new();
    let is_macos = platform_hint.eq_ignore_ascii_case("macOS");
    let is_watchos = platform_hint.eq_ignore_ascii_case("watchOS");
    let is_tvos = platform_hint.eq_ignore_ascii_case("tvOS");
    let is_visionos = platform_hint.eq_ignore_ascii_case("visionOS");

    // 1. Platform presets (`SettingPresets/Platforms/<Platform>.yml`)
    if is_macos {
        presets.insert(
            "LD_RUNPATH_SEARCH_PATHS".into(),
            "$(inherited) @executable_path/../Frameworks".into(),
        );
        presets.insert("COMBINE_HIDPI_IMAGES".into(), "YES".into());
    } else if is_watchos {
        presets.insert("SKIP_INSTALL".into(), "YES".into());
        presets.insert("TARGETED_DEVICE_FAMILY".into(), "4".into());
    } else if is_tvos {
        presets.insert(
            "LD_RUNPATH_SEARCH_PATHS".into(),
            "$(inherited) @executable_path/Frameworks".into(),
        );
        presets.insert("TARGETED_DEVICE_FAMILY".into(), "3".into());
    } else if is_visionos {
        presets.insert(
            "LD_RUNPATH_SEARCH_PATHS".into(),
            "$(inherited) @executable_path/Frameworks".into(),
        );
        presets.insert("TARGETED_DEVICE_FAMILY".into(), "7".into());
    } else {
        // iOS (default platform in XcodeGen)
        presets.insert(
            "LD_RUNPATH_SEARCH_PATHS".into(),
            "$(inherited) @executable_path/Frameworks".into(),
        );
        presets.insert("TARGETED_DEVICE_FAMILY".into(), "1,2".into());
    }

    // 2. Product presets (`SettingPresets/Products/<Product>.yml`)
    let raw_trimmed = raw_target_type.trim();
    let is_intents_service = raw_trimmed == "app-extension.intents-service"
        || raw_trimmed == "intents-service-extension"
        || product_type == "com.apple.product-type.app-extension.intents-service";
    match product_type {
        "com.apple.product-type.framework" | "com.apple.product-type.framework.static" => {
            presets.insert("CURRENT_PROJECT_VERSION".into(), "1".into());
            presets.insert("DEFINES_MODULE".into(), "YES".into());
            presets.insert("DYLIB_COMPATIBILITY_VERSION".into(), "1".into());
            presets.insert("DYLIB_CURRENT_VERSION".into(), "1".into());
            presets.insert("VERSIONING_SYSTEM".into(), "apple-generic".into());
            presets.insert("DYLIB_INSTALL_NAME_BASE".into(), "@rpath".into());
            presets.insert("SKIP_INSTALL".into(), "YES".into());
        }
        "com.apple.product-type.library.static" => {
            presets.insert("SKIP_INSTALL".into(), "YES".into());
        }
        "com.apple.product-type.app-extension"
        | "com.apple.product-type.app-extension.intents-service"
        | "com.apple.product-type.app-extension.messages"
        | "com.apple.product-type.tv-app-extension"
        | "com.apple.product-type.watchkit2-extension" => {
            let rpaths = if is_intents_service {
                "$(inherited) @executable_path/Frameworks @executable_path/../../Frameworks @executable_path/../../../../Frameworks"
            } else {
                "$(inherited) @executable_path/Frameworks @executable_path/../../Frameworks"
            };
            presets.insert("LD_RUNPATH_SEARCH_PATHS".into(), rpaths.into());
            if product_type == "com.apple.product-type.tv-app-extension" {
                presets.insert("SKIP_INSTALL".into(), "YES".into());
            } else if product_type == "com.apple.product-type.app-extension.messages" {
                presets.insert(
                    "ASSETCATALOG_COMPILER_APPICON_NAME".into(),
                    "iMessage App Icon".into(),
                );
            }
        }
        "com.apple.product-type.bundle.unit-test" | "com.apple.product-type.bundle.ui-testing" => {
            presets.insert(
                "LD_RUNPATH_SEARCH_PATHS".into(),
                "$(inherited) @executable_path/Frameworks @loader_path/Frameworks".into(),
            );
        }
        _ => {}
    }

    // 3. Product + Platform overrides (`SettingPresets/Product_Platform/<Product>_<Platform>.yml`)
    if product_type == "com.apple.product-type.application" {
        let icon = if is_tvos {
            "App Icon & Top Shelf Image"
        } else {
            "AppIcon"
        };
        presets.insert("ASSETCATALOG_COMPILER_APPICON_NAME".into(), icon.into());
    }
    if is_macos {
        match product_type {
            "com.apple.product-type.app-extension" => {
                presets.insert(
                    "LD_RUNPATH_SEARCH_PATHS".into(),
                    "$(inherited) @executable_path/../Frameworks @executable_path/../../../../Frameworks"
                        .into(),
                );
            }
            "com.apple.product-type.bundle.unit-test" => {
                presets.insert(
                    "LD_RUNPATH_SEARCH_PATHS".into(),
                    "$(inherited) @executable_path/../Frameworks @loader_path/../Frameworks".into(),
                );
            }
            _ => {}
        }
    }

    presets
}
