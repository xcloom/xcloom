use super::{
    ensure_path_confined_to_source_root, PbxDictRef, PbxValue, PbxValueRef, ResolvedPbxTarget,
};
use crate::xcconfig::{apply_setting_modifier, expand_with_values, SettingsStack};
use anyhow::{bail, Result};
use plist::{Dictionary, Value as PlistValue};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_core::toolchain::{default_platform_id_for_name, SdkManifest};

fn push_base_xcconfig_recording(
    xcconfig_path: &Path,
    cfg_name: &str,
    confine_root: &Path,
    stack: &mut SettingsStack,
) -> Result<()> {
    ensure_path_confined_to_source_root(
        xcconfig_path,
        confine_root,
        "baseConfigurationReference .xcconfig",
    )?;
    if !xcconfig_path.is_file() {
        stack.record_missing_base_xcconfig(xcconfig_path.to_path_buf(), cfg_name.to_string());
        return Ok(());
    }
    stack.push_xcconfig_file_ignoring_external_optional_includes(xcconfig_path, confine_root)
}

macro_rules! impl_config_list_resolvers {
    (
        collect_vis: $cvis:vis,
        collect_fn: $collect_fn:ident,
        resolve_vis: $rvis:vis,
        resolve_fn: $resolve_fn:ident,
        objects_ty: $obj_ty:ty,
        val_enum: $val_enum:ident,
        bail_missing_xcconfig: $bail_missing:expr
    ) => {
        $cvis fn $collect_fn(objects: $obj_ty, config_list_id: &str) -> Vec<String> {
            let mut names = Vec::new();
            let Some(clist) = objects.get(config_list_id) else {
                return names;
            };
            let Some(configs) = clist.get_array("buildConfigurations") else {
                return names;
            };
            for v in configs {
                if let Some(name) = v
                    .as_str()
                    .and_then(|id| objects.get(id))
                    .and_then(|o| o.get_str("name"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !names.iter().any(|existing: &String| existing == name)
                {
                    names.push(name.to_string());
                }
            }
            names
        }

        $rvis fn $resolve_fn(
            objects: $obj_ty,
            config_list_id: &str,
            desired_config: &str,
            file_paths: &BTreeMap<String, PathBuf>,
            sync_group_dirs: &BTreeMap<String, PathBuf>,
            confine_root: &Path,
            stack: &mut SettingsStack,
        ) -> Result<()> {
            let Some(clist) = objects.get(config_list_id) else {
                return Ok(());
            };
            let Some(configs) = clist.get_array("buildConfigurations") else {
                return Ok(());
            };
            let default_name = clist
                .get_str("defaultConfigurationName")
                .unwrap_or("Release");

            let chosen_obj = configs
                .iter()
                .filter_map(|v| v.as_str().and_then(|id| objects.get(id)))
                .find(|o| {
                    o.get_str("name")
                        .map(|n| n.eq_ignore_ascii_case(desired_config))
                        .unwrap_or(false)
                })
                .or_else(|| {
                    configs
                        .iter()
                        .filter_map(|v| v.as_str().and_then(|id| objects.get(id)))
                        .find(|o| o.get_str("name") == Some(default_name))
                })
                .or_else(|| {
                    configs
                        .iter()
                        .filter_map(|v| v.as_str().and_then(|id| objects.get(id)))
                        .next()
                });

            let Some(cfg_obj) = chosen_obj else {
                return Ok(());
            };

            let base_xcconfig_path = cfg_obj
                .get_str("baseConfigurationReference")
                .and_then(|base_ref| file_paths.get(base_ref).cloned())
                .or_else(|| {
                    let anchor_id = cfg_obj.get_str("baseConfigurationReferenceAnchor")?;
                    let rel_path = cfg_obj
                        .get_str("baseConfigurationReferenceRelativePath")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())?;
                    let anchor_dir = sync_group_dirs
                        .get(anchor_id)
                        .or_else(|| file_paths.get(anchor_id))?;
                    Some(anchor_dir.join(rel_path))
                });
            if let Some(xcconfig_path) = base_xcconfig_path {
                let cfg_name = cfg_obj.get_str("name").unwrap_or(desired_config);
                let before = stack.missing_base_xcconfigs().len();
                push_base_xcconfig_recording(&xcconfig_path, cfg_name, confine_root, stack)?;
                if $bail_missing
                    && let Some(m) = stack.missing_base_xcconfigs().get(before)
                {
                    bail!("{}", m.format_message());
                }
            }

            let mut raw_bs = BTreeMap::new();
            if let Some(bs) = cfg_obj
                .as_dict()
                .and_then(|d| d.get("buildSettings"))
                .and_then(|v| v.as_dict())
            {
                for (k, v) in bs {
                    match v {
                        $val_enum::String(s) => {
                            let s: &str = s.as_ref();
                            raw_bs.insert(k.to_string(), s.to_string());
                        }
                        $val_enum::Array(items) => {
                            let joined = items
                                .iter()
                                .filter_map(|i| i.as_str())
                                .collect::<Vec<_>>()
                                .join(" ");
                            raw_bs.insert(k.to_string(), joined);
                        }
                        _ => {}
                    }
                }
            }
            stack.push_settings_map(&raw_bs);
            Ok(())
        }
    };
}

impl_config_list_resolvers!(
    collect_vis: pub(crate),
    collect_fn: collect_config_list_names_ref,
    resolve_vis: pub(crate),
    resolve_fn: resolve_config_list_ref,
    objects_ty: &PbxDictRef<'_>,
    val_enum: PbxValueRef,
    bail_missing_xcconfig: false
);

impl_config_list_resolvers!(
    collect_vis: pub,
    collect_fn: collect_config_list_names,
    resolve_vis: pub,
    resolve_fn: resolve_config_list,
    objects_ty: &BTreeMap<String, PbxValue>,
    val_enum: PbxValue,
    bail_missing_xcconfig: true
);

pub(crate) fn is_macho_dyld_rpath_token(tok: &str) -> bool {
    let prefix_ok = matches!(tok, "@executable_path" | "@loader_path" | "@rpath")
        || tok.starts_with("@executable_path/")
        || tok.starts_with("@loader_path/")
        || tok.starts_with("@rpath/");
    if !prefix_ok {
        return false;
    }
    let rel = &tok[1..];
    !rel.contains('\\')
        && !rel.contains('@')
        && !rel
            .split('/')
            .any(|seg| seg.to_ascii_lowercase().ends_with(".rsp"))
}

pub(super) fn is_forbidden_single_compiler_token(tok: &str, preceded_by_rpath: bool) -> bool {
    let t = tok.trim();
    if t.is_empty() {
        return false;
    }
    if t.starts_with('@') {
        if preceded_by_rpath && is_macho_dyld_rpath_token(t) {
            return false;
        }
        return true;
    }
    t.starts_with("-fplugin")
        || t == "-fpass-plugin"
        || t.starts_with("-fpass-plugin=")
        || t == "-load"
        || t.starts_with("-load=")
        || t == "-plugin"
        || t.starts_with("-plugin=")
        || t == "-add-plugin"
        || t.starts_with("-add-plugin=")
        || t == "-lto_library"
        || t.starts_with("-lto_library=")
        || t == "--config"
        || t.starts_with("--config=")
        || t == "--config-system-dir"
        || t.starts_with("--config-system-dir=")
        || t == "--config-user-dir"
        || t.starts_with("--config-user-dir=")
        || t.starts_with("-load-pass-plugin")
        || t == "-load-plugin-executable"
        || t.starts_with("-load-plugin-executable=")
        || t == "-load-plugin-library"
        || t.starts_with("-load-plugin-library=")
        || t == "-external-plugin-path"
        || t.starts_with("-external-plugin-path=")
        || t == "-plugin-path"
        || t.starts_with("-plugin-path=")
        || t == "-in-process-plugin-server-path"
        || t.starts_with("-in-process-plugin-server-path=")
        || t == "-external-plugin-server-path"
        || t.starts_with("-external-plugin-server-path=")
        || t == "-plugin-server-path"
        || t.starts_with("-plugin-server-path=")
}

pub(super) fn unwrap_driver_forwarding_prefix(tok: &str) -> &str {
    let mut cur = tok.trim();
    while let Some(inner) = cur
        .strip_prefix("-Xfrontend=")
        .or_else(|| cur.strip_prefix("-Xcc="))
        .or_else(|| cur.strip_prefix("-Xclang="))
        .or_else(|| cur.strip_prefix("-Xswiftc="))
        .or_else(|| cur.strip_prefix("-Xlinker="))
    {
        cur = inner.trim();
    }
    cur
}

/// Return `true` if `raw_flags` contains any compiler plugin, macro server, Clang `-load` /
/// `-fplugin`, or `@<file>` response-file flag (including `-Xfrontend=...` / `-Wl,...` wrappers).
pub fn contains_compiler_plugin_or_macro_flag(raw_flags: &str) -> bool {
    validate_compiler_flags(&split_shell_words(raw_flags)).is_err()
}

pub fn validate_compiler_flags(flags: &[String]) -> Result<()> {
    for (idx, raw_tok) in flags.iter().enumerate() {
        let prev_is_rpath_or_install = (idx > 0
            && matches!(
                unwrap_driver_forwarding_prefix(&flags[idx - 1]),
                "-rpath" | "-install_name"
            ))
            || (idx >= 2
                && flags[idx - 1].trim() == "-Xlinker"
                && matches!(
                    unwrap_driver_forwarding_prefix(&flags[idx - 2]),
                    "-rpath" | "-install_name"
                ));
        let unwrapped = unwrap_driver_forwarding_prefix(raw_tok);
        if is_forbidden_single_compiler_token(raw_tok, prev_is_rpath_or_install)
            || is_forbidden_single_compiler_token(unwrapped, prev_is_rpath_or_install)
        {
            bail!("disallowed compiler/macro plugin or response-file flag: '{raw_tok}'");
        }
        let is_wl = unwrapped.starts_with("-Wl,");
        if let Some(wl_rest) = unwrapped
            .strip_prefix("-Wl,")
            .or_else(|| unwrapped.strip_prefix("-Wa,"))
            .or_else(|| unwrapped.strip_prefix("-Wp,"))
        {
            let parts: Vec<&str> = wl_rest.split(',').collect();
            for (p_idx, &part) in parts.iter().enumerate() {
                let part_after_rpath = is_wl
                    && p_idx > 0
                    && matches!(parts[p_idx - 1].trim(), "-rpath" | "-install_name");
                if is_forbidden_single_compiler_token(part, part_after_rpath) {
                    bail!("disallowed forwarded driver/response-file flag: '{raw_tok}'");
                }
            }
        }
        if matches!(
            unwrapped,
            "-Xclang" | "-Xfrontend" | "-Xcc" | "-Xswiftc" | "-Xlinker"
        ) && let Some(next_tok) = flags.get(idx + 1)
        {
            let next_after_rpath = unwrapped == "-Xlinker"
                && idx > 0
                && matches!(
                    unwrap_driver_forwarding_prefix(&flags[idx - 1]),
                    "-rpath" | "-install_name"
                );
            let next_unwrapped = unwrap_driver_forwarding_prefix(next_tok);
            if is_forbidden_single_compiler_token(next_tok, next_after_rpath)
                || is_forbidden_single_compiler_token(next_unwrapped, next_after_rpath)
            {
                bail!("disallowed forwarded compiler/macro plugin flag: '{raw_tok} {next_tok}'");
            }
        }
    }
    Ok(())
}

/// Expand Xcode build setting references (`$(VAR)`, `${VAR}`, nested `$(A_$(B))`, modifiers such
/// as `$(VAR:rfc1034identifier)` / `$(VAR:default=x)`) against `vars` with the same rules as the
/// build setting evaluator (`crate::xcconfig::SettingsStack`), bounded to
/// `MAX_BUILD_SETTING_VALUE_BYTES`. `$(inherited)` is empty; unknown names stay as written.
pub fn substitute_build_variables(input: &str, vars: &BTreeMap<String, String>) -> String {
    expand_with_values(input, vars)
}

pub fn rfc1034_identifier(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Xcode's `:c99extidentifier` (a leading digit becomes `_`), `_Module` for an empty name.
pub fn c99_ext_identifier(s: &str) -> String {
    let out = apply_setting_modifier(s, "c99extidentifier").unwrap_or_default();
    if out.is_empty() {
        "_Module".to_string()
    } else {
        out
    }
}

pub fn split_shell_words(raw: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();

    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) if c == '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            None if c == '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            None => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

pub fn resolve_target_explicit_entitlements(
    target: &ResolvedPbxTarget,
) -> Result<Option<Dictionary>> {
    let mut base = if let Some(ep) = &target.code_sign_entitlements {
        if ep.is_file() {
            Some(render_and_load_entitlements(ep, &target.build_settings)?)
        } else {
            None
        }
    } else {
        None
    };
    if let Some(ref inline) = target.inline_entitlements {
        let rendered = substitute_plist_dict(inline, &target.build_settings);
        let dict = base.get_or_insert_with(Dictionary::new);
        for (k, v) in rendered {
            dict.insert(k, v);
        }
    }
    Ok(base)
}

pub fn build_resolved_appex_info_plist(
    target: &ResolvedPbxTarget,
    bundle_id: &str,
    short_version: &str,
    build_number: &str,
    min_ios: &str,
    sdk_ver: &str,
) -> Result<Dictionary> {
    build_resolved_appex_info_plist_with_manifest(
        target,
        bundle_id,
        short_version,
        build_number,
        min_ios,
        sdk_ver,
        None,
    )
}

pub fn build_resolved_appex_info_plist_with_manifest(
    target: &ResolvedPbxTarget,
    bundle_id: &str,
    short_version: &str,
    build_number: &str,
    min_ios: &str,
    sdk_ver: &str,
    sdk_manifest: Option<&SdkManifest>,
) -> Result<Dictionary> {
    let mut dict = build_resolved_app_info_plist_with_manifest(
        target,
        bundle_id,
        short_version,
        build_number,
        min_ios,
        sdk_ver,
        sdk_manifest,
    )?;
    // Apple requires `CFBundlePackageType = "XPC!"` on all `.appex` App Extension bundles.
    dict.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("XPC!".into()),
    );
    dict.remove("UILaunchScreen");
    dict.remove("UIApplicationSceneManifest");
    dict.remove("LSRequiresIPhoneOS");
    if sdk_manifest.is_some_and(|m| m.platform == "iphoneos")
        && !dict.contains_key("UIRequiredDeviceCapabilities")
    {
        dict.insert(
            "UIRequiredDeviceCapabilities".into(),
            PlistValue::Array(vec![PlistValue::String("arm64".into())]),
        );
    }

    // Sticker packs carry no `NSExtension` in the Info.plist Xcode generates for them.
    let is_sticker_pack = crate::product_spec::ProductKind::from_identifier(&target.product_type)
        == Some(crate::product_spec::ProductKind::StickerPack);
    if !target.is_xpc_service()
        && !is_sticker_pack
        && !dict.contains_key("NSExtension")
        && !dict.contains_key("EXAppExtensionAttributes")
    {
        // No silent default: guessing the extension point produces an `.appex` iOS refuses to load.
        let Some(ext_point) = target
            .build_settings
            .get("INFOPLIST_KEY_NSExtensionPointIdentifier")
            .map(|v| substitute_build_variables(v, &target.build_settings))
            .filter(|v| !v.trim().is_empty())
        else {
            bail!(
                "app extension target '{}' declares no extension point: add `NSExtension` (with `NSExtensionPointIdentifier`) or `EXAppExtensionAttributes` to its Info.plist, or set INFOPLIST_KEY_NSExtensionPointIdentifier",
                target.name
            );
        };
        let mut ns_ext = Dictionary::new();
        ns_ext.insert(
            "NSExtensionPointIdentifier".into(),
            PlistValue::String(ext_point),
        );
        dict.insert("NSExtension".into(), PlistValue::Dictionary(ns_ext));
    }
    merge_product_info_plist_additions(&mut dict, target, sdk_manifest);
    elide_empty_info_plist_keys(&mut dict);
    Ok(dict)
}

pub fn build_resolved_xctest_info_plist_with_manifest(
    target: &ResolvedPbxTarget,
    bundle_id: &str,
    short_version: &str,
    build_number: &str,
    min_ios: &str,
    sdk_ver: &str,
    sdk_manifest: Option<&SdkManifest>,
) -> Result<Dictionary> {
    let mut dict = build_resolved_app_info_plist_with_manifest(
        target,
        bundle_id,
        short_version,
        build_number,
        min_ios,
        sdk_ver,
        sdk_manifest,
    )?;
    dict.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("BNDL".into()),
    );
    dict.remove("UILaunchScreen");
    dict.remove("UIApplicationSceneManifest");
    merge_product_info_plist_additions(&mut dict, target, sdk_manifest);
    elide_empty_info_plist_keys(&mut dict);
    Ok(dict)
}

pub fn build_resolved_app_info_plist(
    target: &ResolvedPbxTarget,
    bundle_id: &str,
    short_version: &str,
    build_number: &str,
    min_ios: &str,
    sdk_ver: &str,
) -> Result<Dictionary> {
    build_resolved_app_info_plist_with_manifest(
        target,
        bundle_id,
        short_version,
        build_number,
        min_ios,
        sdk_ver,
        None,
    )
}

/// Resolve the exact `MinimumOSVersion` / `LSMinimumSystemVersion` string Xcode 27.2 writes into
/// `Info.plist`: when the target's `<PLATFORM>_DEPLOYMENT_TARGET` build setting evaluates to a
/// valid semantic version equal to `min_ios` (e.g. `"18"` vs `"18.0"` or `"18.0.0"` vs `"18.0"`),
/// Xcode preserves the author's string verbatim instead of re-formatting it to `major.minor`.
fn resolve_info_plist_deployment_target<'a>(
    target: &ResolvedPbxTarget,
    platform_name: &str,
    min_ios: &'a str,
) -> std::borrow::Cow<'a, str> {
    let Some(platform) = xcloom_core::config::ApplePlatform::from_sdk_platform_name(platform_name)
    else {
        return std::borrow::Cow::Borrowed(min_ios);
    };
    let Some(raw) = target
        .build_settings
        .get(platform.deployment_target_setting())
    else {
        return std::borrow::Cow::Borrowed(min_ios);
    };
    let expanded = substitute_build_variables(raw, &target.build_settings);
    let trimmed = expanded.trim();
    if trimmed.is_empty() || trimmed == min_ios {
        return std::borrow::Cow::Borrowed(min_ios);
    }
    if let (Ok(raw_ver), Ok(norm_ver)) = (
        xcloom_core::toolchain::SemanticVersion::parse(trimmed),
        xcloom_core::toolchain::SemanticVersion::parse(min_ios),
    ) && raw_ver == norm_ver
    {
        return std::borrow::Cow::Owned(trimmed.to_string());
    }
    std::borrow::Cow::Borrowed(min_ios)
}

pub fn build_resolved_app_info_plist_with_manifest(
    target: &ResolvedPbxTarget,
    bundle_id: &str,
    short_version: &str,
    build_number: &str,
    min_ios: &str,
    sdk_ver: &str,
    sdk_manifest: Option<&SdkManifest>,
) -> Result<Dictionary> {
    let platform_name_for_dt = sdk_manifest
        .map(|m| m.platform.as_str())
        .unwrap_or("iphoneos");
    let plist_min_os = resolve_info_plist_deployment_target(target, platform_name_for_dt, min_ios);
    let mut vars = target.build_settings.clone();
    vars.insert("PRODUCT_BUNDLE_IDENTIFIER".into(), bundle_id.to_string());
    vars.insert("MARKETING_VERSION".into(), short_version.to_string());
    vars.insert("CURRENT_PROJECT_VERSION".into(), build_number.to_string());
    vars.insert("EXECUTABLE_NAME".into(), target.product_name.clone());
    vars.insert("PRODUCT_NAME".into(), target.product_name.clone());
    vars.insert("PRODUCT_MODULE_NAME".into(), target.module_name.clone());
    vars.insert(
        "IPHONEOS_DEPLOYMENT_TARGET".into(),
        plist_min_os.to_string(),
    );
    if !vars.contains_key("AppIdentifierPrefix")
        && let Some(team) = vars
            .get("DEVELOPMENT_TEAM")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
    {
        vars.insert("AppIdentifierPrefix".into(), format!("{team}."));
    }

    let has_source_plist = target.infoplist_file.as_ref().is_some_and(|p| p.is_file());
    let mut dict = if let Some(ref plist_path) = target.infoplist_file {
        if plist_path.is_file() {
            let (raw_dict, _) = read_plist_preserving_format(plist_path)?;
            substitute_plist_dict(&raw_dict, &vars)
        } else {
            Dictionary::new()
        }
    } else {
        Dictionary::new()
    };

    // Merge inline `info.properties` (from XcodeGen `project.yml`) with `$(VAR)` substitution!
    if !target.info_plist_properties.is_empty() {
        let rendered_props = substitute_plist_dict(&target.info_plist_properties, &vars);
        for (k, v) in rendered_props {
            dict.insert(k, v);
        }
    }

    // Merge Xcode 14+ `INFOPLIST_KEY_*` build settings ONLY when `GENERATE_INFOPLIST_FILE = YES`
    // (matches `swift-build` `InfoPlistProcessorTaskAction`: a target with a hand-written
    // `INFOPLIST_FILE` and `GENERATE_INFOPLIST_FILE = NO` ignores stale `INFOPLIST_KEY_*` entries).
    if target.generate_infoplist {
        for (k, v) in &vars {
            let Some(rest) = k.strip_prefix("INFOPLIST_KEY_") else {
                continue;
            };
            let expanded = substitute_build_variables(v, &vars);
            let expanded_trimmed = expanded.trim();
            if rest == "UILaunchScreen_Generation" && expanded_trimmed.eq_ignore_ascii_case("YES") {
                if !dict.contains_key("UILaunchScreen") {
                    dict.insert(
                        "UILaunchScreen".into(),
                        PlistValue::Dictionary(Dictionary::new()),
                    );
                }
            } else if rest == "UIApplicationSceneManifest_Generation"
                && expanded_trimmed.eq_ignore_ascii_case("YES")
            {
                if !dict.contains_key("UIApplicationSceneManifest") {
                    // Xcode 27 (SDK 27) generates `{UIApplicationSupportsMultipleScenes = YES;
                    // UISceneConfigurations = {};}`; earlier SDKs wrote `NO` and no configurations.
                    let sdk_major: u32 = sdk_ver
                        .split('.')
                        .next()
                        .and_then(|m| m.parse().ok())
                        .unwrap_or(0);
                    let mut scene = Dictionary::new();
                    scene.insert(
                        "UIApplicationSupportsMultipleScenes".into(),
                        PlistValue::Boolean(sdk_major >= 27),
                    );
                    if sdk_major >= 27 {
                        scene.insert(
                            "UISceneConfigurations".into(),
                            PlistValue::Dictionary(Dictionary::new()),
                        );
                    }
                    dict.insert(
                        "UIApplicationSceneManifest".into(),
                        PlistValue::Dictionary(scene),
                    );
                }
            } else if rest == "UISupportedInterfaceOrientations"
                || rest.starts_with("UISupportedInterfaceOrientations_")
                || rest == "UIRequiredDeviceCapabilities"
            {
                // Xcode maps `INFOPLIST_KEY_UISupportedInterfaceOrientations_iPad` and `_iPhone`
                // to the device-modifier Info.plist keys `~ipad` and `~iphone`.
                let plist_key = match rest {
                    "UISupportedInterfaceOrientations_iPad" => {
                        "UISupportedInterfaceOrientations~ipad"
                    }
                    "UISupportedInterfaceOrientations_iPhone" => {
                        "UISupportedInterfaceOrientations~iphone"
                    }
                    other => other,
                };
                let arr: Vec<PlistValue> = split_shell_words(&expanded)
                    .into_iter()
                    .map(PlistValue::String)
                    .collect();
                if !arr.is_empty() {
                    dict.insert(plist_key.to_string(), PlistValue::Array(arr));
                }
            } else if expanded_trimmed.eq_ignore_ascii_case("YES")
                || expanded_trimmed.eq_ignore_ascii_case("NO")
            {
                dict.insert(
                    rest.to_string(),
                    PlistValue::Boolean(expanded_trimmed.eq_ignore_ascii_case("YES")),
                );
            } else if !rest.ends_with("_Generation") {
                dict.insert(rest.to_string(), PlistValue::String(expanded));
            }
        }
    }

    let dev_lang = vars
        .get("DEVELOPMENT_LANGUAGE")
        .cloned()
        .unwrap_or_else(|| "en".to_string());
    // Xcode adds these two only to a generated Info.plist; a source Info.plist without them
    // stays without them (checked against Xcode 27's app-extension output).
    if target.generate_infoplist && !dict.contains_key("CFBundleDevelopmentRegion") {
        dict.insert(
            "CFBundleDevelopmentRegion".into(),
            PlistValue::String(dev_lang),
        );
    }
    dict.insert(
        "CFBundleExecutable".into(),
        PlistValue::String(target.product_name.clone()),
    );
    dict.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String(bundle_id.to_string()),
    );
    if target.generate_infoplist && !dict.contains_key("CFBundleInfoDictionaryVersion") {
        dict.insert(
            "CFBundleInfoDictionaryVersion".into(),
            PlistValue::String("6.0".into()),
        );
    }
    if !dict.contains_key("CFBundleName") {
        dict.insert(
            "CFBundleName".into(),
            PlistValue::String(target.product_name.clone()),
        );
    }
    dict.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("APPL".into()),
    );
    // When `GENERATE_INFOPLIST_FILE = YES`, Xcode synthesizes `CFBundleShortVersionString =
    // $(MARKETING_VERSION)` and `CFBundleVersion = $(CURRENT_PROJECT_VERSION)` on top of any
    // source `INFOPLIST_FILE` (and subsequently elides them if empty). Otherwise (including XcodeGen
    // `info.properties` synthesis where `GENERATE_INFOPLIST_FILE` is not `YES`), explicit version
    // keys in a source `Info.plist` or `info.properties` are preserved verbatim, and defaults are
    // only filled when no source plist exists and the key is not already present.
    let explicit_generate_infoplist = target
        .build_settings
        .get("GENERATE_INFOPLIST_FILE")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("YES"));
    if explicit_generate_infoplist {
        dict.insert(
            "CFBundleShortVersionString".into(),
            PlistValue::String(short_version.to_string()),
        );
        dict.insert(
            "CFBundleVersion".into(),
            PlistValue::String(build_number.to_string()),
        );
    } else if !has_source_plist {
        if !dict.contains_key("CFBundleShortVersionString") && !short_version.is_empty() {
            dict.insert(
                "CFBundleShortVersionString".into(),
                PlistValue::String(short_version.to_string()),
            );
        }
        if !dict.contains_key("CFBundleVersion") && !build_number.is_empty() {
            dict.insert(
                "CFBundleVersion".into(),
                PlistValue::String(build_number.to_string()),
            );
        }
    }

    // Inject canonical Apple `DT*` + `MinimumOSVersion` entries from `SdkManifest`!
    let fallback_manifest: SdkManifest;
    let effective_manifest = match sdk_manifest {
        Some(m) => m,
        None => {
            fallback_manifest = serde_json::from_value(serde_json::json!({
                "platform": "iphoneos",
                "canonical_name": format!("iphoneos{sdk_ver}"),
                "sdk_version": sdk_ver,
                "default_deployment_target": min_ios,
                "build_version_platform_id": default_platform_id_for_name("iphoneos"),
            }))
            .expect("synthesize fallback Info.plist SdkManifest");
            &fallback_manifest
        }
    };
    for (dt_key, dt_val) in effective_manifest.dt_info_plist_entries(&plist_min_os) {
        dict.insert(dt_key, PlistValue::String(dt_val));
    }
    // A generated Info.plist (`GENERATE_INFOPLIST_FILE = YES`) for an iOS or tvOS application
    // carries `LSRequiresIPhoneOS = YES` (matching `swift-build` `defaultInfoPlistContent`);
    // test bundles, extensions, frameworks, and source Info.plists that omit it stay without it.
    let is_app_product = target.product_type == "com.apple.product-type.application"
        || target.product_type == "com.apple.product-type.application.on-demand-install-capable"
        || target.product_type == "com.apple.product-type.application.messages";
    if target.generate_infoplist
        && is_app_product
        && matches!(
            effective_manifest.platform.as_str(),
            "iphoneos" | "iphonesimulator" | "appletvos" | "appletvsimulator"
        )
        && !dict.contains_key("LSRequiresIPhoneOS")
    {
        dict.insert("LSRequiresIPhoneOS".into(), PlistValue::Boolean(true));
    }
    // WatchOS generated Info.plist rules (matching `swift-build` `Settings.swift` +
    // `InfoPlistProcessorTaskAction.swift`):
    // - Single-target watchOS apps (`com.apple.product-type.application`, NOT `watchapp2`) inject
    //   target-derived `WKApplication = YES` unless `__SKIP_INJECT_INFOPLIST_KEY_WKApplication`
    //   is set, and also inject `MinimumOSVersion~ipad = "9.0"` so iOS apps embedding a
    //   single-target watch app remain installable on iPadOS (rdar://92164048).
    // - Legacy WatchKit 2 apps (`com.apple.product-type.application.watchapp2`) inject
    //   `WKWatchKitApp = YES`.
    if target.generate_infoplist
        && matches!(
            effective_manifest.platform.as_str(),
            "watchos" | "watchsimulator"
        )
    {
        if target.product_type == "com.apple.product-type.application" {
            let skip_wk_app = vars
                .get("__SKIP_INJECT_INFOPLIST_KEY_WKApplication")
                .is_some_and(|v| substitute_build_variables(v, &vars).eq_ignore_ascii_case("YES"));
            if !skip_wk_app {
                dict.insert("WKApplication".into(), PlistValue::Boolean(true));
            }
            if !dict.contains_key("MinimumOSVersion~ipad") {
                dict.insert(
                    "MinimumOSVersion~ipad".into(),
                    PlistValue::String("9.0".into()),
                );
            }
        } else if target.product_type == "com.apple.product-type.application.watchapp2" {
            dict.insert("WKWatchKitApp".into(), PlistValue::Boolean(true));
        }
    }
    if !dict.contains_key("BuildMachineOSBuild")
        && let Some(os_build) = vars
            .get("BUILD_MACHINE_OS_BUILD")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
    {
        dict.insert(
            "BuildMachineOSBuild".into(),
            PlistValue::String(os_build.to_string()),
        );
    }
    if !dict.contains_key("CFBundleSupportedPlatforms") {
        let supported_plat = match effective_manifest.platform.as_str() {
            "iphonesimulator" => "iPhoneSimulator",
            "iphoneos" => "iPhoneOS",
            "macosx" => "MacOSX",
            "watchsimulator" => "WatchSimulator",
            "watchos" => "WatchOS",
            "appletvsimulator" => "AppleTVSimulator",
            "appletvos" => "AppleTVOS",
            "xrsimulator" => "XRSimulator",
            "xros" => "XROS",
            _ => "iPhoneOS",
        };
        dict.insert(
            "CFBundleSupportedPlatforms".into(),
            PlistValue::Array(vec![PlistValue::String(supported_plat.into())]),
        );
    }
    if effective_manifest.platform == "macosx" {
        dict.remove("LSRequiresIPhoneOS");
        dict.insert(
            "LSMinimumSystemVersion".into(),
            PlistValue::String(plist_min_os.to_string()),
        );
    }

    // `UIDeviceFamily` follows TARGETED_DEVICE_FAMILY filtered to the active platform's valid
    // device family IDs (e.g. a multiplatform target with `TARGETED_DEVICE_FAMILY = 1,2,4` emits
    // `[1, 2]` on iOS and `[4]` on watchOS). macOS never writes `UIDeviceFamily`.
    let family_setting = vars
        .get("TARGETED_DEVICE_FAMILY")
        .map(|v| substitute_build_variables(v, &vars))
        .filter(|v| !v.trim().is_empty());
    if effective_manifest.platform == "macosx" {
        dict.remove("UIDeviceFamily");
    } else {
        let (allowed_families, default_family): (&[u64], u64) =
            match effective_manifest.platform.as_str() {
                "watchos" | "watchsimulator" => (&[4], 4),
                "appletvos" | "appletvsimulator" => (&[3], 3),
                "xros" | "xrsimulator" => (&[7], 7),
                _ => (&[1, 2], 1),
            };
        match family_setting {
            Some(raw) => {
                let mut parsed: Vec<u64> = Vec::new();
                for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
                    let tok = tok.trim();
                    if tok.is_empty() {
                        continue;
                    }
                    let n: u64 = tok.parse().map_err(|_| {
                        anyhow::anyhow!(
                            "invalid TARGETED_DEVICE_FAMILY entry '{tok}' in target '{}'",
                            target.name
                        )
                    })?;
                    if !parsed.contains(&n) {
                        parsed.push(n);
                    }
                }
                if parsed.is_empty() {
                    bail!(
                        "TARGETED_DEVICE_FAMILY is empty in target '{}'",
                        target.name
                    );
                }
                let mut fams: Vec<PlistValue> = parsed
                    .iter()
                    .copied()
                    .filter(|n| allowed_families.contains(n))
                    .map(|n| PlistValue::Integer(n.into()))
                    .collect();
                if fams.is_empty() {
                    fams.push(PlistValue::Integer(default_family.into()));
                }
                dict.insert("UIDeviceFamily".into(), PlistValue::Array(fams));
            }
            None => {
                if !dict.contains_key("UIDeviceFamily") {
                    dict.insert(
                        "UIDeviceFamily".into(),
                        PlistValue::Array(vec![PlistValue::Integer(default_family.into())]),
                    );
                }
            }
        }
    }

    merge_product_info_plist_additions(&mut dict, target, sdk_manifest);
    elide_empty_info_plist_keys(&mut dict);
    Ok(dict)
}

/// Exact set of `Info.plist` keys that Xcode's `InfoPlistProcessorTaskAction` elides recursively
/// whenever their value is an empty string (`""`), disassembled from Xcode 27.2's
/// `SWBTaskExecution.InfoPlistProcessorTaskAction.performTaskAction` call to
/// `PropertyListItem.byElidingRecursivelyEmptyStringValuesInDictionaries(_:)`.
pub const INFOPLIST_ELIDE_IF_EMPTY_KEYS: &[&str] = &[
    "CFBundleDevelopmentRegion",
    "CFBundleExecutable",
    "CFBundleGetInfoString",
    "CFBundleIconFile",
    "CFBundleIdentifier",
    "CFBundleName",
    "CFBundlePackageType",
    "CFBundleResourceSpecification",
    "CFBundleShortVersionString",
    "CFBundleSignature",
    "CFBundleTypeIconFile",
    "CFBundleTypeRole",
    "CFBundleVersion",
    "NSDocumentClass",
    "NSHelpFile",
    "NSHumanReadableCopyright",
    "NSMainNibFile",
    "NSPrincipalClass",
    "NSStickerSharingLevel",
    "BuildMachineOSBuild",
    "DTSwiftPlaygroundsBuild",
    "DTSwiftPlaygroundsVersion",
    "DTXcode",
    "DTXcodeBuild",
];

fn elide_empty_info_plist_value(val: &mut PlistValue) {
    match val {
        PlistValue::Dictionary(dict) => elide_empty_info_plist_keys(dict),
        PlistValue::Array(items) => {
            for item in items {
                elide_empty_info_plist_value(item);
            }
        }
        _ => {}
    }
}

/// Recursively remove entries whose key is in [`INFOPLIST_ELIDE_IF_EMPTY_KEYS`] and whose value
/// is an empty string (`""`), matching Xcode 27.2's `ProcessInfoPlistFile` behavior.
pub fn elide_empty_info_plist_keys(dict: &mut Dictionary) {
    let to_remove: Vec<String> = dict
        .iter()
        .filter(|(k, v)| {
            INFOPLIST_ELIDE_IF_EMPTY_KEYS.contains(&k.as_str())
                && matches!(v, PlistValue::String(s) if s.is_empty())
        })
        .map(|(k, _)| k.clone())
        .collect();
    for k in to_remove {
        dict.remove(&k);
    }
    for (_, v) in dict.iter_mut() {
        elide_empty_info_plist_value(v);
    }
}

pub(super) fn render_and_load_entitlements(
    path: &Path,
    vars: &BTreeMap<String, String>,
) -> Result<Dictionary> {
    let (raw_dict, _) = read_plist_preserving_format(path)?;
    Ok(substitute_plist_dict(&raw_dict, vars))
}

pub(super) fn substitute_plist_dict(
    dict: &Dictionary,
    vars: &BTreeMap<String, String>,
) -> Dictionary {
    let mut out = Dictionary::new();
    for (k, v) in dict {
        let new_k = substitute_build_variables(k, vars);
        out.insert(new_k, substitute_plist_value(v, vars));
    }
    out
}

pub(super) fn substitute_plist_value(
    val: &PlistValue,
    vars: &BTreeMap<String, String>,
) -> PlistValue {
    match val {
        PlistValue::String(s) => PlistValue::String(substitute_build_variables(s, vars)),
        PlistValue::Array(arr) => PlistValue::Array(
            arr.iter()
                .map(|item| substitute_plist_value(item, vars))
                .collect(),
        ),
        PlistValue::Dictionary(d) => PlistValue::Dictionary(substitute_plist_dict(d, vars)),
        other => other.clone(),
    }
}

/// `(emit -g, emit dSYM)` from `DEBUG_INFORMATION_FORMAT` (Xcode defaults: Debug `dwarf`,
/// Release `dwarf-with-dsym`).
pub fn debug_info_mode(target: &ResolvedPbxTarget, is_debug: bool) -> (bool, bool) {
    let fmt = target
        .build_settings
        .get("DEBUG_INFORMATION_FORMAT")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if is_debug {
                "dwarf".to_string()
            } else {
                "dwarf-with-dsym".to_string()
            }
        });
    match fmt.as_str() {
        "dwarf-with-dsym" => (true, true),
        "dwarf" => (true, false),
        _ => (false, false),
    }
}

/// Add the product type's `InfoPlistAdditions` (for example `LSApplicationIsStickerProvider`,
/// `LSApplicationLaunchProhibited`) where the target does not set the key itself, as Xcode does.
fn merge_product_info_plist_additions(
    dict: &mut Dictionary,
    target: &ResolvedPbxTarget,
    sdk_manifest: Option<&SdkManifest>,
) {
    // Without a manifest the build is an iOS one; an SDK XCLoom does not build for gets none.
    let platform = match sdk_manifest.map(SdkManifest::apple_platform) {
        None => xcloom_core::config::ApplePlatform::Ios,
        Some(Ok(p)) => p,
        Some(Err(_)) => return,
    };
    let Some(spec) = crate::product_spec::resolve(&target.product_type, platform) else {
        return;
    };
    for (k, v) in spec.info_plist_additions() {
        if !dict.contains_key(&k) {
            dict.insert(k, v);
        }
    }
}
