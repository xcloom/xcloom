use super::keys::compute_actool_cache_key_with_symbols;
use super::resources::{
    build_actool_compile_args_for_options, build_actool_symbols_args_with_extra,
    catalogs_contain_any_app_icon, compute_effective_actool_cas_key,
    fold_alternate_icons_into_actool_key, fold_standalone_icon_behavior_into_actool_key,
    resolve_catalog_app_icon, resolve_target_actool_icon_options,
    resolve_target_alternate_app_icons, sync_bundle_info_plist_if_changed,
    target_generates_swift_asset_symbol_extensions, target_generates_swift_asset_symbols,
    try_compile_xcassets_with_rust_car, ActoolRequest, TargetActoolIconOptions,
};
use crate::pbxproj_build::ResolvedPbxTarget;
use plist::{Dictionary, Value as PlistValue};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_car::catalog_contains_named_set;
use xcloom_core::config::ApplePlatform;
use xcloom_core::plist_ext::read_plist_preserving_format;

fn build_actool_compile_args(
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
        compress_pngs: None,
    };
    build_actool_compile_args_for_options(
        req,
        xcloom_core::config::SdkTarget::from_platform(platform),
        stage_out,
        stage_partial,
        &opts,
    )
}

fn build_actool_symbols_args(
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

const TINY_1X1_RGBA_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x10, 0x08, 0x38, 0xF1,
    0x1F, 0x00, 0x03, 0xC4, 0x02, 0x28, 0x7B, 0xA4, 0x6F, 0xA6, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

fn write_icon_set(catalog: &Path, name: &str) {
    let dir = catalog.join(format!("{name}.appiconset"));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("icon.png"), TINY_1X1_RGBA_PNG).unwrap();
    fs::write(
        dir.join("Contents.json"),
        r#"{"images":[{"filename":"icon.png","idiom":"universal","platform":"ios","size":"1024x1024"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
}

fn write_color_set(parent: &Path, name: &str) {
    let dir = parent.join(format!("{name}.colorset"));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("Contents.json"),
        r#"{"colors":[{"color":{"color-space":"srgb","components":{"alpha":"1.000","blue":"0.300","green":"0.200","red":"0.100"}},"idiom":"universal"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
}

fn write_group_dir(parent: &Path, name: &str, provides_namespace: bool) -> PathBuf {
    let dir = parent.join(name);
    fs::create_dir_all(&dir).unwrap();
    let contents = if provides_namespace {
        r#"{"info":{"author":"xcode","version":1},"properties":{"provides-namespace":true}}"#
    } else {
        r#"{"info":{"author":"xcode","version":1}}"#
    };
    fs::write(dir.join("Contents.json"), contents).unwrap();
    dir
}

fn minimal_app_target(build_settings: BTreeMap<String, String>) -> ResolvedPbxTarget {
    ResolvedPbxTarget {
        id: "T_APP".into(),
        name: "DemoApp".into(),
        product_name: "DemoApp".into(),
        module_name: "DemoApp".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "com.example.demo".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        infoplist_file: None,
        info_plist_properties: Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        prefix_header: None,
        modulemap_file: None,
        sources: Vec::new(),
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: Vec::new(),
        scn_assets: Vec::new(),
        sprite_atlases: Vec::new(),
        build_rules: Vec::new(),
        extra_build_rule_inputs: Vec::new(),
        copy_files: Vec::new(),
        legacy_target: None,
        shell_script_phases: Vec::new(),
        xcframeworks: Vec::new(),
        system_frameworks: Vec::new(),
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        build_settings,
        settings_diagnostics: Vec::new(),
    }
}

#[test]
fn resolves_target_alternate_app_icon_settings_and_emits_partial_plist() {
    let td = tempfile::tempdir().unwrap();
    let catalog = td.path().join("Assets.xcassets");
    fs::create_dir_all(&catalog).unwrap();
    fs::write(
        catalog.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    write_icon_set(&catalog, "AppIcon");
    write_icon_set(&catalog, "AltDark");
    write_icon_set(&catalog, "AltRetro");

    let target = minimal_app_target(BTreeMap::from([
        (
            "ASSETCATALOG_COMPILER_APPICON_NAME".into(),
            "AppIcon".into(),
        ),
        (
            "ASSETCATALOG_COMPILER_INCLUDE_ALL_APPICON_ASSETS".into(),
            "YES".into(),
        ),
        (
            "ASSETCATALOG_COMPILER_ALTERNATE_APPICON_NAMES".into(),
            "AltRetro, AltDark MissingIcon AppIcon".into(),
        ),
    ]));

    let catalogs = vec![catalog.clone()];
    let (include_all, alt_names) = resolve_target_alternate_app_icons(&target, &catalogs);
    assert!(include_all);
    assert_eq!(alt_names, vec!["AltDark", "AltRetro"]);

    // Cache key changes when alternate icon settings change.
    let k_default = fold_alternate_icons_into_actool_key("base".into(), false, &[]);
    let k_all = fold_alternate_icons_into_actool_key("base".into(), true, &[]);
    let k_one = fold_alternate_icons_into_actool_key("base".into(), false, &["AltDark".into()]);
    assert_eq!(k_default, "base");
    assert_ne!(k_default, k_all);
    assert_ne!(k_all, k_one);

    // Rust-CAR fast path compiles both alternates and writes CFBundleAlternateIcons into partial-info.plist.
    let stage_out = td.path().join("stage_out");
    let stage_partial = td.path().join("partial-info.plist");
    fs::create_dir_all(&stage_out).unwrap();
    let req = ActoolRequest {
        catalogs: &catalogs,
        source_root: td.path(),
        dest_bundle_dir: None,
        min_os: "17.0",
        app_icon_name: Some("AppIcon"),
        accent_color_name: None,
        widget_bg_color_name: None,
        device_families: &["iphone".into(), "ipad".into()],
        dev_lang: "en",
        generate_swift_asset_symbols: false,
        generate_swift_asset_symbol_extensions: false,
        asset_optimization: None,
    };
    assert!(try_compile_xcassets_with_rust_car(
        &req,
        include_all,
        &alt_names,
        None,
        &stage_out,
        &stage_partial,
        ApplePlatform::Ios,
    ));
    let (partial, _) = read_plist_preserving_format(&stage_partial).unwrap();
    let alts = partial
        .get("CFBundleIcons")
        .and_then(PlistValue::as_dictionary)
        .and_then(|d| d.get("CFBundleAlternateIcons"))
        .and_then(PlistValue::as_dictionary)
        .expect("partial-info.plist must contain CFBundleAlternateIcons");
    assert!(alts.contains_key("AltDark"));
    assert!(alts.contains_key("AltRetro"));
}

#[test]
fn actool_argv_matches_xcspec_flags_trimmed_values_and_symbol_extensions() {
    let td = tempfile::tempdir().unwrap();
    let catalog = td.path().join("Assets.xcassets");
    fs::create_dir_all(&catalog).unwrap();
    fs::write(
        catalog.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    write_icon_set(&catalog, "AppIcon");
    write_icon_set(&catalog, "AltDark");
    write_color_set(&catalog, "AccentColor");
    write_color_set(&catalog, "WidgetBackground");

    let catalogs = vec![catalog.clone()];
    let stage_out = td.path().join("outputs");
    let stage_partial = td.path().join("partial-info.plist");
    let stage_sym_out = td.path().join(".sym-out");
    let stage_symbols = td.path().join("GeneratedAssetSymbols.swift");
    let device_families = vec!["iphone".to_string(), "ipad".to_string()];
    let alt_icons = vec!["AltDark".to_string()];

    let req = ActoolRequest {
        catalogs: &catalogs,
        source_root: td.path(),
        dest_bundle_dir: None,
        min_os: "17.0",
        app_icon_name: Some(" AppIcon "),
        accent_color_name: Some(" AccentColor "),
        widget_bg_color_name: Some(" WidgetBackground "),
        device_families: &device_families,
        dev_lang: "en",
        generate_swift_asset_symbols: true,
        generate_swift_asset_symbol_extensions: true,
        asset_optimization: Some("space"),
    };

    let argv = build_actool_compile_args(
        &req,
        ApplePlatform::IosSimulator,
        &stage_out,
        &stage_partial,
        true,
        &alt_icons,
        None,
    );
    assert_eq!(
        argv,
        vec![
            "--compile",
            &stage_out.display().to_string(),
            "--platform",
            "iphonesimulator",
            "--minimum-deployment-target",
            "17.0",
            "--output-partial-info-plist",
            &stage_partial.display().to_string(),
            "--compress-pngs",
            "--enable-on-demand-resources",
            "NO",
            "--development-region",
            "en",
            "--notices",
            "--warnings",
            "--errors",
            "--output-format",
            "human-readable-text",
            "--optimization",
            "space",
            "--target-device",
            "iphone",
            "--target-device",
            "ipad",
            "--app-icon",
            "AppIcon",
            "--include-all-app-icons",
            "--alternate-app-icon",
            "AltDark",
            "--accent-color",
            "AccentColor",
            "--widget-background-color",
            "WidgetBackground",
            &catalog.display().to_string(),
        ]
    );
    assert!(
        !argv.iter().any(|a| a == "--widget-background-color-name"),
        "actool rejects --widget-background-color-name; must emit --widget-background-color"
    );

    // macOS omits `--compress-pngs` (MacOSX.platform/Info.plist sets COMPRESS_PNG_FILES = NO).
    let mac_argv = build_actool_compile_args(
        &req,
        ApplePlatform::MacOs,
        &stage_out,
        &stage_partial,
        true,
        &alt_icons,
        None,
    );
    assert!(
        !mac_argv.iter().any(|a| a == "--compress-pngs"),
        "macOS actool argv must omit --compress-pngs, got: {mac_argv:?}"
    );

    let sym_argv_yes = build_actool_symbols_args(
        &req,
        ApplePlatform::IosSimulator,
        &stage_sym_out,
        &stage_symbols,
    );
    assert_eq!(
        sym_argv_yes,
        vec![
            "--compile",
            &stage_sym_out.display().to_string(),
            "--bundle-identifier",
            "com.xcloom.actool",
            "--platform",
            "iphonesimulator",
            "--minimum-deployment-target",
            "17.0",
            "--generate-swift-asset-symbols",
            &stage_symbols.display().to_string(),
            "--generate-swift-asset-symbol-extensions",
            "YES",
            "--development-region",
            "en",
            "--errors",
            "--output-format",
            "human-readable-text",
            "--target-device",
            "iphone",
            "--target-device",
            "ipad",
            &catalog.display().to_string(),
        ]
    );

    let req_no_ext = ActoolRequest {
        generate_swift_asset_symbol_extensions: false,
        ..req
    };
    let sym_argv_no = build_actool_symbols_args(
        &req_no_ext,
        ApplePlatform::IosSimulator,
        &stage_sym_out,
        &stage_symbols,
    );
    let ext_flag_pos = sym_argv_no
        .iter()
        .position(|a| a == "--generate-swift-asset-symbol-extensions")
        .expect("symbols argv must carry --generate-swift-asset-symbol-extensions");
    assert_eq!(sym_argv_no[ext_flag_pos + 1], "NO");

    // Missing colorsets and icons are omitted from argv (matching both rust-car and actool).
    let missing_req = ActoolRequest {
        app_icon_name: Some("MissingIcon"),
        accent_color_name: Some("MissingAccent"),
        widget_bg_color_name: Some("MissingWidgetBg"),
        asset_optimization: None,
        ..req
    };
    let missing_argv = build_actool_compile_args(
        &missing_req,
        ApplePlatform::IosSimulator,
        &stage_out,
        &stage_partial,
        false,
        &[],
        None,
    );
    assert!(!missing_argv.iter().any(|a| a == "--app-icon"));
    assert!(!missing_argv.iter().any(|a| a == "--accent-color"));
    assert!(!missing_argv
        .iter()
        .any(|a| a == "--widget-background-color"));
    assert!(!missing_argv.iter().any(|a| a == "--optimization"));

    // Rust-CAR fast path emits matching NSAccentColorName + NSWidgetBackgroundColorName keys.
    let rust_out = td.path().join("rust_out");
    let rust_partial = td.path().join("rust-partial.plist");
    fs::create_dir_all(&rust_out).unwrap();
    let rust_req = ActoolRequest {
        app_icon_name: None,
        asset_optimization: None,
        ..req
    };
    assert!(try_compile_xcassets_with_rust_car(
        &rust_req,
        false,
        &[],
        None,
        &rust_out,
        &rust_partial,
        ApplePlatform::IosSimulator,
    ));
    let (partial, _) = read_plist_preserving_format(&rust_partial).unwrap();
    assert_eq!(
        partial
            .get("NSAccentColorName")
            .and_then(PlistValue::as_string),
        Some("AccentColor")
    );
    assert_eq!(
        partial
            .get("NSWidgetBackgroundColorName")
            .and_then(PlistValue::as_string),
        Some("WidgetBackground")
    );
}

#[test]
fn rust_car_omits_empty_accent_color_and_ipad_icon_name_on_iphone_only() {
    let td = tempfile::tempdir().unwrap();
    let catalog = td.path().join("Assets.xcassets");
    fs::create_dir_all(&catalog).unwrap();
    fs::write(
        catalog.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    write_icon_set(&catalog, "AppIcon");
    let empty_accent = catalog.join("AccentColor.colorset");
    fs::create_dir_all(&empty_accent).unwrap();
    fs::write(
        empty_accent.join("Contents.json"),
        r#"{"colors":[{"idiom":"universal"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let catalogs = vec![catalog];
    let iphone_only = vec!["iphone".to_string()];
    let out_dir = td.path().join("out");
    let partial_path = td.path().join("partial.plist");
    fs::create_dir_all(&out_dir).unwrap();
    let req = ActoolRequest {
        catalogs: &catalogs,
        source_root: td.path(),
        dest_bundle_dir: None,
        min_os: "18.0",
        app_icon_name: Some("AppIcon"),
        accent_color_name: Some("AccentColor"),
        widget_bg_color_name: None,
        device_families: &iphone_only,
        dev_lang: "en",
        generate_swift_asset_symbols: false,
        generate_swift_asset_symbol_extensions: false,
        asset_optimization: None,
    };
    assert!(try_compile_xcassets_with_rust_car(
        &req,
        false,
        &[],
        None,
        &out_dir,
        &partial_path,
        ApplePlatform::IosSimulator,
    ));
    let (partial, _) = read_plist_preserving_format(&partial_path).unwrap();
    assert!(
        !partial.contains_key("NSAccentColorName"),
        "empty Xcode template AccentColor.colorset must not emit NSAccentColorName: {partial:?}"
    );
    let ipad_primary = partial
        .get("CFBundleIcons~ipad")
        .and_then(PlistValue::as_dictionary)
        .and_then(|d| d.get("CFBundlePrimaryIcon"))
        .and_then(PlistValue::as_dictionary)
        .expect("CFBundleIcons~ipad.CFBundlePrimaryIcon");
    assert!(
        !ipad_primary.contains_key("CFBundleIconName"),
        "iPhone-only actool omits CFBundleIcons~ipad.CFBundlePrimaryIcon.CFBundleIconName: {ipad_primary:?}"
    );
    let phone_primary = partial
        .get("CFBundleIcons")
        .and_then(PlistValue::as_dictionary)
        .and_then(|d| d.get("CFBundlePrimaryIcon"))
        .and_then(PlistValue::as_dictionary)
        .expect("CFBundleIcons.CFBundlePrimaryIcon");
    assert_eq!(
        phone_primary
            .get("CFBundleIconName")
            .and_then(PlistValue::as_string),
        Some("AppIcon")
    );
}

#[test]
fn catalog_contains_named_set_honors_provides_namespace_and_groups() {
    let td = tempfile::tempdir().unwrap();
    let catalog = td.path().join("Assets.xcassets");
    fs::create_dir_all(&catalog).unwrap();
    fs::write(
        catalog.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let ns_colors = write_group_dir(&catalog, "Colors", true);
    write_color_set(&ns_colors, "WidgetBackground");

    let plain_group = write_group_dir(&catalog, "Group", false);
    write_color_set(&plain_group, "PlainBg");

    let dotted_group = write_group_dir(&catalog, "v2.0", false);
    write_color_set(&dotted_group, "DottedGroupColor");

    let a = write_group_dir(&catalog, "A", false);
    let b = write_group_dir(&a, "B", true);
    let c = write_group_dir(&b, "C", true);
    write_color_set(&c, "DeepBg");

    let catalogs = vec![catalog.clone()];

    // Namespaced folder requires the namespace prefix and rejects bare leaf lookup.
    assert!(catalog_contains_named_set(
        &catalogs,
        "Colors/WidgetBackground",
        "colorset"
    ));
    assert!(!catalog_contains_named_set(
        &catalogs,
        "WidgetBackground",
        "colorset"
    ));

    // Non-namespaced group exposes bare name and rejects group prefix.
    assert!(catalog_contains_named_set(&catalogs, "PlainBg", "colorset"));
    assert!(!catalog_contains_named_set(
        &catalogs,
        "Group/PlainBg",
        "colorset"
    ));
    assert!(catalog_contains_named_set(
        &catalogs,
        "DottedGroupColor",
        "colorset"
    ));

    // Nested namespaces concatenate only folders with provides-namespace: true.
    assert!(catalog_contains_named_set(
        &catalogs,
        "B/C/DeepBg",
        "colorset"
    ));
    assert!(!catalog_contains_named_set(
        &catalogs,
        "A/B/C/DeepBg",
        "colorset"
    ));
    assert!(!catalog_contains_named_set(&catalogs, "DeepBg", "colorset"));

    // Verify build_actool_compile_args follows the same namespace rule.
    let stage_out = td.path().join("out");
    let stage_partial = td.path().join("partial.plist");
    let fams = vec!["iphone".to_string()];
    let req_ns = ActoolRequest {
        catalogs: &catalogs,
        source_root: td.path(),
        dest_bundle_dir: None,
        min_os: "17.0",
        app_icon_name: None,
        accent_color_name: Some("PlainBg"),
        widget_bg_color_name: Some("Colors/WidgetBackground"),
        device_families: &fams,
        dev_lang: "en",
        generate_swift_asset_symbols: false,
        generate_swift_asset_symbol_extensions: false,
        asset_optimization: None,
    };
    let argv_ns = build_actool_compile_args(
        &req_ns,
        ApplePlatform::IosSimulator,
        &stage_out,
        &stage_partial,
        false,
        &[],
        None,
    );
    assert!(argv_ns
        .windows(2)
        .any(|w| w == ["--accent-color", "PlainBg"]));
    assert!(argv_ns
        .windows(2)
        .any(|w| w == ["--widget-background-color", "Colors/WidgetBackground"]));

    let req_bare = ActoolRequest {
        widget_bg_color_name: Some("WidgetBackground"),
        ..req_ns
    };
    let argv_bare = build_actool_compile_args(
        &req_bare,
        ApplePlatform::IosSimulator,
        &stage_out,
        &stage_partial,
        false,
        &[],
        None,
    );
    assert!(!argv_bare.iter().any(|a| a == "--widget-background-color"));
}

#[test]
fn catalog_contains_named_set_traverses_dotted_group_folders_ending_in_set() {
    let td = tempfile::tempdir().unwrap();
    let catalog = td.path().join("Assets.xcassets");
    fs::create_dir_all(&catalog).unwrap();
    fs::write(
        catalog.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let reset_group = write_group_dir(&catalog, "Theme.Reset", false);
    write_color_set(&reset_group, "ResetColor");

    let sunset_ns = write_group_dir(&catalog, "Themes.Sunset", true);
    write_color_set(&sunset_ns, "Deep");

    let v2_ns = write_group_dir(&catalog, "v2.0", true);
    write_color_set(&v2_ns, "Bg");

    let catalogs = vec![catalog];
    assert!(catalog_contains_named_set(
        &catalogs,
        "ResetColor",
        "colorset"
    ));
    assert!(!catalog_contains_named_set(
        &catalogs,
        "Theme.Reset/ResetColor",
        "colorset"
    ));
    assert!(catalog_contains_named_set(
        &catalogs,
        "Themes.Sunset/Deep",
        "colorset"
    ));
    assert!(!catalog_contains_named_set(&catalogs, "Deep", "colorset"));
    assert!(catalog_contains_named_set(&catalogs, "v2.0/Bg", "colorset"));
    assert!(!catalog_contains_named_set(&catalogs, "v2/Bg", "colorset"));
}

#[test]
fn resolve_catalog_app_icon_accepts_all_apple_app_icon_set_extensions() {
    let td = tempfile::tempdir().unwrap();
    for ext in [
        "appiconset",
        "stickersiconset",
        "brandassets",
        "iconstack",
        "solidimagestack",
    ] {
        let cat = td.path().join(format!("Cat_{ext}.xcassets"));
        let icon_dir = cat.join(format!("MyIcon.{ext}"));
        fs::create_dir_all(&icon_dir).unwrap();
        fs::write(
            cat.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(
            icon_dir.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();

        let catalogs = vec![cat.clone()];
        assert_eq!(
            resolve_catalog_app_icon(&catalogs, Some(" MyIcon ")),
            Some("MyIcon"),
            "valid Apple --app-icon extension .{ext} must be accepted"
        );

        let stage_out = td.path().join(format!("out_{ext}"));
        let stage_partial = td.path().join(format!("partial_{ext}.plist"));
        let fams = vec!["iphone".to_string()];
        let req = ActoolRequest {
            catalogs: &catalogs,
            source_root: td.path(),
            dest_bundle_dir: None,
            min_os: "17.0",
            app_icon_name: Some("MyIcon"),
            accent_color_name: None,
            widget_bg_color_name: None,
            device_families: &fams,
            dev_lang: "en",
            generate_swift_asset_symbols: false,
            generate_swift_asset_symbol_extensions: false,
            asset_optimization: None,
        };
        let argv = build_actool_compile_args(
            &req,
            ApplePlatform::IosSimulator,
            &stage_out,
            &stage_partial,
            false,
            &[],
            None,
        );
        assert!(
            argv.windows(2).any(|w| w == ["--app-icon", "MyIcon"]),
            "build_actool_compile_args must emit --app-icon for .{ext}"
        );
    }

    // Layered Icon Composer `.icon` bundle at catalog root is also accepted.
    let icon_bundle = td.path().join("LayeredIcon.icon");
    fs::create_dir_all(&icon_bundle).unwrap();
    assert_eq!(
        resolve_catalog_app_icon(&[icon_bundle], Some("LayeredIcon")),
        Some("LayeredIcon")
    );

    // Plain `.imagestack` is NOT a valid `--app-icon` target (tvOS requires `.brandassets`).
    let bad_cat = td.path().join("ImageStackOnly.xcassets");
    fs::create_dir_all(bad_cat.join("NotAppIcon.imagestack")).unwrap();
    assert_eq!(
        resolve_catalog_app_icon(&[bad_cat], Some("NotAppIcon")),
        None
    );
}

#[test]
fn actool_asset_symbols_matrix_empty_setting_and_cache_key_trimming() {
    // Defaults per Xcode AssetCatalogCompiler.xcspec:
    // GENERATE_ASSET_SYMBOLS = YES (unset), GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS = NO (unset).
    let default_target = minimal_app_target(BTreeMap::new());
    assert!(target_generates_swift_asset_symbols(&default_target));
    assert!(!target_generates_swift_asset_symbol_extensions(
        &default_target
    ));

    // Explicit empty string `""` (or whitespace-only) disables GENERATE_ASSET_SYMBOLS in Xcode.
    for empty_val in ["", "   "] {
        let t = minimal_app_target(BTreeMap::from([(
            "ASSETCATALOG_COMPILER_GENERATE_ASSET_SYMBOLS".into(),
            empty_val.into(),
        )]));
        assert!(
            !target_generates_swift_asset_symbols(&t),
            "explicit empty GENERATE_ASSET_SYMBOLS={empty_val:?} must evaluate to false"
        );
    }

    for (gen_val, ext_val, want_gen, want_ext) in [
        ("YES", "YES", true, true),
        ("YES", "NO", true, false),
        ("NO", "YES", false, true),
        ("NO", "NO", false, false),
        ("", "YES", false, true),
        ("1", "1", true, true),
        ("0", "0", false, false),
        ("false", "true", false, true),
    ] {
        let t = minimal_app_target(BTreeMap::from([
            (
                "ASSETCATALOG_COMPILER_GENERATE_ASSET_SYMBOLS".into(),
                gen_val.into(),
            ),
            (
                "ASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS".into(),
                ext_val.into(),
            ),
        ]));
        assert_eq!(
            target_generates_swift_asset_symbols(&t),
            want_gen,
            "GENERATE_ASSET_SYMBOLS={gen_val:?}"
        );
        assert_eq!(
            target_generates_swift_asset_symbol_extensions(&t),
            want_ext,
            "GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS={ext_val:?}"
        );
    }

    // Cache key trimming parity + symbol/extension isolation.
    let td = tempfile::tempdir().unwrap();
    let catalog = td.path().join("Media.xcassets");
    fs::create_dir_all(catalog.join("label.colorset")).unwrap();
    fs::write(
        catalog.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        catalog.join("label.colorset/Contents.json"),
        r#"{"colors":[],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    let fams = vec!["iphone".to_string()];

    let key =
        |icon: Option<&str>, accent: Option<&str>, wbg: Option<&str>, syms: bool, exts: bool| {
            compute_actool_cache_key_with_symbols(
                std::slice::from_ref(&catalog),
                td.path(),
                icon,
                accent,
                wbg,
                ApplePlatform::IosSimulator,
                "17.0",
                "27B52",
                &fams,
                "en",
                syms,
                exts,
                None,
            )
            .unwrap()
        };

    assert_eq!(
        key(None, None, Some(" WidgetBackground "), true, false),
        key(None, None, Some("WidgetBackground"), true, false)
    );
    assert_eq!(
        key(None, Some(" AccentColor "), None, true, false),
        key(None, Some("AccentColor"), None, true, false)
    );
    assert_eq!(
        key(Some(" AppIcon "), None, None, true, false),
        key(Some("AppIcon"), None, None, true, false)
    );
    assert_eq!(
        key(Some("   "), Some("   "), Some("   "), true, false),
        key(None, None, None, true, false)
    );

    let k_sym_no_ext = key(None, None, None, true, false);
    let k_sym_yes_ext = key(None, None, None, true, true);
    let k_no_sym_no_ext = key(None, None, None, false, false);
    let k_no_sym_yes_ext = key(None, None, None, false, true);
    assert_ne!(
        k_sym_no_ext, k_no_sym_no_ext,
        "SwiftPM actool entries (no generated symbols) must not collide with Xcode target entries"
    );
    assert_ne!(
        k_sym_no_ext, k_sym_yes_ext,
        "actool entries with symbol extensions enabled must not collide with Resource-only entries"
    );
    assert_ne!(k_sym_yes_ext, k_no_sym_no_ext);
    assert_eq!(
        k_no_sym_no_ext, k_no_sym_yes_ext,
        "when GENERATE_ASSET_SYMBOLS=NO, EXTENSIONS has no effect on outputs or cache key"
    );
}

#[test]
fn standalone_icon_behavior_argv_cache_key_and_rust_car_routing() {
    let td = tempfile::tempdir().unwrap();
    let icon_cat = td.path().join("WithIcon.xcassets");
    fs::create_dir_all(&icon_cat).unwrap();
    fs::write(
        icon_cat.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    write_icon_set(&icon_cat, "AppIcon");

    let color_cat = td.path().join("ColorsOnly.xcassets");
    fs::create_dir_all(&color_cat).unwrap();
    fs::write(
        color_cat.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    write_color_set(&color_cat, "AccentColor");

    assert!(catalogs_contain_any_app_icon(
        std::slice::from_ref(&icon_cat),
        Some("AppIcon"),
    ));
    assert!(!catalogs_contain_any_app_icon(
        std::slice::from_ref(&color_cat),
        None,
    ));

    let stage_out = td.path().join("out");
    let stage_partial = td.path().join("partial.plist");
    fs::create_dir_all(&stage_out).unwrap();
    let fams = vec!["iphone".to_string()];

    let icon_cats = vec![icon_cat.clone()];
    let icon_req = ActoolRequest {
        catalogs: &icon_cats,
        source_root: td.path(),
        dest_bundle_dir: None,
        min_os: "17.0",
        app_icon_name: Some("AppIcon"),
        accent_color_name: None,
        widget_bg_color_name: None,
        device_families: &fams,
        dev_lang: "en",
        generate_swift_asset_symbols: false,
        generate_swift_asset_symbol_extensions: false,
        asset_optimization: None,
    };

    let argv_default = build_actool_compile_args(
        &icon_req,
        ApplePlatform::IosSimulator,
        &stage_out,
        &stage_partial,
        false,
        &[],
        None,
    );
    let argv_all = build_actool_compile_args(
        &icon_req,
        ApplePlatform::IosSimulator,
        &stage_out,
        &stage_partial,
        false,
        &[],
        Some("all"),
    );
    let argv_none = build_actool_compile_args(
        &icon_req,
        ApplePlatform::IosSimulator,
        &stage_out,
        &stage_partial,
        false,
        &[],
        Some("none"),
    );
    assert!(
        !argv_default
            .iter()
            .any(|a| a == "--standalone-icon-behavior"),
        "default omits --standalone-icon-behavior: {argv_default:?}"
    );
    let pos_all = argv_all
        .iter()
        .position(|a| a == "--standalone-icon-behavior")
        .expect("all emits --standalone-icon-behavior");
    assert_eq!(argv_all[pos_all + 1], "all");
    let pos_none = argv_none
        .iter()
        .position(|a| a == "--standalone-icon-behavior")
        .expect("none emits --standalone-icon-behavior");
    assert_eq!(argv_none[pos_none + 1], "none");

    // Cache key isolates default vs all vs none.
    let k_def = fold_standalone_icon_behavior_into_actool_key("base".into(), None);
    let k_all = fold_standalone_icon_behavior_into_actool_key("base".into(), Some("all"));
    let k_none = fold_standalone_icon_behavior_into_actool_key("base".into(), Some("none"));
    assert_eq!(k_def, "base");
    assert_ne!(k_def, k_all);
    assert_ne!(k_def, k_none);
    assert_ne!(k_all, k_none);

    // Non-default behavior with an `.appiconset` delegates to Apple actool (rust-car returns false).
    assert!(!try_compile_xcassets_with_rust_car(
        &icon_req,
        false,
        &[],
        Some("all"),
        &stage_out,
        &stage_partial,
        ApplePlatform::IosSimulator,
    ));
    assert!(!try_compile_xcassets_with_rust_car(
        &icon_req,
        false,
        &[],
        Some("none"),
        &stage_out,
        &stage_partial,
        ApplePlatform::IosSimulator,
    ));

    // Iconless catalog (e.g. a WidgetKit extension inheriting product-type default `all`) keeps
    // the rust-car fast path.
    let color_cats = vec![color_cat];
    let color_req = ActoolRequest {
        catalogs: &color_cats,
        app_icon_name: None,
        accent_color_name: Some("AccentColor"),
        ..icon_req
    };
    assert!(try_compile_xcassets_with_rust_car(
        &color_req,
        false,
        &[],
        Some("all"),
        &stage_out,
        &stage_partial,
        ApplePlatform::IosSimulator,
    ));

    // Fail-closed checks for `catalogs_contain_any_app_icon`: deep nesting (> 16) and symlinked
    // directories delegate to Apple actool, while an ordinary symlinked `.png` stays iconless.
    let deep_cat = td.path().join("DeepNoIcon.xcassets");
    let mut cur = deep_cat.clone();
    for i in 0..=18 {
        cur = cur.join(format!("d{i}"));
    }
    fs::create_dir_all(&cur).unwrap();
    assert!(catalogs_contain_any_app_icon(
        std::slice::from_ref(&deep_cat),
        None
    ));

    #[cfg(unix)]
    {
        let sym_dir_cat = td.path().join("SymDir.xcassets");
        fs::create_dir_all(&sym_dir_cat).unwrap();
        let target_dir = td.path().join("ExternalIcons");
        fs::create_dir_all(&target_dir).unwrap();
        std::os::unix::fs::symlink(&target_dir, sym_dir_cat.join("Linked")).unwrap();
        assert!(catalogs_contain_any_app_icon(
            std::slice::from_ref(&sym_dir_cat),
            None
        ));

        let sym_file_cat = td.path().join("SymFileOnly.xcassets");
        let cs = sym_file_cat.join("AccentColor.colorset");
        fs::create_dir_all(&cs).unwrap();
        let ext_png = td.path().join("plain.png");
        fs::write(&ext_png, TINY_1X1_RGBA_PNG).unwrap();
        std::os::unix::fs::symlink(&ext_png, cs.join("plain.png")).unwrap();
        assert!(!catalogs_contain_any_app_icon(
            std::slice::from_ref(&sym_file_cat),
            None
        ));
    }

    // Canonical target icon-options & CAS-key contract: `compile_target_xcassets_actool_cached`
    // (the single shared entrypoint used by `app_build.rs`, `non_app.rs`, `bundle/staging.rs`,
    // `spm_build/pbx_overlap.rs`, `watch.rs`, and `tests_build.rs`) resolves BOTH alternate icons
    // and `standalone_icon_behavior` via `resolve_target_actool_icon_options` and folds them into
    // `compute_effective_actool_cas_key`.
    let mut watch_or_clip = minimal_app_target(BTreeMap::from([
        (
            "ASSETCATALOG_COMPILER_APPICON_NAME".into(),
            "AppIcon".into(),
        ),
        (
            "ASSETCATALOG_COMPILER_ALTERNATE_APPICON_NAMES".into(),
            "AltDark".into(),
        ),
    ]));
    watch_or_clip.product_type =
        "com.apple.product-type.application.on-demand-install-capable".into();
    write_icon_set(&icon_cat, "AltDark");
    let resolved_opts =
        resolve_target_actool_icon_options(&watch_or_clip, &icon_cats, ApplePlatform::IosSimulator);
    assert_eq!(
        resolved_opts,
        TargetActoolIconOptions {
            include_all_app_icons: false,
            alternate_app_icon_names: vec!["AltDark".to_string()],
            standalone_icon_behavior: Some("none".to_string()),
            extra_flags: Vec::new(),
            compress_pngs: Some(true),
        }
    );
    let ios_sim = xcloom_core::config::SdkTarget::from_platform(ApplePlatform::IosSimulator);
    let (target_key, target_backend) =
        compute_effective_actool_cas_key(&icon_req, &resolved_opts, ios_sim, "27B52", None)
            .unwrap();
    assert_eq!(
        target_backend, "actool",
        "App Clip with AppIcon and inherited standalone_icon_behavior=none must route to actool"
    );
    let (default_key, default_backend) = compute_effective_actool_cas_key(
        &icon_req,
        &TargetActoolIconOptions {
            include_all_app_icons: false,
            alternate_app_icon_names: Vec::new(),
            standalone_icon_behavior: None,
            extra_flags: Vec::new(),
            compress_pngs: None,
        },
        ios_sim,
        "27B52",
        None,
    )
    .unwrap();
    assert_eq!(default_backend, "rust-car");
    assert_ne!(
        target_key, default_key,
        "target CAS key must differ from default key when alternate icons or standalone_icon_behavior apply"
    );

    // Layer A `ASSETCATALOG_OTHER_FLAGS` (e.g. Home Assistant's
    // `--enable-icon-stack-fallback-generation=disabled`) and other Layer A actool options:
    // 1. Resolve cleanly into `TargetActoolIconOptions.extra_flags`,
    // 2. Appear verbatim in both compile and symbols actool argv before catalog paths,
    // 3. Force Apple `actool` backend (never silently dropped by `rust-car`),
    // 4. Isolate `compute_actool_cache_key_for_inputs` / `compute_effective_actool_cas_key`.
    let ha_target = minimal_app_target(BTreeMap::from([(
        "ASSETCATALOG_OTHER_FLAGS".into(),
        "$(inherited) --enable-icon-stack-fallback-generation=disabled".into(),
    )]));
    let ha_opts =
        resolve_target_actool_icon_options(&ha_target, &icon_cats, ApplePlatform::IosSimulator);
    assert_eq!(
        ha_opts.extra_flags,
        vec!["--enable-icon-stack-fallback-generation=disabled"]
    );
    let ha_argv = build_actool_compile_args_for_options(
        &icon_req,
        ios_sim,
        &stage_out,
        &stage_partial,
        &ha_opts,
    );
    assert!(
        ha_argv
            .iter()
            .any(|a| a == "--enable-icon-stack-fallback-generation=disabled"),
        "expected ASSETCATALOG_OTHER_FLAGS token in actool compile argv: {ha_argv:?}"
    );
    let ha_sym_argv = build_actool_symbols_args_with_extra(
        &icon_req,
        ios_sim,
        &stage_out,
        &stage_partial,
        &ha_opts.extra_flags,
    );
    assert!(
        ha_sym_argv
            .iter()
            .any(|a| a == "--enable-icon-stack-fallback-generation=disabled"),
        "expected ASSETCATALOG_OTHER_FLAGS token in actool symbols argv: {ha_sym_argv:?}"
    );
    let (ha_key, ha_backend) =
        compute_effective_actool_cas_key(&icon_req, &ha_opts, ios_sim, "27B52", None).unwrap();
    assert_eq!(
        ha_backend, "actool",
        "non-empty ASSETCATALOG_OTHER_FLAGS must delegate to Apple actool, not rust-car"
    );
    assert_ne!(
        ha_key, default_key,
        "ASSETCATALOG_OTHER_FLAGS must change actool CAS key"
    );

    // Every additional Layer A AssetCatalog setting changes BOTH emitted argv and CAS key.
    for (setting, val, expected_flag) in [
        (
            "ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE",
            "enabled",
            "--lightweight-asset-runtime-mode",
        ),
        (
            "ASSETCATALOG_COMPILER_SKIP_APP_STORE_DEPLOYMENT",
            "YES",
            "--skip-app-store-deployment",
        ),
        (
            "ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS",
            "NO",
            "--include-partial-info-plist-localizations",
        ),
    ] {
        let tgt = minimal_app_target(BTreeMap::from([(setting.into(), val.into())]));
        let opts =
            resolve_target_actool_icon_options(&tgt, &icon_cats, ApplePlatform::IosSimulator);
        let argv = build_actool_compile_args_for_options(
            &icon_req,
            ios_sim,
            &stage_out,
            &stage_partial,
            &opts,
        );
        assert!(
            argv.iter().any(|a| a == expected_flag),
            "{setting}={val} must emit {expected_flag}: {argv:?}"
        );
        let (key, backend) =
            compute_effective_actool_cas_key(&icon_req, &opts, ios_sim, "27B52", None).unwrap();
        assert_eq!(backend, "actool", "{setting}={val} must route to actool");
        assert_ne!(
            key, default_key,
            "{setting}={val} must change actool CAS key"
        );
    }

    // WatchOS `ASSETCATALOG_COMPILER_COMPLICATION_NAME` emits `--complication <name>`, forces
    // Apple `actool`, changes the CAS key, and stays ignored on iOS targets.
    let watch_comp_target = minimal_app_target(BTreeMap::from([
        ("SDKROOT".into(), "watchos".into()),
        (
            "ASSETCATALOG_COMPILER_COMPLICATION_NAME".into(),
            "Complication".into(),
        ),
    ]));
    let watch_opts =
        resolve_target_actool_icon_options(&watch_comp_target, &icon_cats, ApplePlatform::WatchOs);
    assert_eq!(
        watch_opts.extra_flags,
        vec!["--complication", "Complication"]
    );
    let watch_sdk = xcloom_core::config::SdkTarget::from_platform(ApplePlatform::WatchOs);
    let watch_argv = build_actool_compile_args_for_options(
        &icon_req,
        watch_sdk,
        &stage_out,
        &stage_partial,
        &watch_opts,
    );
    assert!(
        watch_argv
            .windows(2)
            .any(|w| w == ["--complication", "Complication"]),
        "watchOS complication setting must emit --complication Complication: {watch_argv:?}"
    );
    let (watch_comp_key, watch_comp_backend) =
        compute_effective_actool_cas_key(&icon_req, &watch_opts, watch_sdk, "27B52", None).unwrap();
    let (watch_default_key, _) = compute_effective_actool_cas_key(
        &icon_req,
        &TargetActoolIconOptions::default(),
        watch_sdk,
        "27B52",
        None,
    )
    .unwrap();
    assert_eq!(watch_comp_backend, "actool");
    assert_ne!(watch_comp_key, watch_default_key);
    let ios_comp_target = minimal_app_target(BTreeMap::from([
        ("SDKROOT".into(), "iphoneos".into()),
        (
            "ASSETCATALOG_COMPILER_COMPLICATION_NAME".into(),
            "Complication".into(),
        ),
    ]));
    let ios_comp_opts = resolve_target_actool_icon_options(
        &ios_comp_target,
        &icon_cats,
        ApplePlatform::IosSimulator,
    );
    assert!(
        ios_comp_opts.extra_flags.is_empty(),
        "iOS target must ignore watchOS-only ASSETCATALOG_COMPILER_COMPLICATION_NAME: {:?}",
        ios_comp_opts.extra_flags
    );

    // `COMPRESS_PNG_FILES = NO` on iOS omits `--compress-pngs`, routes to Apple `actool`, and
    // isolates the CAS key, while default iOS (`YES`) passes `--compress-pngs` and stays on
    // `rust-car`. Conversely on macOS, default (`NO`) omits `--compress-pngs` (`rust-car`), while
    // explicit `COMPRESS_PNG_FILES = YES` emits `--compress-pngs` (`actool`).
    let ios_png_no_target =
        minimal_app_target(BTreeMap::from([("COMPRESS_PNG_FILES".into(), "NO".into())]));
    let ios_png_no_opts = resolve_target_actool_icon_options(
        &ios_png_no_target,
        &icon_cats,
        ApplePlatform::IosSimulator,
    );
    assert_eq!(ios_png_no_opts.compress_pngs, Some(false));
    assert!(ios_png_no_opts.extra_flags.is_empty());
    let ios_png_no_argv = build_actool_compile_args_for_options(
        &icon_req,
        ios_sim,
        &stage_out,
        &stage_partial,
        &ios_png_no_opts,
    );
    assert!(
        !ios_png_no_argv.iter().any(|a| a == "--compress-pngs"),
        "COMPRESS_PNG_FILES=NO on iOS must omit --compress-pngs: {ios_png_no_argv:?}"
    );
    let (ios_png_no_key, ios_png_no_backend) =
        compute_effective_actool_cas_key(&icon_req, &ios_png_no_opts, ios_sim, "27B52", None)
            .unwrap();
    assert_eq!(ios_png_no_backend, "actool");
    assert_ne!(ios_png_no_key, default_key);

    let mac_sdk = xcloom_core::config::SdkTarget::from_platform(ApplePlatform::MacOs);
    let mac_default_target = minimal_app_target(BTreeMap::new());
    let mac_default_opts =
        resolve_target_actool_icon_options(&mac_default_target, &icon_cats, ApplePlatform::MacOs);
    assert_eq!(mac_default_opts.compress_pngs, Some(false));
    let (mac_default_key, mac_default_backend) =
        compute_effective_actool_cas_key(&icon_req, &mac_default_opts, mac_sdk, "27B52", None)
            .unwrap();
    assert_eq!(mac_default_backend, "rust-car");
    let mac_png_yes_target = minimal_app_target(BTreeMap::from([(
        "COMPRESS_PNG_FILES".into(),
        "YES".into(),
    )]));
    let mac_png_yes_opts =
        resolve_target_actool_icon_options(&mac_png_yes_target, &icon_cats, ApplePlatform::MacOs);
    assert_eq!(mac_png_yes_opts.compress_pngs, Some(true));
    let mac_png_yes_argv = build_actool_compile_args_for_options(
        &icon_req,
        mac_sdk,
        &stage_out,
        &stage_partial,
        &mac_png_yes_opts,
    );
    assert!(
        mac_png_yes_argv.iter().any(|a| a == "--compress-pngs"),
        "COMPRESS_PNG_FILES=YES on macOS must emit --compress-pngs: {mac_png_yes_argv:?}"
    );
    let (mac_png_yes_key, mac_png_yes_backend) =
        compute_effective_actool_cas_key(&icon_req, &mac_png_yes_opts, mac_sdk, "27B52", None)
            .unwrap();
    assert_eq!(mac_png_yes_backend, "actool");
    assert_ne!(mac_png_yes_key, mac_default_key);

    // Source-level invariant: every target-owned actool compile site uses the canonical
    // `compile_target_xcassets_actool_cached` helper (directly in `pbx_compile.rs` /
    // `bundle/staging.rs`, or via the shared `pbx_compile` / `compile_non_app_target_objects`
    // entrypoints) rather than calling raw `compile_xcassets_actool_cached` (which drops
    // alternate icons, complications, and standalone_icon_behavior).
    let direct_macos_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/direct_macos");
    for (rel, required_call) in [
        ("pbx_compile.rs", "compile_target_xcassets_actool_cached("),
        (
            "bundle/staging.rs",
            "compile_target_xcassets_actool_cached(",
        ),
        ("app_build/mod.rs", "compile_pbx_target_objects("),
        ("non_app/mod.rs", "compile_pbx_target_objects("),
        (
            "spm_build/pbx_overlap.rs",
            "generate_pbx_asset_and_model_sources(",
        ),
        ("watch.rs", "compile_non_app_target_objects("),
        ("tests_build.rs", "generate_pbx_asset_and_model_sources("),
    ] {
        let src = fs::read_to_string(direct_macos_dir.join(rel))
            .unwrap_or_else(|e| panic!("reading {rel}: {e}"));
        assert!(
            src.contains(required_call),
            "{rel} must call {required_call}"
        );
        assert!(
            !src.contains("compile_xcassets_actool_cached("),
            "{rel} must not bypass target icon options via compile_xcassets_actool_cached"
        );
    }
}

#[test]
fn sync_bundle_info_plist_if_changed_honors_output_format_and_skips_unchanged() {
    let td = tempfile::tempdir().unwrap();
    let plist_path = td.path().join("Info.plist");
    let mut dict = Dictionary::new();
    dict.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String("com.example.tests".into()),
    );
    let default_settings = BTreeMap::new();
    let (h_bin, wrote1) = sync_bundle_info_plist_if_changed(
        &plist_path,
        &dict,
        ApplePlatform::IosSimulator,
        &default_settings,
        "",
    )
    .unwrap();
    assert!(wrote1);
    assert!(fs::read(&plist_path).unwrap().starts_with(b"bplist00"));

    // Identical hash + existing file skips rewriting.
    let (h_bin2, wrote2) = sync_bundle_info_plist_if_changed(
        &plist_path,
        &dict,
        ApplePlatform::IosSimulator,
        &default_settings,
        &h_bin,
    )
    .unwrap();
    assert_eq!(h_bin, h_bin2);
    assert!(!wrote2);

    // Flipping INFOPLIST_OUTPUT_FORMAT to xml must change the hash and rewrite as XML.
    let mut xml_settings = BTreeMap::new();
    xml_settings.insert("INFOPLIST_OUTPUT_FORMAT".into(), "xml".into());
    let (h_xml, wrote3) = sync_bundle_info_plist_if_changed(
        &plist_path,
        &dict,
        ApplePlatform::IosSimulator,
        &xml_settings,
        &h_bin,
    )
    .unwrap();
    assert_ne!(h_bin, h_xml);
    assert!(wrote3);
    assert!(fs::read(&plist_path).unwrap().starts_with(b"<?xml"));
}
