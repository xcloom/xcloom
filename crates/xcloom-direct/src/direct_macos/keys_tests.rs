use super::*;

#[allow(clippy::too_many_arguments)]
pub(in crate::direct_macos) fn compute_actool_cache_key_with_symbols(
    catalogs: &[PathBuf],
    source_root: &Path,
    app_icon_name: Option<&str>,
    accent_color_name: Option<&str>,
    widget_bg_color_name: Option<&str>,
    platform: ApplePlatform,
    min_os: &str,
    xcode_product_build: &str,
    device_families: &[String],
    dev_lang: &str,
    generate_swift_asset_symbols: bool,
    generate_swift_asset_symbol_extensions: bool,
    asset_optimization: Option<&str>,
) -> Result<String> {
    compute_actool_cache_key_with_backend_and_stat_cache(
        catalogs,
        source_root,
        app_icon_name,
        accent_color_name,
        widget_bg_color_name,
        platform,
        min_os,
        xcode_product_build,
        device_families,
        dev_lang,
        generate_swift_asset_symbols,
        generate_swift_asset_symbol_extensions,
        asset_optimization,
        "actool",
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(in crate::direct_macos) fn compute_actool_cache_key_with_backend_and_stat_cache(
    catalogs: &[PathBuf],
    source_root: &Path,
    app_icon_name: Option<&str>,
    accent_color_name: Option<&str>,
    widget_bg_color_name: Option<&str>,
    platform: ApplePlatform,
    min_os: &str,
    xcode_product_build: &str,
    device_families: &[String],
    dev_lang: &str,
    generate_swift_asset_symbols: bool,
    generate_swift_asset_symbol_extensions: bool,
    asset_optimization: Option<&str>,
    backend_tag: &str,
    stat_cache: Option<&StatHashCache>,
) -> Result<String> {
    compute_actool_cache_key_for_inputs(
        &ActoolKeyInputs {
            catalogs,
            source_root,
            app_icon_name,
            accent_color_name,
            widget_bg_color_name,
            sdk_target: xcloom_core::config::SdkTarget::from_platform(platform),
            min_os,
            xcode_product_build,
            device_families,
            dev_lang,
            generate_swift_asset_symbols,
            generate_swift_asset_symbol_extensions,
            asset_optimization,
            extra_flags: &[],
            backend_tag,
        },
        stat_cache,
    )
}
