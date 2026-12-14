//! Pure-Rust Apple asset catalog (`.xcassets`) compiler to `Assets.car`.
//!
//! Owns asset catalog discovery, PNG/SVG/color/data asset encoding, and BOM/`Assets.car`
//! binary generation without invoking `actool`.
//! Does not own app bundle assembly or code signing.
//! Depends on `xcloom-core`.

pub mod badge;
pub mod bom;
pub mod compile;
pub mod inspect;
mod pdf;
mod raster;
mod svg;
mod system_colors;

pub use badge::{
    badge_app_icons_in_dir, badge_png_bytes, collect_app_icon_pngs, has_badge_marker,
    normalize_badge_label, BADGE_TEXT_CHUNK_KEYWORD,
};
pub use bom::{BomBuilder, BomReader};
pub use compile::{
    car_error_code, catalog_contains_named_set, compile_xcassets, compile_xcassets_multi,
    compile_xcassets_multi_with_alternate_icons, compile_xcassets_multi_with_icon_policy,
    compile_xcassets_multi_with_policy, downsample_rgba_bilinear, is_asset_set_dir_ext,
    is_unsupported_car_error, merge_partial_info_plist, resolve_car_storage_version,
    AppIconCompilePolicy, CompileXcassetsOptions, CompiledAssetCatalog,
    UnsupportedAssetCatalogError, APP_ICON_SET_DIR_EXTS, KEYFORMAT_ATTRS, KEYFORMAT_MACOS_ATTRS,
    KEYFORMAT_MACOS_ORDER, KEYFORMAT_ORDER, KEYFORMAT_SIZE_CLASS_ATTRS,
    KEYFORMAT_VECTOR_GLYPH_ATTRS, KEYFORMAT_VECTOR_GLYPH_SIZE_CLASS_ATTRS,
    SUPPORTED_ASSET_SET_DIR_EXTS, UNSUPPORTED_ASSET_CODE, UNSUPPORTED_ASSET_SET_DIR_EXTS,
};
pub use inspect::{
    decode_mlec_bitmap_pixels, inspect_car, inspect_car_bytes, inspect_car_bytes_with_budget,
    inspect_car_path, AsCarSource, AssetKind, CarDuplicateGroup, CarHeaderMetadata,
    CarInspectionReport, CarRenditionEntry, CarRenditionSizeClasses,
    MAX_TOTAL_INSPECT_DECOMPRESSED_BYTES,
};
