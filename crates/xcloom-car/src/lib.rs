pub mod badge;
pub mod bom;
pub mod compile;
pub mod inspect;
mod pdf;
mod raster;
mod svg;
mod system_colors;

pub use badge::{
    badge_app_icons_in_dir, badge_png_bytes, has_badge_marker, normalize_badge_label,
    BADGE_TEXT_CHUNK_KEYWORD,
};
pub use bom::{BomBuilder, BomReader};
pub use compile::{
    car_error_code, compile_xcassets, compile_xcassets_multi,
    compile_xcassets_multi_with_alternate_icons, compile_xcassets_multi_with_policy,
    downsample_rgba_bilinear, is_unsupported_car_error, merge_partial_info_plist,
    resolve_car_storage_version, CompileXcassetsOptions, CompiledAssetCatalog,
    UnsupportedAssetCatalogError, KEYFORMAT_ATTRS, KEYFORMAT_MACOS_ATTRS, KEYFORMAT_MACOS_ORDER,
    KEYFORMAT_ORDER, KEYFORMAT_SIZE_CLASS_ATTRS, KEYFORMAT_VECTOR_GLYPH_ATTRS,
    KEYFORMAT_VECTOR_GLYPH_SIZE_CLASS_ATTRS, UNSUPPORTED_ASSET_CODE,
};
pub use inspect::{
    inspect_car, inspect_car_bytes, inspect_car_bytes_with_budget, inspect_car_path, AsCarSource,
    AssetKind, CarDuplicateGroup, CarHeaderMetadata, CarInspectionReport, CarRenditionEntry,
    CarRenditionSizeClasses, MAX_TOTAL_INSPECT_DECOMPRESSED_BYTES,
};
