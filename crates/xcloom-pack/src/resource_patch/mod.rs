//! Shared C-1 resource-patch wire contract (`manifest.json`), non-hot-reloadable allowlist
//! classifier, cross-language golden fixture suite, and incremental `.car` / `.lproj` packager.

pub mod allowlist;
pub mod golden;
pub mod packager;
#[cfg(test)]
mod tests;
pub mod types;

pub use allowlist::{
    classify_resource_change, classify_resource_changes, xcstrings_edit_touches_source_language,
    xcstrings_extract_locales, BlockingResourceChange, HotResourceTarget, NonHotReloadableReason,
    ResourceBatchDecision, ResourceChangeInput, ResourceHotDecision,
};
pub use golden::{
    build_resource_patch_golden_suite, resource_patch_golden_suite_json, GoldenAllowlistCase,
    GoldenResourceManifestCase, GoldenResourcePatchConstants, ResourcePatchGoldenSuite,
    GOLDEN_BASELINE_CODE_UUID,
};
pub use packager::{
    build_resource_patch_dir, compile_subset_with_xcloom_car,
    decode_and_verify_resource_patch_bundle, encode_resource_patch_bundle,
    extract_bundle_baseline_locales, looks_like_resource_patch_bundle,
    read_and_verify_resource_patch_dir, resolve_asset_compiled_name,
    resolve_deleted_asset_compiled_name, stage_minimal_xcassets_subset, ResourcePatchAssetChange,
    ResourcePatchBuildOutput, ResourcePatchBuildRequest, ResourcePatchLprojChange,
    ResourcePatchXcStringsChange, StagedAssetSet, MAX_RESOURCE_PATCH_BUNDLE_BYTES,
    RESOURCE_PATCH_BUNDLE_MAGIC,
};
pub use types::{
    validate_baseline_code_uuid, validate_bundle_leaf_component, validate_compiled_asset_name,
    validate_localized_key, validate_safe_rel_path, validate_sha256_hex, validate_source_bundle_id,
    LocalizedPatchScope, LocalizedTableFormat, ResourceEntryKind, ResourcePatchEntry,
    ResourcePatchError, ResourcePatchErrorKind, ResourcePatchManifest, ResourceRoutingKey,
    ResourceTombstone, ALL_RESOURCE_PATCH_ERROR_KINDS, MAX_COMPILED_NAME_BYTES,
    MAX_LOCALIZED_KEY_BYTES, MAX_REL_PATH_BYTES, MAX_RESOURCE_PATCH_ENTRIES,
    MAX_RESOURCE_PATCH_FILES, MAX_RESOURCE_PATCH_FILE_BYTES, MAX_RESOURCE_PATCH_LAYERS,
    MAX_RESOURCE_PATCH_MANIFEST_BYTES, MAX_RESOURCE_PATCH_TOMBSTONES, MAX_RESOURCE_STACK_BYTES,
    MAX_SOURCE_BUNDLE_ID_BYTES, RESOURCE_PATCH_SCHEMA_VERSION,
};
