//! IPA packaging, SwiftPM app bundling, App Store preflight verification, delta updates, and archive diffing.
//!
//! Owns parallel ZIP/IPA packing, confined streaming IPA unpacking, SwiftPM `.app` assembly
//! (`bundle_spm`), App Store Guideline 2.5.2 and privacy-manifest preflight, generation stores,
//! resource/zstd patch builders, and `.xcarchive`/`.ipa` oracle diffing.
//! Does not own Xcode/Swift compilation or simulator automation.
//! Depends on `xcloom-car`, `xcloom-core`, and `xcloom-sign`.

pub mod archive;
pub mod archive_parity;
pub mod bundle_invariants;
pub mod bundle_spm;
pub mod diff_oracle;
pub mod generation_store;
pub mod ipa;
pub mod live_preview;
pub mod ota;
pub mod preflight;
pub mod resource_patch;
pub mod unzip;
pub mod verify_parity;
pub mod zip_parallel;
pub mod zstd_patch;

pub use archive::{
    assemble_and_stamp_archive, assemble_and_stamp_archive_from_products,
    commit_staged_archive_to_target, prepare_archive_out_dir,
    validate_xcloom_archive_for_overwrite, verify_bundle_local_debug_dylib_loads,
    write_xcloom_archive_sentinel, AssembleArchiveOptions, AssembleResult, XcloomArchiveSentinel,
    XCLOOM_ARCHIVE_SENTINEL,
};
pub use archive_parity::{
    baseline_from_self_diff_mismatches, compare_assets_car, compare_assets_car_bytes,
    compare_post_strip_symbolication, compute_archive_self_diff_baseline, parse_atos_inline_output,
    symbol_frames_match, ArchiveSelfDiffBaseline, AssetsCarParityReport, BinarySymbolicationCheck,
    SymbolProbeResult, SymbolicationFrame, SymbolicationParityOptions, SymbolicationParityReport,
    MAX_ASSETS_CAR_COMPARE_BYTES,
};
pub use bundle_invariants::{
    check_bundle_invariants, evaluate_bundle_invariants, BundleInvariantViolation,
    BundleInvariantsReport, BundleKind, BundleTreeSnapshot, InspectedBundle,
};
pub use bundle_spm::{
    assemble_and_sign_spm_app, assemble_and_sign_spm_app_with_sdk, BundleSpmOptions,
};
pub use diff_oracle::{
    diff_ipas, diff_xcarchives, ArchiveDiffMismatch, ArchiveDiffOptions, ArchiveDiffReport,
    NormalizedDifference, NORMALIZATION_RULES,
};
pub use generation_store::{
    build_golden_vector_suite, golden_vector_suite_json, plan_cold_launch, plan_gc,
    plan_mark_healthy, plan_replay_truncate, ColdLaunchDecision, ColdLaunchInput,
    ColdLaunchOutcome, GcPlan, GcQuota, GenerationManifest, GenerationPatchLink,
    GenerationStoreError, GoldenStoreConstants, GoldenVectorSuite, HeadLoadState, HeadState,
    ManifestInventoryEntry, ReplayTruncateDecision, ReplayTruncateInput, ReplayTruncateOutcome,
    RollbackStage, StoreInventory, DEFAULT_MAX_CRASHES_BEFORE_ROLLBACK,
    DEFAULT_MAX_RETAINED_GENERATIONS, DEFAULT_MAX_STORE_BYTES, GENERATION_STORE_SCHEMA_VERSION,
    GEN_ZERO, MAX_PATCH_SHAS_PER_GENERATION,
};
pub use ipa::{
    finish_ipa_pack, has_local_codesign_identity, pack_ipa_from_archive, plan_ipa_signing,
    resolve_local_codesign_identity, resolve_local_codesign_identity_for_profile,
    select_exact_codesign_identity_sha1, IpaSigningPlan, PackIpaOptions, PackMethod,
    PackedIpaResult, PreparedIpaPack,
};
pub use live_preview::{
    render_live_preview_banner, ChangedFileEntry, ChangedFilesBatch, FileChangeKind,
    FsNotifyLiveWatcher, LivePreviewConfig, LivePreviewSession, LivePreviewStats,
    LiveReloadBackend, SourceTreeWatcher, DEFAULT_LIVE_DEBOUNCE_MS, DEFAULT_LIVE_IGNORED_DIRS,
    DEFAULT_LIVE_WATCH_EXTENSIONS, DEFAULT_MAX_CONSECUTIVE_FAILURES,
};
pub use ota::{
    apply_shared_data_entitlements_policy, check_device_installability, entitlement_violations,
    escape_html, generate_ota_manifest_plist, itms_services_url_problem, ota_router,
    parse_http_byte_range, percent_encode_url_param, prepare_side_by_side_app,
    render_ota_install_page_html, signing_leaf_certificate, third_party_url_scheme_owner,
    BundleInstallCheck, EntitlementsPolicy, InstallabilityReport, OtaArtifact, OtaServeState,
    RangeUnsatisfiable, SideBySideOptions, SideBySideReport, SHARED_DATA_ENTITLEMENT_KEYS,
};
pub use preflight::{
    audit_app_privacy_manifests, collect_appstore_252_issues,
    collect_appstore_252_issues_with_limits, enforce_appstore_252_hard_gate,
    enforce_appstore_preflight, enforce_appstore_upload_gates, enforce_archive_dsyms_252_hard_gate,
    format_preflight_human, parse_preflight_method, preflight_artifact,
    preflight_artifact_with_options, run_preflight_cmd, scan_macho_bytes_required_reason_apis,
    scan_macho_coverage_instrumentation_symbols, scan_macho_file_required_reason_apis,
    unpack_ipa_streaming_for_preflight, PreflightInputError, PreflightIssue, PreflightOptions,
    PreflightReport, PrivacyApiCategory, MAX_252_WALK_DEPTH, MAX_252_WALK_VISITED,
    MAX_DEFLATE_EXPANSION_RATIO, MAX_PREFLIGHT_IPA_ENTRIES, MAX_PREFLIGHT_SINGLE_ENTRY_BYTES,
    MAX_PREFLIGHT_TOTAL_EXTRACTED_BYTES, PREFLIGHT_SCOPE_NOTE, SCOPE_252,
};
pub use resource_patch::{
    build_resource_patch_dir, build_resource_patch_golden_suite, classify_resource_change,
    classify_resource_changes, compile_subset_with_xcloom_car, read_and_verify_resource_patch_dir,
    resolve_asset_compiled_name, resource_patch_golden_suite_json, stage_minimal_xcassets_subset,
    validate_baseline_code_uuid, validate_compiled_asset_name, validate_localized_key,
    xcstrings_edit_touches_source_language, xcstrings_extract_locales, BlockingResourceChange,
    GoldenAllowlistCase, GoldenResourceManifestCase, GoldenResourcePatchConstants,
    HotResourceTarget, LocalizedPatchScope, LocalizedTableFormat, NonHotReloadableReason,
    ResourceBatchDecision, ResourceChangeInput, ResourceEntryKind, ResourceHotDecision,
    ResourcePatchAssetChange, ResourcePatchBuildOutput, ResourcePatchBuildRequest,
    ResourcePatchEntry, ResourcePatchError, ResourcePatchErrorKind, ResourcePatchGoldenSuite,
    ResourcePatchLprojChange, ResourcePatchManifest, ResourcePatchXcStringsChange,
    ResourceRoutingKey, ResourceTombstone, StagedAssetSet, GOLDEN_BASELINE_CODE_UUID,
    MAX_LOCALIZED_KEY_BYTES, MAX_RESOURCE_PATCH_ENTRIES, MAX_RESOURCE_PATCH_FILES,
    MAX_RESOURCE_PATCH_FILE_BYTES, MAX_RESOURCE_PATCH_MANIFEST_BYTES,
    MAX_RESOURCE_PATCH_TOMBSTONES, RESOURCE_PATCH_SCHEMA_VERSION,
};
pub use unzip::{unpack_ipa_confined, unpack_ipa_confined_with_limits};
pub use zip_parallel::{
    pack_directory_to_ipa_zip, pack_directory_to_ipa_zip_with_options, PackZipOptions,
    PackedZipInfo,
};
