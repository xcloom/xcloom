pub mod archive;
pub mod diff_oracle;
pub mod ipa;
pub mod live_preview;
pub mod ota;
pub mod preflight;
pub mod zip_parallel;

pub use archive::{
    assemble_and_stamp_archive, assemble_and_stamp_archive_from_products,
    commit_staged_archive_to_target, prepare_archive_out_dir,
    validate_xcloom_archive_for_overwrite, verify_bundle_local_debug_dylib_loads,
    write_xcloom_archive_sentinel, AssembleArchiveOptions, AssembleResult, XcloomArchiveSentinel,
    XCLOOM_ARCHIVE_SENTINEL,
};
pub use diff_oracle::{
    diff_ipas, diff_xcarchives, unpack_ipa_confined, unpack_ipa_confined_with_limits,
    ArchiveDiffMismatch, ArchiveDiffOptions, ArchiveDiffReport, NormalizedDifference,
    NORMALIZATION_RULES,
};
pub use ipa::{
    has_local_codesign_identity, pack_ipa_from_archive, pack_ipa_from_archive_with_asc,
    resolve_local_codesign_identity, resolve_local_codesign_identity_for_profile,
    select_exact_codesign_identity_sha1, PackIpaOptions, PackMethod, PackedIpaResult,
};
pub use live_preview::{
    render_live_preview_banner, render_live_receipt_ndjson, render_live_status_line,
    ChangedFileEntry, ChangedFilesBatch, FileChangeKind, FsNotifyLiveWatcher, LivePreviewConfig,
    LivePreviewSession, LivePreviewStats, LiveReloadBackend, LiveReloadError, LiveReloadErrorPhase,
    LiveReloadReceipt, LiveReloadStepOutcome, LiveReloadStepSuccess, SourceTreeWatcher,
    DEFAULT_LIVE_DEBOUNCE_MS, DEFAULT_LIVE_IGNORED_DIRS, DEFAULT_LIVE_WATCH_EXTENSIONS,
    DEFAULT_MAX_CONSECUTIVE_FAILURES,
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
pub use zip_parallel::{
    pack_directory_to_ipa_zip, pack_directory_to_ipa_zip_with_options, PackZipOptions,
    PackedZipInfo,
};
