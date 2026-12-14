//! App Store Connect REST API client, JWT signing, chunked build upload, TestFlight release
//! automation, and local multi-team provisioning asset store.
//!
//! Owns: ES256 ASC JWT credentials, resumable chunked IPA upload, TestFlight processing/groups,
//! certificate/profile provisioning, and macOS Keychain identity import.
//! Does not own: Mach-O or bundle code signing (`xcloom-sign`) or `.ipa` assembly (`xcloom-pack`).
//! Depends on: `xcloom-core`, `xcloom-sign`.

mod chunk;
#[cfg(test)]
mod contract;
mod credentials;
mod error;
pub mod keychain;
pub mod provision;
mod redact;
#[cfg(test)]
mod regression_tests;
pub mod testflight;
mod upload;

pub use chunk::{ASC_BUILD_UPLOAD_PLATFORMS, BUILD_UPLOAD_ASSET_TYPE};
pub use credentials::{decode_inline_asc_private_key_pem, AscCredentials, DEFAULT_ASC_BASE_URL};
pub use error::{
    attach_asc_write_calls, bump_patch_marketing_version, extract_asc_write_calls,
    format_closed_train_hint, is_closed_train_error, is_transient_asc_error, AscApiError,
    AscApiErrorItem, AscWriteTrackedError,
};
pub use keychain::{
    check_unimported_keychain_identity_error, check_unimported_keychain_identity_error_for,
    import_keychain_identity, list_keychain_signing_identities,
    select_unimported_keychain_identity_error_for, IdentityChannel, IdentityScope,
    KeychainDiscoveryOptions, KeychainDiscoveryReport, KeychainExportError, KeychainHintTarget,
    KeychainIdentitySummary, KeychainImportOptions, KeychainImportResult,
    ERR_CODE_AMBIGUOUS_IDENTITY, ERR_CODE_AUTH_FAILED, ERR_CODE_DISTRIBUTION_OPT_IN,
    ERR_CODE_IDENTITY_NOT_FOUND, ERR_CODE_IGNORE_OWNERSHIP_VOLUME,
    ERR_CODE_INTERACTION_NOT_ALLOWED, ERR_CODE_KEYCHAIN_UNIMPORTED, ERR_CODE_KEY_NON_EXTRACTABLE,
    ERR_CODE_TTY_REQUIRED, ERR_CODE_UNSUPPORTED_PLATFORM, ERR_CODE_WWDR_CHAIN_MISSING,
};
pub use provision::{
    check_volume_ownership_enforced, compute_dev_manual_checklist, compute_signing_identity_digest,
    default_provisioning_cache_dir, ensure_signing_assets_blocking,
    ensure_signing_assets_with_options_and_log_blocking,
    ensure_signing_assets_with_options_blocking, format_device_quota_warning, generate_p256_csr,
    generate_rsa2048_csr, infer_asc_capabilities_from_entitlements, is_asc_cert_expired,
    is_signing_manifest_corrupt, legacy_flat_store_pending, list_cached_team_ids,
    load_team_manifest, match_cached_cert_for_explicit_profile,
    match_cached_cert_for_explicit_profile_readonly, migrate_legacy_flat_store,
    profile_matches_cert_and_bundle, provisioning_cache_has_entries,
    provisioning_cache_has_usable_cert_readonly, read_team_manifest, resolve_local_signing_bundle,
    resolve_local_signing_bundle_readonly, resolve_local_signing_bundle_simple,
    resolve_provisioning_cache_dir, resolve_provisioning_cache_dir_with, save_team_manifest_locked,
    scan_cached_team_ids, set_macos_backup_exclude_xattr, spki_sha256_of_cert_der,
    spki_sha256_of_private_key, try_load_cached_signing_assets,
    try_load_cached_signing_assets_for_team, try_load_cached_signing_assets_with_options,
    write_secret_file_0600, AmbiguousTeamError, AscBundleId, AscCertificate, AscCertificateType,
    AscDevice, AscProfile, AscProfileType, CachedCertEntry, CachedProfileEntry, CertSource,
    DevProvisionDiscoverySummary, DevProvisionTargetSummary, ExplicitProfileStoreLookup,
    LocalSigningResolveRequest, ManualChecklistItem, MigrationReport, PlannedChange, ProvisionLock,
    ProvisionOptions, ProvisionPlan, ProvisionRequest, ProvisionedAssets, ResolvedProfileMatch,
    ResolvedSigningBundle, SigningManifestCorruptError, TeamManifestRead, TeamProvisionManifest,
    EXPIRY_REFRESH_MARGIN_SECS, PROVISION_MANIFEST_SCHEMA_VERSION,
};
pub use testflight::{
    BetaGroupInfo, PostUploadSummary, ProcessedBuild, RepackedTestFlightIpa,
    TestFlightReleaseOptions, TestFlightUploadInput, TestFlightUploadOutcome, WaitForBuildOptions,
};
pub use upload::{
    AscSleeper, AscUploadClient, PreparedBuildUpload, RetryPolicy, UploadHeader, UploadOperation,
    UploadReceipt,
};

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
