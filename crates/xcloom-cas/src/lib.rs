//! Content-addressed storage for build outputs, action cache entries, and CAS bundles.
//!
//! Owns local disk CAS layout, digest-addressed blobs, action metadata, and optional
//! remote CAS transport helpers.
//! Does not own compiler scheduling or Xcode project parsing.
//! Depends on `xcloom-core`.

pub mod app_tree;
pub mod codec;
pub mod direct_batch;
mod direct_http_status;
pub mod direct_presign;
pub mod direct_remote;
pub mod http_server;
pub mod proto;
pub mod s3;
pub mod server;
pub mod spm_pins;
pub mod spm_scope;
pub mod store;

pub use direct_batch::{
    decode_direct_cas_batch, decode_direct_cas_batch_with_limits, encode_direct_cas_batch,
    DirectCasBatchItem, DirectCasBatchPutResponse, DIRECT_CAS_BATCH_CONTENT_TYPE,
    DIRECT_CAS_BATCH_ITEM_MAX_BYTES, DIRECT_CAS_BATCH_MAGIC, DIRECT_CAS_BATCH_MAX_ITEMS,
    DIRECT_CAS_BATCH_TARGET_BYTES, MAX_DIRECT_BATCH_DECOMPRESSED_BYTES,
    MAX_DIRECT_BATCH_FETCH_RESPONSE_BYTES, MAX_DIRECT_BATCH_ITEMS, MAX_S3_MANIFEST_MERGE_ATTEMPTS,
};

pub use direct_presign::{
    base_url_allows_http_loopback, download_presigned_blob_verified, upload_presigned_blob,
    validate_presigned_cas_url, DirectCasCommitBatchRequest, DirectCasCommitBatchResponse,
    DirectCasCommitEntry, DirectCasManifestWireResponse, DirectCasMissingWireResponse,
    DirectCasPresignBatchRequest, DirectCasPresignBatchResponse, DirectCasPresignOp,
    DirectCasPresignRequestItem, DirectCasPresignedUrl,
};
pub use direct_remote::{
    compute_direct_cas_scope_key, compute_project_scope_fingerprint, direct_cas_bucket_rel_dir,
    find_package_resolved_fingerprint, is_syncable_direct_cas_bucket, is_valid_direct_cas_bucket,
    is_valid_direct_cas_key, is_valid_direct_cas_scope_key, pack_direct_cas_entry,
    scan_local_direct_cas, unpack_direct_cas_entry, validate_confined_symlink,
    verify_direct_cas_blob_envelope, DirectCasBlobPutResponse, DirectCasLocalEntry,
    DirectCasManifest, DirectCasManifestEntry, DirectCasManifestPutResponse,
    DirectCasMissingRequest, DirectCasMissingResponse, DirectCasPushHandle, DirectCasPushRequest,
    DirectCasRef, DirectCasSyncStats, DirectRemoteCasClient, DirectRemoteCasConfig,
    DEFAULT_DIRECT_CAS_CONCURRENCY, DEFAULT_DIRECT_CAS_ZSTD_LEVEL, DIRECT_CAS_BLOB_CONTENT_TYPE,
    DIRECT_CAS_BLOB_SHA256_HEADER, GLOBAL_PREF_BUCKETS, MAX_DIRECT_CAS_BLOB_WIRE_BYTES,
    MAX_DIRECT_CAS_MANIFEST_ENTRIES, MAX_DIRECT_CAS_MISSING_BATCH, SPM_SCOPE_BUCKETS,
    SYNCABLE_DIRECT_CAS_BUCKETS,
};
pub use http_server::{
    build_direct_cas_router, is_valid_direct_cas_namespace, start_direct_cas_http_server,
    CasAuthToken, DirectCasHttpMetrics, DirectCasHttpServerConfig, DirectCasHttpServerHandle,
    DirectCasLatencySnapshots, DirectCasMetricsSnapshot, LatencyHistogramSnapshot, S3FifoIndex,
    S3FifoPutResult, S3FifoStats, DEFAULT_DIRECT_CAS_NAMESPACE, DIRECT_CAS_MANIFEST_MERGE_HEADER,
    DIRECT_CAS_NAMESPACE_HEADER,
};
#[cfg(any(test, feature = "test-support"))]
pub use spm_pins::expected_bare_repo_pins_loopback_test;
pub use spm_pins::{
    canonicalize_location_for_pins_digest, compute_normalized_pins_digest,
    compute_package_resolved_pins_digest, expected_bare_repo_pins, expected_bare_repo_revisions,
    host_matches_pattern, is_safe_git_ref_component, is_strict_git_sha40,
    is_valid_bare_repo_dir_name, is_valid_pin_identity, is_valid_pins_digest,
    parse_preresolve_git_allowlist, select_package_resolved_manifest_path,
    validate_package_resolved, validate_preresolve_git_host_pattern, ExpectedBareRepoPin,
    PinValidationPolicy, SpmPinsEligibility, SpmPinsSkipReason, StrictSpmPin,
    ValidatedPackageResolved, DEFAULT_PRERESOLVE_GIT_HOSTS, MAX_PACKAGE_RESOLVED_BYTES,
    MAX_PIN_LOCATION_BYTES, MAX_PRERESOLVE_PINS, SPM_V2_OBJECT_PREFIX,
};
pub use spm_scope::{
    canonical_package_resolved_fingerprint, compute_direct_cas_scope_plan,
    compute_spm_flags_fingerprint, compute_spm_pin_scope_key, compute_spm_pin_scope_key_with_flags,
    discover_package_resolved_files, discover_package_resolved_pins, normalize_spm_location,
    parse_package_resolved_pins, DirectCasScopePlan, ResolvedSpmPin, SpmAttributionContext,
    SpmEntryAttributor, SpmPinScope,
};

pub use s3::{
    parse_s3_or_r2_uri, resolve_s3_config_from_uri, resolve_s3_config_from_uri_with_env,
    sha256_hex_to_base64, PresignedPut, S3ConditionalPut, S3Config, S3ObjectHead, S3Timeouts,
};
pub use server::{start_unix_cas_server, xcode_build_env_for_socket, CasServerHandle};
pub use store::{
    gc_l1, gc_l1_at, normalize_kv_namespace, try_gc_l1_at, CasClock, CasGcStats, CasMetrics,
    CasMetricsSnapshot, CasStoreOptions, HybridCasStore, L1_GC_LOCK_FILENAME,
};
