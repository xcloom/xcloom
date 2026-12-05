//! 15-second black-box flight recorder, SQLite read-set slicer, zero-knowledge `XCLR`
//! repro capsule format, C FFI scrubber, and deterministic Darwin replay host.

pub mod capsule;
pub mod ffi;
pub mod replay_host;
pub mod scrubber;
pub mod sqlite_slicer;

pub use capsule::{
    seal_capsule, seal_capsule_envelope, serialize_scrubbed_envelope_plaintext,
    serialize_scrubbed_plaintext, unseal_capsule, unseal_capsule_envelope, BreadcrumbRingBuffer,
    ExchangeBody, HttpTraceRingBuffer, NetworkExchange, ReproCapsuleEnvelope, ReproCapsulePayload,
    ReproFlightRecorder, SseFrame, UiBreadcrumb, VirtualClockSpec, WsFrame,
    DEFAULT_BREADCRUMB_MAX_EVENTS, DEFAULT_BREADCRUMB_WINDOW_MS, DEFAULT_HTTP_TRACE_MAX_BODY_BYTES,
    DEFAULT_HTTP_TRACE_MAX_EXCHANGES, DEFAULT_HTTP_TRACE_WINDOW_MS, XCLR_MAGIC, XCLR_VERSION,
};
pub use ffi::{xcloom_repro_free_buf, xcloom_repro_scrub_json_utf8, XCLOOM_REPRO_FFI_C_HEADER};
pub use replay_host::{
    clone_or_copy_entry, compile_repro_shim_dylib, compile_repro_shim_dylib_for_platform,
    compile_sqlite_trace_dylib_for_platform, derive_api_rewrite_hosts,
    locale_launch_args_for_clock, materialize_repro_sandbox, merge_api_rewrite_hosts,
    write_sandbox_file_nofollow, MaterializedSandbox, ObservedRequest, ReplayServer,
    REPRO_MISS_HEADER, REPRO_SHIM_APPLE_FRAMEWORKS, REPRO_SHIM_APPLE_LIBRARIES,
    REPRO_SHIM_APPLE_LINK_ARGS, REPRO_SHIM_PROBE_HEADER, XCLOOM_REPRO_SHIM_C,
};
pub use scrubber::{
    is_keychain_shadow_token, is_numeric_secret_key, is_redacted_token, is_sensitive_header,
    is_sensitive_json_key, is_sensitive_query_param, keychain_shadow_token, redacted_token,
    scrub_body_bytes, scrub_header_value, scrub_headers, scrub_json_str_if_valid, scrub_json_value,
    scrub_metadata_map, scrub_path_and_query, scrub_secret_values_in_str, KeychainShadowEntry,
    KeychainShadowManifest, RawKeychainItem, ScrubContext, KEYCHAIN_SHADOW_PREFIX, REDACTED_PREFIX,
};
pub use sqlite_slicer::{
    capture_sqlite_wal_page_header_snapshot, read_set_from_vfs_trace_json, slice_sqlite_database,
    slice_sqlite_to_bytes, verify_sliced_sqlite_bytes, verify_sliced_sqlite_file,
    SqliteBtreePageHeader, SqliteDbHeaderSummary, SqliteReadSet, SqliteSliceReport,
    SqliteVfsTraceDatabase, SqliteVfsTraceReport, SqliteWalFrameHeader, SqliteWalHeaderSummary,
    SqliteWalPageHeaderSnapshot, SqliteWalSnapshotRingBuffer, DEFAULT_SQLITE_MAX_PAGE_HEADERS,
    DEFAULT_SQLITE_MAX_WAL_FRAMES, DEFAULT_SQLITE_WAL_MAX_SNAPSHOTS,
    DEFAULT_SQLITE_WAL_SNAPSHOT_WINDOW_MS, XCLOOM_SQLITE_SLICE_APP_ID,
    XCLOOM_SQLITE_SLICE_META_TABLE, XCLOOM_SQLITE_TRACE_C, XCLOOM_SQLITE_VFS_TRACE_FORMAT_V1,
};
