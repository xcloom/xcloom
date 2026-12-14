//! Distributed Remote L2 CAS protocol, deterministic Zstd tar archive codec,
//! scope-key derivation, and parallel HTTP client for the Native Direct Build Engine.
//!
//! Layout of local direct CAS (`<cache_dir>/direct-cas/`):
//! - Directory buckets (`actool`, `ibtool`, `metal`, `xcstrings`, `momc`, `dsym`,
//!   `swift-inc`, `swift-wmo`, `spm-mod`, `link`, `spm-plugin-out`, `signed-appex`,
//!   `plugin-shim`, `spm-plugin-tools`, `host-macros`): `<bucket>/<64-hex>/...`
//! - File buckets (`clang`, `spm-dump`): `<bucket>/<64-hex>.<ext>`
//!
//! Each entry is packed into a deterministic POSIX USTAR/PAX tar wrapped in an `XDC1`
//! header and Zstd-compressed inside a SHA-256-verified `VXB1` frame (`xcloom-core::batch_codec`).

use crate::s3::{S3Client, S3Config};
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use futures_util::stream::{self, StreamExt};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime};
use xcloom_core::batch_codec::{decode_blob_batch, encode_blob_batch};
use xcloom_core::cas_entry;

mod backend;
mod client;
mod envelope;
mod local_scan;
mod scope_key;
mod tar_codec;

use backend::{parse_file_remote_cas_root, parse_s3_or_r2_uri, resolve_s3_config_from_env};
pub(crate) use backend::{s3_join_key, write_atomic_file_bytes, DirectRemoteCasBackend};
pub use client::{DirectCasPushHandle, DirectCasPushRequest, DirectRemoteCasClient};
pub(crate) use envelope::verify_unpacked_symlinks_confined;
pub use envelope::{
    pack_direct_cas_entry, unpack_direct_cas_entry, verify_direct_cas_blob_envelope,
};
pub use local_scan::{scan_local_direct_cas, scan_local_direct_cas_with_used, DirectCasLocalEntry};
pub use scope_key::{
    compute_direct_cas_scope_key, compute_project_scope_fingerprint,
    find_package_resolved_fingerprint,
};
pub use tar_codec::validate_confined_symlink;
pub(crate) use tar_codec::validate_tar_rel_path;
use tar_codec::{
    collect_dir_tar_items, decode_deterministic_tar, encode_deterministic_tar, is_file_executable,
    set_file_mode, DirectEntryKind, TarItem, TarItemData,
};

pub const DIRECT_CAS_ENVELOPE_MAGIC: &[u8; 4] = b"XDC1";
pub const DIRECT_CAS_BLOB_CONTENT_TYPE: &str = "application/x-xcloom-direct-cas-zst";
pub const DIRECT_CAS_BLOB_SHA256_HEADER: &str = "x-xcloom-blob-sha256";
pub const DIRECT_CAS_BUILD_ID_HEADER: &str = "x-xcloom-build-id";
pub const DIRECT_CAS_LEASE_HEADER: &str = "x-xcloom-lease";
pub const DIRECT_CAS_WORKER_ID_HEADER: &str = "x-xcloom-worker-id";
pub const DIRECT_CAS_REPO_HEADER: &str = "x-xcloom-repo";
pub const DEFAULT_DIRECT_CAS_CONCURRENCY: usize = 16;
pub const DEFAULT_DIRECT_CAS_S3_MAX_RETRIES: usize = 3;
pub const DEFAULT_DIRECT_CAS_ZSTD_LEVEL: i32 = 3;
pub const MAX_DIRECT_CAS_MISSING_BATCH: usize = 50_000;
pub const MAX_DIRECT_CAS_MANIFEST_ENTRIES: usize = 50_000;
pub const MAX_DIRECT_CAS_ARCHIVE_ENTRIES: usize = 50_000;
pub const MAX_DIRECT_CAS_ARCHIVE_UNPACKED_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_DIRECT_CAS_BLOB_WIRE_BYTES: usize = 512 * 1024 * 1024;

/// Allowlist of content-addressed, cross-machine relocatable buckets under `direct-cas/`.
/// Excludes machine-local caches (`module-cache`, `host-module-cache`, `toolchain-meta`,
/// `pbx-plan-v1`, `inc-mm`, `inc-deps`, `swift-inc-local`, `stat-hash-v1.bin`).
pub const SYNCABLE_DIRECT_CAS_BUCKETS: &[&str] = &[
    "actool",
    "appintents",
    "clang",
    "coremlc",
    "dsym",
    "host-macros",
    "ibtool",
    "ibtool-link",
    "intentbuilderc",
    "link",
    "lipo",
    "mapc",
    "metal",
    "momc",
    "momc-gen",
    "perfile-c-manifests",
    "perfile-c-objs",
    "perfile-swift-env-seen",
    "perfile-swift-ext-deps",
    "perfile-swift-headers",
    "perfile-swift-iface",
    "perfile-swift-manifests",
    "perfile-swift-objs",
    "perfile-swift-snapshots",
    "plugin-shim",
    "scntool",
    "signed-appex",
    "spm-dump",
    "spm-mod",
    "spm-plugin-out",
    "spm-plugin-tools",
    "swift-2pass",
    "swift-wmo",
    "xcstrings",
];

/// Map a flat wire direct-CAS bucket name to its on-disk relative directory under `direct-cas/`.
///
/// Nested relocatable caches (`perfile-swift/*`, `perfile-c/*`) use flat hyphenated wire bucket
/// names so URL path routing (`/v1/direct-cas/blob/:bucket/:key`) remains strictly single-segment.
pub use crate::direct_http_status::{DirectCasHttpStatus, DirectCasIntegrity};

pub fn direct_cas_bucket_rel_dir(bucket: &str) -> &str {
    match bucket {
        "perfile-c-manifests" => "perfile-c/manifests",
        "perfile-c-objs" => "perfile-c/objs",
        "perfile-swift-env-seen" => "perfile-swift/env-seen",
        "perfile-swift-ext-deps" => "perfile-swift/ext-deps",
        "perfile-swift-headers" => "perfile-swift/headers",
        "perfile-swift-iface" => "perfile-swift/iface",
        "perfile-swift-manifests" => "perfile-swift/manifests",
        "perfile-swift-objs" => "perfile-swift/objs",
        "perfile-swift-snapshots" => "perfile-swift/snapshots",
        other => other,
    }
}

/// Buckets shared under the `Package.resolved` dependency scope.
pub const SPM_SCOPE_BUCKETS: &[&str] = &[
    "clang",
    "host-macros",
    "plugin-shim",
    "spm-dump",
    "spm-mod",
    "spm-plugin-out",
    "spm-plugin-tools",
];

/// Buckets where `direct_macos` looks up `global_cache_dir.unwrap_or(cache_dir)` directly.
pub const GLOBAL_PREF_BUCKETS: &[&str] = &[
    "dsym",
    "host-macros",
    "lipo",
    "plugin-shim",
    "signed-appex",
    "spm-plugin-out",
    "spm-plugin-tools",
];

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Validate a direct-CAS bucket name: `[a-z0-9_-]{1,32}`.
pub fn is_valid_direct_cas_bucket(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    b.iter()
        .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Validate a direct-CAS key:
/// - Standard hex key: `[a-f0-9]{16,64}` with optional `.<[a-z0-9]{1,16}>` (e.g. `clang/<sha256>.o`,
///   `spm-dump/<sha256>.json`),
/// - Full-precision per-file Swift CAS key: `fp-[a-f0-9]{48}` with optional `.<[a-z0-9]{1,16}>`
///   (e.g. `fp-<48hex>.o`, `fp-<48hex>.swiftconstvalues`), or
/// - Composite per-file CAS key: `(?:t[12]-)?[a-f0-9]{16,64}(?:-[a-f0-9]{16,32}){1,2}` with optional
///   `.<[a-z0-9]{1,16}>` (e.g. `t1-<sha256>-<32hex>.o`, `t2-<sha256>-<24hex>-<24hex>.swiftconstvalues`).
///
/// Rejects path traversal, separators, uppercase, and multiple dots.
pub fn is_valid_direct_cas_key(s: &str) -> bool {
    if s.is_empty() || s.len() > 140 {
        return false;
    }
    let (stem, ext_opt) = match s.split_once('.') {
        Some((st, ex)) => (st, Some(ex)),
        None => (s, None),
    };
    if let Some(ext) = ext_opt {
        let eb = ext.as_bytes();
        if eb.is_empty() || eb.len() > 16 {
            return false;
        }
        if !eb.iter().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9')) {
            return false;
        }
    }
    let is_hex = |part: &str, min_len: usize, max_len: usize| -> bool {
        let b = part.as_bytes();
        b.len() >= min_len
            && b.len() <= max_len
            && b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    };
    if is_hex(stem, 16, 64) {
        return true;
    }
    if let Some(fp_hex) = stem.strip_prefix("fp-") {
        return is_hex(fp_hex, 48, 48);
    }
    let rest = stem
        .strip_prefix("t1-")
        .or_else(|| stem.strip_prefix("t2-"))
        .unwrap_or(stem);
    let mut parts = rest.split('-');
    let Some(first) = parts.next() else {
        return false;
    };
    if !is_hex(first, 16, 64) {
        return false;
    }
    let tail: Vec<&str> = parts.collect();
    if tail.is_empty() || tail.len() > 2 {
        return false;
    }
    tail.iter().all(|p| is_hex(p, 16, 32))
}

/// Validate a direct-CAS manifest scope key: strictly 64 lowercase hex characters (SHA-256).
pub fn is_valid_direct_cas_scope_key(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// True if `bucket` is one of the relocatable, content-addressed direct-CAS buckets.
pub fn is_syncable_direct_cas_bucket(bucket: &str) -> bool {
    SYNCABLE_DIRECT_CAS_BUCKETS.contains(&bucket)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DirectCasRef {
    pub bucket: String,
    pub key: String,
}

/// Request payload for `POST /v1/direct-cas/missing`. Accepts either a bare JSON array
/// `[{"bucket": ..., "key": ...}]` or `{"entries": [...]}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DirectCasMissingRequest {
    List(Vec<DirectCasRef>),
    Wrapped { entries: Vec<DirectCasRef> },
}

impl DirectCasMissingRequest {
    pub fn into_entries(self) -> Vec<DirectCasRef> {
        match self {
            Self::List(v) => v,
            Self::Wrapped { entries } => entries,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectCasMissingResponse {
    pub missing: Vec<DirectCasRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectCasManifestEntry {
    pub bucket: String,
    pub key: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_sha256: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectCasManifest {
    #[serde(default)]
    pub scope_key: String,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub entries: Vec<DirectCasManifestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCasBlobPutResponse {
    pub ok: bool,
    pub bucket: String,
    pub key: String,
    pub size_bytes: u64,
    pub blob_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCasManifestPutResponse {
    pub ok: bool,
    pub scope_key: String,
    pub entry_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectCasSyncStats {
    pub remote_cas_pulled: usize,
    pub remote_cas_pull_ms: u64,
    pub remote_cas_pushed: usize,
    pub remote_cas_push_ms: u64,
    pub manifest_entries: usize,
    pub skipped_local: usize,
    #[serde(default)]
    pub spm_pin_manifests_published: usize,
    #[serde(default)]
    pub spm_pin_entries_published: usize,
    #[serde(default)]
    pub background_push_timed_out: bool,
    #[serde(default)]
    pub manifest_not_modified_hits: usize,
    #[serde(default)]
    pub presigned_pulled: usize,
    #[serde(default)]
    pub presigned_pushed: usize,
    /// Push phases: the `/missing` round trip, packing plus upload plus commit, and manifest
    /// publication (each `0` when the push did not reach it).
    #[serde(default)]
    pub push_missing_ms: u64,
    #[serde(default)]
    pub push_upload_ms: u64,
    #[serde(default)]
    pub push_manifest_ms: u64,
}

#[derive(Debug, Clone)]
pub struct DirectRemoteCasConfig {
    pub base_url: String,
    pub bearer_token: Option<String>,
    /// Optional logical tenant/namespace sent via `X-XCLoom-Namespace` on HTTP backends and used
    /// as an isolated storage prefix on S3/R2 and `file://` backends.
    pub namespace: Option<String>,
    /// Optional active remote build ID sent via `X-XCLoom-Build-Id` on HTTP backends so
    /// multi-tenant control planes isolate worker Direct-CAS access to the owning build's tenant.
    pub build_id: Option<String>,
    /// Optional per-job worker lease token sent via `X-XCLoom-Lease` on HTTP backends.
    pub lease_token: Option<String>,
    /// Optional worker identifier sent via `X-XCLoom-Worker-Id` on HTTP backends.
    pub worker_id: Option<String>,
    /// Optional repository id sent via `X-XCLoom-Repo` on HTTP backends so the server can
    /// attribute local and CLI uploads to a repository.
    pub repo: Option<String>,
    pub read_only: bool,
    pub concurrency: usize,
    pub zstd_level: i32,
    /// Optional bounded flush deadline in milliseconds when uploading asynchronously after a build.
    pub background_push_flush_ms: Option<u64>,
}

impl Default for DirectRemoteCasConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            bearer_token: None,
            namespace: None,
            build_id: None,
            lease_token: None,
            worker_id: None,
            repo: None,
            read_only: false,
            concurrency: DEFAULT_DIRECT_CAS_CONCURRENCY,
            zstd_level: DEFAULT_DIRECT_CAS_ZSTD_LEVEL,
            background_push_flush_ms: None,
        }
    }
}

impl DirectRemoteCasConfig {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim().trim_end_matches('/').to_string(),
            ..Self::default()
        }
    }
}

#[cfg(test)]
#[path = "direct_remote_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "direct_remote_symlink_tests.rs"]
mod direct_remote_symlink_tests;

#[cfg(test)]
#[path = "direct_remote_repo_header_tests.rs"]
mod direct_remote_repo_header_tests;
