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
mod tests {
    use super::envelope::pack_direct_cas_entry_with_limit;
    use super::*;
    use proptest::prelude::*;
    use tempfile::TempDir;

    #[test]
    fn bucket_key_and_scope_validation_rejects_traversal() {
        assert!(is_valid_direct_cas_bucket("actool"));
        assert!(is_valid_direct_cas_bucket("swift-inc"));
        assert!(is_valid_direct_cas_bucket("spm_mod-1"));
        assert!(!is_valid_direct_cas_bucket(""));
        assert!(!is_valid_direct_cas_bucket("../etc"));
        assert!(!is_valid_direct_cas_bucket(".."));
        assert!(!is_valid_direct_cas_bucket("Actool"));
        assert!(!is_valid_direct_cas_bucket("a/b"));
        assert!(!is_valid_direct_cas_bucket(&"a".repeat(33)));

        let hex64 = "a".repeat(64);
        assert!(is_valid_direct_cas_key(&hex64));
        assert!(is_valid_direct_cas_key(&format!("{hex64}.o")));
        assert!(is_valid_direct_cas_key(&format!("{hex64}.json")));
        assert!(is_valid_direct_cas_key("0123456789abcdef"));
        assert!(!is_valid_direct_cas_key("short"));
        assert!(!is_valid_direct_cas_key("../0123456789abcdef"));
        assert!(!is_valid_direct_cas_key(".."));
        assert!(!is_valid_direct_cas_key(".0123456789abcdef"));
        assert!(!is_valid_direct_cas_key("0123456789abcdef..o"));
        assert!(!is_valid_direct_cas_key("0123456789abcdef/sub"));
        assert!(!is_valid_direct_cas_key("0123456789ABCDEF"));

        assert!(is_valid_direct_cas_scope_key(&hex64));
        assert!(!is_valid_direct_cas_scope_key("0123456789abcdef"));
        assert!(!is_valid_direct_cas_scope_key("../escape"));
    }

    #[test]
    fn pack_and_unpack_preserves_exec_bits_and_internal_symlinks_deterministically() {
        let td = TempDir::new().unwrap();
        let entry_digest = hex::encode(Sha256::digest(b"direct-cas-link-entry-fixture"));
        let key = entry_digest.as_str();
        let src = td.path().join("src").join("link").join(key);
        fs::create_dir_all(src.join("Versions/A")).unwrap();
        fs::write(src.join("bin"), b"\xcf\xfa\xed\xfefake-macho").unwrap();
        set_file_mode(&src.join("bin"), true).unwrap();
        fs::write(src.join("Versions/A/lib.txt"), b"hello-direct-cas").unwrap();
        set_file_mode(&src.join("Versions/A/lib.txt"), false).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("A", src.join("Versions/Current")).unwrap();
        // Long path > 100 bytes exercises PAX extended header round-trip.
        let deep = src.join(format!(
            "deep/{}/{}",
            "segment_alpha_1234567890".repeat(3),
            "nested_file.swiftmodule"
        ));
        fs::create_dir_all(deep.parent().unwrap()).unwrap();
        fs::write(&deep, b"swiftmodule-payload").unwrap();

        let (wire1, sha1) = pack_direct_cas_entry("link", key, &src, 3).unwrap();
        let (wire2, sha2) = pack_direct_cas_entry("link", key, &src, 3).unwrap();
        assert_eq!(
            wire1, wire2,
            "packed direct-cas archive must be bit-for-bit deterministic"
        );
        assert_eq!(sha1, sha2);

        verify_direct_cas_blob_envelope("link", key, &wire1).unwrap();

        let dst_cas = td.path().join("dst-cas");
        let unpacked = unpack_direct_cas_entry("link", key, &wire1, Some(&sha1), &dst_cas).unwrap();
        assert!(unpacked.join("bin").is_file());
        assert!(is_file_executable(
            &fs::metadata(unpacked.join("bin")).unwrap()
        ));
        assert!(!is_file_executable(
            &fs::metadata(unpacked.join("Versions/A/lib.txt")).unwrap()
        ));
        #[cfg(unix)]
        {
            let link_tgt = fs::read_link(unpacked.join("Versions/Current")).unwrap();
            assert_eq!(link_tgt, Path::new("A"));
        }
        let deep_dst = unpacked.join(format!(
            "deep/{}/{}",
            "segment_alpha_1234567890".repeat(3),
            "nested_file.swiftmodule"
        ));
        assert_eq!(fs::read(deep_dst).unwrap(), b"swiftmodule-payload");
    }

    #[test]
    fn single_file_bucket_roundtrip_and_corruption_rejected_without_polluting_cas() {
        let td = TempDir::new().unwrap();
        let entry_digest = format!(
            "{}.o",
            hex::encode(Sha256::digest(b"direct-cas-clang-obj-fixture"))
        );
        let key = entry_digest.as_str();
        let src_file = td.path().join(key);
        fs::write(&src_file, b"compiled-object-bytes-1234567890").unwrap();

        let (wire, sha) = pack_direct_cas_entry("clang", key, &src_file, 1).unwrap();
        let dst_cas = td.path().join("cas-ok");
        let out = unpack_direct_cas_entry("clang", key, &wire, Some(&sha), &dst_cas).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"compiled-object-bytes-1234567890");

        // Corrupt 1 byte in wire payload -> MUST fail SHA-256 check and leave cas-bad empty!
        let mut corrupted = wire.clone();
        let mid = corrupted.len() / 2;
        corrupted[mid] ^= 0xFF;

        let bad_cas = td.path().join("cas-bad");
        let err_wire =
            unpack_direct_cas_entry("clang", key, &corrupted, Some(&sha), &bad_cas).unwrap_err();
        assert!(err_wire.to_string().contains("sha256"), "got: {err_wire:#}");
        assert!(!bad_cas.join("clang").join(key).exists());

        // Even without manifest expected wire sha, inner VXB1/Zstd verification MUST reject it!
        let err_inner =
            unpack_direct_cas_entry("clang", key, &corrupted, None, &bad_cas).unwrap_err();
        assert!(
            err_inner.to_string().contains("INTEGRITY"),
            "got: {err_inner:#}"
        );
        assert!(!bad_cas.join("clang").join(key).exists());

        // Envelope bucket/key substitution MUST be rejected!
        let other_key = "1111111111111111111111111111111111111111111111111111111111111111.o";
        let err_sub =
            unpack_direct_cas_entry("clang", other_key, &wire, None, &bad_cas).unwrap_err();
        assert!(
            err_sub.to_string().contains("does not match"),
            "got: {err_sub:#}"
        );
        assert!(!bad_cas.join("clang").join(other_key).exists());
    }

    #[test]
    fn escaping_symlinks_rejected_on_both_pack_and_unpack() {
        assert!(validate_confined_symlink("a/b/link", "../c").is_ok());
        assert!(validate_confined_symlink("a/b/link", "../../c").is_ok());
        assert!(validate_confined_symlink("a/b/link", "../../../etc/passwd").is_err());
        assert!(validate_confined_symlink("link", "/etc/passwd").is_err());

        #[cfg(unix)]
        {
            let td = TempDir::new().unwrap();
            let key = "2222222222222222222222222222222222222222222222222222222222222222";
            let bad_dir = td.path().join(key);
            fs::create_dir_all(&bad_dir).unwrap();
            std::os::unix::fs::symlink("../../outside", bad_dir.join("escape")).unwrap();
            assert!(pack_direct_cas_entry("actool", key, &bad_dir, 1).is_err());
        }
    }

    #[test]
    fn scope_fingerprint_is_identical_across_different_filesystem_paths() {
        let td_a = TempDir::new().unwrap();
        let td_b = TempDir::new().unwrap();
        let repo_a = td_a.path().join("node-alpha-checkout");
        let repo_b = td_b.path().join("totally-different-node-beta");
        fs::create_dir_all(&repo_a).unwrap();
        fs::create_dir_all(&repo_b).unwrap();

        let yml = "name: RemoteDemo\ntargets:\n  RemoteDemo:\n    settings:\n      base:\n        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.remotedemo\n";
        fs::write(repo_a.join("project.yml"), yml).unwrap();
        fs::write(repo_b.join("project.yml"), yml).unwrap();

        let fp_a = compute_project_scope_fingerprint(&repo_a, Some("RemoteDemo"));
        let fp_b = compute_project_scope_fingerprint(&repo_b, Some("RemoteDemo"));
        assert_eq!(fp_a, fp_b);

        let sk_a = compute_direct_cas_scope_key(
            "project",
            "16C5032a",
            "swift 6.2",
            "ios-simulator",
            "Debug",
            &fp_a,
        );
        let sk_b = compute_direct_cas_scope_key(
            "project",
            "16C5032a",
            "swift 6.2",
            "ios-simulator",
            "Debug",
            &fp_b,
        );
        assert_eq!(sk_a, sk_b);
        assert!(is_valid_direct_cas_scope_key(&sk_a));
    }

    #[test]
    fn syncable_buckets_include_wmo_mapc_lipo_and_exclude_local_swift_inc_buckets() {
        assert!(SYNCABLE_DIRECT_CAS_BUCKETS.contains(&"swift-wmo"));
        assert!(SYNCABLE_DIRECT_CAS_BUCKETS.contains(&"mapc"));
        assert!(SYNCABLE_DIRECT_CAS_BUCKETS.contains(&"lipo"));
        assert!(!SYNCABLE_DIRECT_CAS_BUCKETS.contains(&"swift-inc-local"));
        assert!(SYNCABLE_DIRECT_CAS_BUCKETS.contains(&"swift-2pass"));
        assert_eq!(
            direct_cas_bucket_rel_dir("perfile-swift-snapshots"),
            "perfile-swift/snapshots"
        );
        assert_eq!(
            direct_cas_bucket_rel_dir("perfile-swift-headers"),
            "perfile-swift/headers"
        );
        assert!(!SYNCABLE_DIRECT_CAS_BUCKETS.contains(&"swift-inc"));
    }

    #[test]
    fn pack_direct_cas_enforces_unpacked_byte_limit_before_buffering() {
        let td = TempDir::new().unwrap();
        let key = "3333333333333333333333333333333333333333333333333333333333333333";

        // Single-file limit
        let big_file = td.path().join(format!("{key}.o"));
        fs::write(&big_file, vec![0xABu8; 2048]).unwrap();
        let err_file =
            pack_direct_cas_entry_with_limit("clang", &format!("{key}.o"), &big_file, 1, 1024)
                .unwrap_err();
        assert!(
            err_file.to_string().contains("exceeds max limit"),
            "unexpected error: {err_file:#}"
        );

        // Directory cumulative limit
        let big_dir = td.path().join(key);
        fs::create_dir_all(&big_dir).unwrap();
        fs::write(big_dir.join("a.bin"), vec![1u8; 600]).unwrap();
        fs::write(big_dir.join("b.bin"), vec![2u8; 600]).unwrap();
        let err_dir =
            pack_direct_cas_entry_with_limit("spm-mod", key, &big_dir, 1, 1024).unwrap_err();
        assert!(
            err_dir.to_string().contains("exceeds max limit"),
            "unexpected error: {err_dir:#}"
        );
    }

    #[test]
    fn scan_local_direct_cas_with_used_uploads_warm_global_entries_predating_build_start() {
        let td = TempDir::new().unwrap();
        let local_cas = td.path().join("direct-cas");
        let global_cas = td.path().join("global-direct-cas");
        let k_used = "4444444444444444444444444444444444444444444444444444444444444444";
        let k_unused = "5555555555555555555555555555555555555555555555555555555555555555";
        fs::create_dir_all(local_cas.join("link")).unwrap();
        fs::create_dir_all(global_cas.join("spm-mod").join(k_used)).unwrap();
        fs::create_dir_all(global_cas.join("spm-mod").join(k_unused)).unwrap();
        let used_meta = global_cas
            .join("spm-mod")
            .join(k_used)
            .join("spm-meta.json");
        let unused_meta = global_cas
            .join("spm-mod")
            .join(k_unused)
            .join("spm-meta.json");
        fs::write(&used_meta, b"{}").unwrap();
        fs::write(&unused_meta, b"{}").unwrap();

        // Set build_start strictly in the future relative to the pre-existing global entries.
        let future_start = SystemTime::now() + std::time::Duration::from_secs(3600);
        let without_used =
            scan_local_direct_cas(&local_cas, Some(&global_cas), Some(future_start)).unwrap();
        assert!(without_used.is_empty());

        let with_used = scan_local_direct_cas_with_used(
            &local_cas,
            Some(&global_cas),
            Some(future_start),
            &[("spm-mod".to_string(), k_used.to_string())],
        )
        .unwrap();
        assert_eq!(with_used.len(), 1);
        assert_eq!(with_used[0].bucket, "spm-mod");
        assert_eq!(with_used[0].key, k_used);
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 24, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn prop_invalid_traversal_strings_never_pass_key_or_bucket_validators(
            prefix in "[a-z0-9]{0,8}",
            suffix in "[a-z0-9./]{0,8}",
        ) {
            let trav = format!("{prefix}../{suffix}");
            prop_assert!(!is_valid_direct_cas_bucket(&trav));
            prop_assert!(!is_valid_direct_cas_key(&trav));
            prop_assert!(!is_valid_direct_cas_scope_key(&trav));
        }
    }

    #[tokio::test]
    async fn file_backend_remote_cas_pushes_and_prefetches_into_clean_worktree() {
        let td = TempDir::new().unwrap();
        let remote_root = td.path().join("shared-gha-cache");
        let cas_a = td.path().join("worktree-a-cas");
        let cas_b = td.path().join("worktree-b-cas");
        fs::create_dir_all(cas_a.join("clang")).unwrap();
        fs::create_dir_all(cas_b.join("clang")).unwrap();

        let obj_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.o";
        fs::write(cas_a.join("clang").join(obj_key), b"macho-obj-bytes-v1").unwrap();
        let scope = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let writer = DirectRemoteCasClient::new(DirectRemoteCasConfig {
            base_url: format!("file://{}", remote_root.display()),
            read_only: false,
            concurrency: 4,
            zstd_level: 1,
            ..DirectRemoteCasConfig::default()
        })
        .unwrap();

        let push_stats = writer
            .push_after_build(&cas_a, None, None, Some(scope), None, &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(push_stats.remote_cas_pushed, 1);

        // Second push must detect blob already present and upload 0 duplicates.
        let push_again = writer
            .push_after_build(&cas_a, None, None, Some(scope), None, &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(push_again.remote_cas_pushed, 0);

        let reader = DirectRemoteCasClient::new(DirectRemoteCasConfig {
            base_url: format!("file://{}", remote_root.display()),
            read_only: true,
            concurrency: 4,
            zstd_level: 1,
            ..DirectRemoteCasConfig::default()
        })
        .unwrap();
        let (pull_stats, entries) = reader
            .prefetch_scopes(&[scope.to_string()], &cas_b, None)
            .await
            .unwrap();
        assert_eq!(pull_stats.remote_cas_pulled, 1);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            fs::read(cas_b.join("clang").join(obj_key)).unwrap(),
            b"macho-obj-bytes-v1"
        );
        assert!(reader.put_manifest(scope, vec![]).await.is_err());
    }

    #[tokio::test]
    async fn s3_backend_remote_cas_pushes_and_prefetches_over_loopback_store() {
        use std::sync::Mutex as StdMutex;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let store: Arc<StdMutex<BTreeMap<String, Vec<u8>>>> =
            Arc::new(StdMutex::new(BTreeMap::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store_srv = Arc::clone(&store);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&store_srv);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        raw.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let hdr_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                    let first_line = hdr_str.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("").to_string();
                    let content_len: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body = raw[header_end..].to_vec();
                    while body.len() < content_len {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        body.extend_from_slice(&chunk[..n]);
                    }
                    body.truncate(content_len);

                    match method {
                        "PUT" => {
                            st.lock().unwrap().insert(path, body);
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                        "HEAD" => {
                            let exists = st.lock().unwrap().contains_key(&path);
                            let resp = if exists {
                                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            } else {
                                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            };
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                        "GET" => {
                            let found = st.lock().unwrap().get(&path).cloned();
                            if let Some(data) = found {
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = sock.write_all(hdr.as_bytes()).await;
                                let _ = sock.write_all(&data).await;
                            } else {
                                let _ = sock
                                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                        }
                        _ => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        let td = TempDir::new().unwrap();
        let cas_a = td.path().join("cas-a");
        let cas_b = td.path().join("cas-b");
        fs::create_dir_all(cas_a.join("clang")).unwrap();
        fs::create_dir_all(cas_b.join("clang")).unwrap();
        let obj_key = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc.o";
        fs::write(cas_a.join("clang").join(obj_key), b"s3-direct-o-payload").unwrap();
        let scope = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

        let cli = DirectRemoteCasClient::new_with_s3(
            S3Config {
                endpoint: format!("http://{addr}"),
                region: "auto".into(),
                bucket: "xcloom-oss-cache".into(),
                access_key: "ak-test".into(),
                secret_key: "sk-test".into(),
            },
            "team-ci",
            false,
            4,
        )
        .unwrap();

        let pushed = cli
            .push_after_build(&cas_a, None, None, Some(scope), None, &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(pushed.remote_cas_pushed, 1);

        let (pulled, _) = cli
            .prefetch_scopes(&[scope.to_string()], &cas_b, None)
            .await
            .unwrap();
        assert_eq!(pulled.remote_cas_pulled, 1);
        assert_eq!(
            fs::read(cas_b.join("clang").join(obj_key)).unwrap(),
            b"s3-direct-o-payload"
        );
        srv.abort();
    }

    #[test]
    fn parses_s3_r2_and_file_remote_cas_uris_safely() {
        assert_eq!(
            parse_s3_or_r2_uri("s3://my-bucket/ios/cas/").unwrap(),
            ("my-bucket".into(), "ios/cas".into(), false)
        );
        assert_eq!(
            parse_s3_or_r2_uri("r2://edge-cas").unwrap(),
            ("edge-cas".into(), String::new(), true)
        );
        assert!(parse_s3_or_r2_uri("s3://../escape").is_err());
        assert!(parse_file_remote_cas_root("file://relative/path").is_err());
        assert_eq!(
            parse_file_remote_cas_root("file:///tmp/xcloom-cas").unwrap(),
            PathBuf::from("/tmp/xcloom-cas")
        );
    }

    #[tokio::test]
    async fn http_backend_attaches_per_build_worker_headers_on_requests() {
        use std::sync::Mutex as StdMutex;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        type CapturedRequest = (String, String, BTreeMap<String, String>);
        let seen: Arc<StdMutex<Vec<CapturedRequest>>> = Arc::new(StdMutex::new(Vec::new()));
        let blob_store: Arc<StdMutex<BTreeMap<String, Vec<u8>>>> =
            Arc::new(StdMutex::new(BTreeMap::new()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_srv = Arc::clone(&seen);
        let blobs_srv = Arc::clone(&blob_store);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let seen_c = Arc::clone(&seen_srv);
                let blobs_c = Arc::clone(&blobs_srv);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        raw.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let hdr_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                    let mut lines = hdr_str.lines();
                    let first_line = lines.next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let mut hdr_map = BTreeMap::new();
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vt = v.trim().to_string();
                            if kl == "content-length" {
                                content_len = vt.parse::<usize>().unwrap_or(0);
                            }
                            hdr_map.insert(kl, vt);
                        }
                    }
                    let mut body = raw[header_end..].to_vec();
                    while body.len() < content_len {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        body.extend_from_slice(&chunk[..n]);
                    }
                    body.truncate(content_len);

                    seen_c
                        .lock()
                        .unwrap()
                        .push((method.clone(), path.clone(), hdr_map));

                    let (status, ctype, resp_body) = match (method.as_str(), path.as_str()) {
                        ("POST", "/v1/direct-cas/missing") => {
                            let refs: Vec<DirectCasRef> =
                                serde_json::from_slice(&body).unwrap_or_default();
                            (
                                "200 OK",
                                "application/json",
                                serde_json::to_vec(&DirectCasMissingResponse { missing: refs })
                                    .unwrap(),
                            )
                        }
                        ("PUT", p) if p.starts_with("/v1/direct-cas/blob/") => {
                            let rest = p.trim_start_matches("/v1/direct-cas/blob/");
                            let (bucket, key) = rest.split_once('/').unwrap_or(("", ""));
                            let sha = hex::encode(Sha256::digest(&body));
                            let sz = body.len() as u64;
                            blobs_c.lock().unwrap().insert(p.to_string(), body);
                            (
                                "200 OK",
                                "application/json",
                                serde_json::to_vec(&DirectCasBlobPutResponse {
                                    ok: true,
                                    bucket: bucket.to_string(),
                                    key: key.to_string(),
                                    size_bytes: sz,
                                    blob_sha256: sha,
                                })
                                .unwrap(),
                            )
                        }
                        ("GET", p) if p.starts_with("/v1/direct-cas/blob/") => {
                            if let Some(data) = blobs_c.lock().unwrap().get(p).cloned() {
                                ("200 OK", DIRECT_CAS_BLOB_CONTENT_TYPE, data)
                            } else {
                                ("404 Not Found", "application/json", b"{}".to_vec())
                            }
                        }
                        ("PUT", p) if p.starts_with("/v1/direct-cas/manifest/") => {
                            let scope = p
                                .trim_start_matches("/v1/direct-cas/manifest/")
                                .split('?')
                                .next()
                                .unwrap_or("");
                            let mf: DirectCasManifest =
                                serde_json::from_slice(&body).unwrap_or_default();
                            let count = mf.entries.len();
                            blobs_c.lock().unwrap().insert(p.to_string(), body);
                            (
                                "200 OK",
                                "application/json",
                                serde_json::to_vec(&DirectCasManifestPutResponse {
                                    ok: true,
                                    scope_key: scope.to_string(),
                                    entry_count: count,
                                })
                                .unwrap(),
                            )
                        }
                        ("GET", p) if p.starts_with("/v1/direct-cas/manifest/") => {
                            if let Some(data) = blobs_c.lock().unwrap().get(p).cloned() {
                                ("200 OK", "application/json", data)
                            } else {
                                ("404 Not Found", "application/json", b"{}".to_vec())
                            }
                        }
                        _ => ("404 Not Found", "application/json", b"{}".to_vec()),
                    };

                    let resp_hdr = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp_hdr.as_bytes()).await;
                    let _ = sock.write_all(&resp_body).await;
                });
            }
        });

        let td = TempDir::new().unwrap();
        let cas_src = td.path().join("cas-src");
        let cas_dst = td.path().join("cas-dst");
        fs::create_dir_all(cas_src.join("clang")).unwrap();
        fs::create_dir_all(cas_dst.join("clang")).unwrap();
        let obj_key = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.o";
        let obj_path = cas_src.join("clang").join(obj_key);
        fs::write(&obj_path, b"worker-direct-cas-payload").unwrap();
        let scope = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

        let mut cfg = DirectRemoteCasConfig::new(format!("http://{addr}"));
        cfg.bearer_token = Some("worker-secret".into());
        cfg.build_id = Some("b_tenant_42".into());
        cfg.lease_token = Some("lease_tok_99".into());
        cfg.worker_id = Some("mac-m4-01".into());
        let client = DirectRemoteCasClient::new(cfg).unwrap();

        let missing = client
            .check_missing(&[DirectCasRef {
                bucket: "clang".into(),
                key: obj_key.into(),
            }])
            .await
            .unwrap();
        assert_eq!(missing.len(), 1);

        let put_res = client.push_blob("clang", obj_key, &obj_path).await.unwrap();
        assert!(put_res.ok);

        let mf_res = client
            .put_manifest(
                scope,
                vec![DirectCasManifestEntry {
                    bucket: "clang".into(),
                    key: obj_key.into(),
                    size_bytes: put_res.size_bytes,
                    blob_sha256: Some(put_res.blob_sha256.clone()),
                }],
            )
            .await
            .unwrap();
        assert!(mf_res.ok);

        let fetched_mf = client.get_manifest(scope).await.unwrap().unwrap();
        assert_eq!(fetched_mf.entries.len(), 1);

        let pulled = client
            .pull_blob("clang", obj_key, Some(&put_res.blob_sha256), &cas_dst)
            .await
            .unwrap();
        assert!(pulled);
        assert_eq!(
            fs::read(cas_dst.join("clang").join(obj_key)).unwrap(),
            b"worker-direct-cas-payload"
        );

        let recorded = seen.lock().unwrap().clone();
        assert_eq!(recorded.len(), 5, "expected 5 HTTP calls, got {recorded:?}");
        for (method, path, hdrs) in &recorded {
            assert_eq!(
                hdrs.get("authorization").map(String::as_str),
                Some("Bearer worker-secret"),
                "missing bearer token on {method} {path}"
            );
            assert_eq!(
                hdrs.get(DIRECT_CAS_BUILD_ID_HEADER).map(String::as_str),
                Some("b_tenant_42"),
                "missing {DIRECT_CAS_BUILD_ID_HEADER} on {method} {path}"
            );
            assert_eq!(
                hdrs.get(DIRECT_CAS_LEASE_HEADER).map(String::as_str),
                Some("lease_tok_99"),
                "missing {DIRECT_CAS_LEASE_HEADER} on {method} {path}"
            );
            assert_eq!(
                hdrs.get(DIRECT_CAS_WORKER_ID_HEADER).map(String::as_str),
                Some("mac-m4-01"),
                "missing {DIRECT_CAS_WORKER_ID_HEADER} on {method} {path}"
            );
        }

        srv.abort();
    }

    #[tokio::test]
    async fn fp_perfile_swift_cas_keys_validate_and_sync_over_remote_cas() {
        let fp_stem = format!("fp-{}", "a1b2c3d4e5f6".repeat(4));
        let fp_obj = format!("{fp_stem}.o");
        let fp_const = format!("{fp_stem}.swiftconstvalues");
        assert!(is_valid_direct_cas_key(&fp_stem));
        assert!(is_valid_direct_cas_key(&fp_obj));
        assert!(is_valid_direct_cas_key(&fp_const));
        assert!(!is_valid_direct_cas_key("fp-abcdef1234567890"));
        assert!(!is_valid_direct_cas_key(&format!("{fp_stem}aa.o")));
        assert!(!is_valid_direct_cas_key(&format!(
            "fp-{}.o",
            "A1B2C3D4E5F6".repeat(4)
        )));

        let td = TempDir::new().unwrap();
        let remote_root = td.path().join("remote-fp");
        let cas_a = td.path().join("cas-a");
        let cas_b = td.path().join("cas-b");
        fs::create_dir_all(cas_a.join("perfile-swift/objs")).unwrap();
        fs::create_dir_all(cas_b.join("perfile-swift/objs")).unwrap();
        fs::write(cas_a.join("perfile-swift/objs").join(&fp_obj), b"fp-obj").unwrap();
        let scope = "1212121212121212121212121212121212121212121212121212121212121212";
        let cli = DirectRemoteCasClient::new(DirectRemoteCasConfig {
            base_url: format!("file://{}", remote_root.display()),
            ..DirectRemoteCasConfig::default()
        })
        .unwrap();
        let pushed = cli
            .push_after_build(&cas_a, None, None, Some(scope), None, &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(pushed.remote_cas_pushed, 1);
        let (pulled, _) = cli
            .prefetch_scopes(&[scope.to_string()], &cas_b, None)
            .await
            .unwrap();
        assert_eq!(pulled.remote_cas_pulled, 1);
        assert_eq!(
            fs::read(cas_b.join("perfile-swift/objs").join(&fp_obj)).unwrap(),
            b"fp-obj"
        );
    }
}

#[cfg(test)]
#[path = "direct_remote_symlink_tests.rs"]
mod direct_remote_symlink_tests;

#[cfg(test)]
#[path = "direct_remote_repo_header_tests.rs"]
mod direct_remote_repo_header_tests;
