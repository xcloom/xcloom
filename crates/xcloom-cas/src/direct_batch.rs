//! Framed multi-blob Direct-CAS batch transfer (`XCB1`) codec, S3 optimistic-concurrency
//! manifest merge loop, and HTTP client batch push/prefetch helpers.
//!
//! Wire format (`XCB1`, whole frame Zstd-compressed):
//! - Header: `b"XCB1"` + `u32 LE item_count`
//! - Per item: `u16 LE bucket_len` + `bucket` UTF-8 + `u16 LE key_len` + `key` UTF-8 +
//!   `u64 LE payload_len` + `raw XDC1 wire blob bytes`

#[cfg(test)]
use crate::direct_remote::pack_direct_cas_entry;
use crate::direct_remote::{
    is_valid_direct_cas_bucket, is_valid_direct_cas_key, s3_join_key, unpack_direct_cas_entry,
    verify_direct_cas_blob_envelope, DirectCasBlobPutResponse, DirectCasHttpStatus,
    DirectCasIntegrity, DirectCasManifest, DirectCasManifestEntry, DirectCasManifestPutResponse,
    DirectCasRef, DirectRemoteCasClient, DIRECT_CAS_BLOB_CONTENT_TYPE,
    MAX_DIRECT_CAS_MANIFEST_ENTRIES,
};
use crate::s3::{S3Client, S3ConditionalPut};
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use futures_util::stream::{self, StreamExt};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;

/// 4-byte frame magic for multi-blob Direct-CAS batch payloads.
pub const DIRECT_CAS_BATCH_MAGIC: &[u8; 4] = b"XCB1";
/// HTTP `Content-Type` for Zstd-compressed `XCB1` batch requests and responses.
pub const DIRECT_CAS_BATCH_CONTENT_TYPE: &str = "application/x-xcloom-direct-cas-batch-zst";
/// Upper size limit (2 MiB) for an individual blob to be packed into a multi-blob upload batch.
pub const DIRECT_CAS_BATCH_ITEM_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Target uncompressed payload budget per uploaded `XCB1` batch chunk (16 MiB).
pub const DIRECT_CAS_BATCH_TARGET_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of blobs packed into a single client push/fetch batch request.
pub const DIRECT_CAS_BATCH_MAX_ITEMS: usize = 128;
/// Hard decode cap on item count inside a single `XCB1` frame.
pub const MAX_DIRECT_BATCH_ITEMS: usize = 4_096;
/// Hard Zstd-bomb guard on decompressed `XCB1` payload size (256 MiB).
pub const MAX_DIRECT_BATCH_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
/// Server response cap on total raw blob bytes returned in one `fetch-batch` call (64 MiB).
pub const MAX_DIRECT_BATCH_FETCH_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Bounded optimistic-concurrency retry attempts for S3/R2 additive manifest merges.
pub const MAX_S3_MANIFEST_MERGE_ATTEMPTS: usize = 4;

/// One `(bucket, key, xdc1_wire_bytes)` entry inside an `XCB1` batch frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectCasBatchItem {
    pub bucket: String,
    pub key: String,
    pub payload: Vec<u8>,
}

/// JSON response returned by `POST /v1/direct-cas/blobs/batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCasBatchPutResponse {
    pub ok: bool,
    pub stored: usize,
    pub bytes: u64,
}

/// Encode a slice of [`DirectCasBatchItem`] into a Zstd-compressed `XCB1` batch frame.
pub fn encode_direct_cas_batch(items: &[DirectCasBatchItem], zstd_level: i32) -> Result<Vec<u8>> {
    if items.len() > MAX_DIRECT_BATCH_ITEMS {
        bail!(
            "XCB1 batch item count {} exceeds limit {MAX_DIRECT_BATCH_ITEMS}",
            items.len()
        );
    }
    let mut est = 8usize;
    for item in items {
        if !is_valid_direct_cas_bucket(&item.bucket) {
            bail!("invalid direct-cas bucket '{}' in XCB1 batch", item.bucket);
        }
        if !is_valid_direct_cas_key(&item.key) {
            bail!("invalid direct-cas key '{}' in XCB1 batch", item.key);
        }
        est = est
            .saturating_add(2 + item.bucket.len() + 2 + item.key.len() + 8)
            .saturating_add(item.payload.len());
    }
    if est > MAX_DIRECT_BATCH_DECOMPRESSED_BYTES {
        bail!(
            "XCB1 batch uncompressed size {est} exceeds limit {MAX_DIRECT_BATCH_DECOMPRESSED_BYTES}"
        );
    }

    let mut raw = Vec::with_capacity(est);
    raw.extend_from_slice(DIRECT_CAS_BATCH_MAGIC);
    raw.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        let bb = item.bucket.as_bytes();
        let kb = item.key.as_bytes();
        let blen = u16::try_from(bb.len())
            .map_err(|_| anyhow!("XCB1 bucket length {} exceeds u16::MAX", bb.len()))?;
        let klen = u16::try_from(kb.len())
            .map_err(|_| anyhow!("XCB1 key length {} exceeds u16::MAX", kb.len()))?;
        raw.extend_from_slice(&blen.to_le_bytes());
        raw.extend_from_slice(bb);
        raw.extend_from_slice(&klen.to_le_bytes());
        raw.extend_from_slice(kb);
        raw.extend_from_slice(&(item.payload.len() as u64).to_le_bytes());
        raw.extend_from_slice(&item.payload);
    }

    let level = zstd_level.clamp(1, 3);
    let mut enc = zstd::Encoder::new(Vec::new(), level)?;
    enc.write_all(&raw)?;
    Ok(enc.finish()?)
}

/// Decompress, parse, and strictly validate a Zstd-compressed `XCB1` batch frame using default
/// limits ([`MAX_DIRECT_BATCH_ITEMS`], [`MAX_DIRECT_BATCH_DECOMPRESSED_BYTES`]).
///
/// Validates outer `XCB1` magic, Zstd-bomb byte cap, item count cap, every item's `bucket` and
/// `key`, and every item's `XDC1` envelope integrity (`verify_direct_cas_blob_envelope`).
pub fn decode_direct_cas_batch(compressed: &[u8]) -> Result<Vec<DirectCasBatchItem>> {
    decode_direct_cas_batch_with_limits(
        compressed,
        MAX_DIRECT_BATCH_ITEMS,
        MAX_DIRECT_BATCH_DECOMPRESSED_BYTES,
    )
}

/// Like [`decode_direct_cas_batch`], with configurable item count and decompressed byte caps.
pub fn decode_direct_cas_batch_with_limits(
    compressed: &[u8],
    max_items: usize,
    max_decompressed_bytes: usize,
) -> Result<Vec<DirectCasBatchItem>> {
    decode_direct_cas_batch_inner(compressed, max_items, max_decompressed_bytes, true)
}

/// Decode `XCB1` batch framing without running inner `XDC1`/tar validation on each payload.
/// Used on client prefetch right before `unpack_direct_cas_entry` so each blob is Zstd-decoded,
/// SHA-256-checked, and tar-parsed only once.
pub(crate) fn decode_direct_cas_batch_frames_only(
    compressed: &[u8],
) -> Result<Vec<DirectCasBatchItem>> {
    decode_direct_cas_batch_inner(
        compressed,
        MAX_DIRECT_BATCH_ITEMS,
        MAX_DIRECT_BATCH_DECOMPRESSED_BYTES,
        false,
    )
}

fn decode_direct_cas_batch_inner(
    compressed: &[u8],
    max_items: usize,
    max_decompressed_bytes: usize,
    verify_envelopes: bool,
) -> Result<Vec<DirectCasBatchItem>> {
    let dec = zstd::Decoder::new(compressed).context("initializing XCB1 Zstd decoder")?;
    let mut raw = Vec::new();
    dec.take((max_decompressed_bytes.saturating_add(1)) as u64)
        .read_to_end(&mut raw)
        .context("decompressing XCB1 batch payload")?;
    if raw.len() > max_decompressed_bytes {
        bail!("decompressed XCB1 batch exceeds {max_decompressed_bytes} byte safety limit");
    }
    if raw.len() < 8 || &raw[0..4] != DIRECT_CAS_BATCH_MAGIC {
        bail!("invalid XCB1 batch header");
    }
    let count = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
    if count > max_items {
        bail!("XCB1 batch item count {count} exceeds limit {max_items}");
    }

    let mut out = Vec::with_capacity(count.min(256));
    let mut pos = 8usize;
    for idx in 0..count {
        if pos.checked_add(2).is_none_or(|end| end > raw.len()) {
            bail!("truncated XCB1 item #{idx} bucket length");
        }
        let blen = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let b_end = pos
            .checked_add(blen)
            .filter(|&e| e <= raw.len())
            .ok_or_else(|| anyhow!("truncated XCB1 item #{idx} bucket bytes"))?;
        let bucket = std::str::from_utf8(&raw[pos..b_end])
            .context("non-UTF-8 XCB1 bucket")?
            .to_string();
        pos = b_end;
        if !is_valid_direct_cas_bucket(&bucket) {
            bail!("invalid direct-cas bucket '{bucket}' in XCB1 batch item #{idx}");
        }

        if pos.checked_add(2).is_none_or(|end| end > raw.len()) {
            bail!("truncated XCB1 item #{idx} key length");
        }
        let klen = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let k_end = pos
            .checked_add(klen)
            .filter(|&e| e <= raw.len())
            .ok_or_else(|| anyhow!("truncated XCB1 item #{idx} key bytes"))?;
        let key = std::str::from_utf8(&raw[pos..k_end])
            .context("non-UTF-8 XCB1 key")?
            .to_string();
        pos = k_end;
        if !is_valid_direct_cas_key(&key) {
            bail!("invalid direct-cas key '{key}' in XCB1 batch item #{idx}");
        }

        if pos.checked_add(8).is_none_or(|end| end > raw.len()) {
            bail!("truncated XCB1 item #{idx} payload length");
        }
        let plen_u64 = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let plen = usize::try_from(plen_u64).map_err(|_| {
            anyhow!("XCB1 item #{idx} payload length {plen_u64} exceeds address space")
        })?;
        let p_end = pos
            .checked_add(plen)
            .filter(|&e| e <= raw.len())
            .ok_or_else(|| anyhow!("truncated XCB1 item #{idx} payload of {plen} bytes"))?;
        let payload = &raw[pos..p_end];
        pos = p_end;

        if verify_envelopes {
            verify_direct_cas_blob_envelope(&bucket, &key, payload).with_context(|| {
                format!("invalid XDC1 payload for '{bucket}/{key}' in XCB1 batch item #{idx}")
            })?;
        }
        out.push(DirectCasBatchItem {
            bucket,
            key,
            payload: payload.to_vec(),
        });
    }
    if pos != raw.len() {
        bail!(
            "trailing {} byte(s) after XCB1 batch items",
            raw.len() - pos
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// S3 Conditional Manifest Merge Loop & HTTP Batch Client Operations
// ---------------------------------------------------------------------------

fn merge_manifest_entry(
    prev: Option<&DirectCasManifestEntry>,
    incoming: &DirectCasManifestEntry,
) -> DirectCasManifestEntry {
    let incoming_has_sha = incoming
        .blob_sha256
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    if !incoming_has_sha && let Some(prev_ent) = prev {
        let prev_has_sha = prev_ent
            .blob_sha256
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if prev_has_sha {
            return prev_ent.clone();
        }
    }
    incoming.clone()
}

/// Union `existing` and `incoming` Direct-CAS manifest entries by `(bucket, key)`:
/// - Preserves existing `Some(blob_sha256)` and wire `size_bytes` when `incoming.blob_sha256`
///   is absent/empty.
/// - Prioritizes incoming entries over older entries when trimming to `max_entries` instead of
///   dropping newly uploaded high-lexicographic buckets.
pub(crate) fn merge_manifest_entries_preserving_metadata(
    existing: &[DirectCasManifestEntry],
    incoming: &[DirectCasManifestEntry],
    max_entries: usize,
) -> Vec<DirectCasManifestEntry> {
    let mut existing_map: BTreeMap<(String, String), DirectCasManifestEntry> = BTreeMap::new();
    for ent in existing {
        existing_map.insert((ent.bucket.clone(), ent.key.clone()), ent.clone());
    }
    let mut incoming_resolved: BTreeMap<(String, String), DirectCasManifestEntry> = BTreeMap::new();
    for ent in incoming {
        let k = (ent.bucket.clone(), ent.key.clone());
        let resolved = merge_manifest_entry(existing_map.get(&k), ent);
        incoming_resolved.insert(k, resolved);
    }

    let mut out: BTreeMap<(String, String), DirectCasManifestEntry> = BTreeMap::new();
    for (k, v) in incoming_resolved {
        if out.len() >= max_entries {
            break;
        }
        out.insert(k, v);
    }
    for (k, v) in existing_map {
        if out.len() >= max_entries {
            break;
        }
        out.entry(k).or_insert(v);
    }
    out.into_values().collect()
}

fn build_merged_s3_manifest_payload(
    existing_bytes: Option<&[u8]>,
    scope_key: &str,
    incoming: &[DirectCasManifestEntry],
    now_secs: u64,
) -> Result<(Vec<u8>, usize)> {
    let prev_entries: Vec<DirectCasManifestEntry> = existing_bytes
        .and_then(|raw| serde_json::from_slice::<DirectCasManifest>(raw).ok())
        .map(|prev| prev.entries)
        .unwrap_or_default();
    let final_entries = merge_manifest_entries_preserving_metadata(
        &prev_entries,
        incoming,
        MAX_DIRECT_CAS_MANIFEST_ENTRIES,
    );
    let entry_count = final_entries.len();
    let body = DirectCasManifest {
        scope_key: scope_key.to_string(),
        updated_at: now_secs,
        entries: final_entries,
    };
    let payload = serde_json::to_vec(&body)?;
    Ok((payload, entry_count))
}

pub(crate) async fn put_file_manifest_locked(
    root: PathBuf,
    scope_key: String,
    entries: Vec<DirectCasManifestEntry>,
    now_secs: u64,
    merge: bool,
) -> Result<DirectCasManifestPutResponse> {
    tokio::task::spawn_blocking(move || -> Result<DirectCasManifestPutResponse> {
        let manifests_dir = root.join("manifests");
        std::fs::create_dir_all(&manifests_dir)
            .with_context(|| format!("creating {}", manifests_dir.display()))?;
        let _lock_guard = if merge {
            let lock_path = manifests_dir.join(format!("{scope_key}.lock"));
            let lock_file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&lock_path)
                .with_context(|| format!("opening manifest lock {}", lock_path.display()))?;
            let locked = xcloom_core::fs_safe::LockedFile::lock_exclusive(lock_file)
                .with_context(|| format!("acquiring exclusive lock on {}", lock_path.display()))?;
            Some(locked)
        } else {
            None
        };

        let path = manifests_dir.join(format!("{scope_key}.json"));
        let final_entries = if merge {
            let existing = std::fs::read(&path)
                .ok()
                .and_then(|raw| serde_json::from_slice::<DirectCasManifest>(&raw).ok())
                .map(|mf| mf.entries)
                .unwrap_or_default();
            merge_manifest_entries_preserving_metadata(
                &existing,
                &entries,
                MAX_DIRECT_CAS_MANIFEST_ENTRIES,
            )
        } else {
            entries
        };
        let entry_count = final_entries.len();
        let body = DirectCasManifest {
            scope_key: scope_key.clone(),
            updated_at: now_secs,
            entries: final_entries,
        };
        let payload = serde_json::to_vec(&body)?;
        crate::direct_remote::write_atomic_file_bytes(&path, &payload)?;
        Ok(DirectCasManifestPutResponse {
            ok: true,
            scope_key,
            entry_count,
        })
    })
    .await
    .context("joining file manifest write task")?
}

pub(crate) async fn put_s3_manifest_merged(
    client: &S3Client,
    key_prefix: &str,
    scope_key: &str,
    entries: &[DirectCasManifestEntry],
    now_secs: u64,
) -> Result<DirectCasManifestPutResponse> {
    let obj_key = s3_join_key(key_prefix, &format!("manifests/{scope_key}.json"));

    for _attempt in 0..MAX_S3_MANIFEST_MERGE_ATTEMPTS {
        let existing = client.get_object_with_etag(&obj_key).await?;
        let (payload, entry_count) = build_merged_s3_manifest_payload(
            existing.as_ref().map(|(b, _)| b.as_ref()),
            scope_key,
            entries,
            now_secs,
        )?;
        let outcome = match existing {
            Some((_, Some(etag))) => {
                client
                    .put_object_conditional(
                        &obj_key,
                        Bytes::from(payload),
                        "application/json",
                        Some(&etag),
                        false,
                    )
                    .await?
            }
            Some((_, None)) => {
                client.put_object(&obj_key, Bytes::from(payload)).await?;
                S3ConditionalPut::Written
            }
            None => {
                client
                    .put_object_conditional(
                        &obj_key,
                        Bytes::from(payload),
                        "application/json",
                        None,
                        true,
                    )
                    .await?
            }
        };
        if outcome == S3ConditionalPut::Written {
            return Ok(DirectCasManifestPutResponse {
                ok: true,
                scope_key: scope_key.to_string(),
                entry_count,
            });
        }
    }

    bail!(
        "S3 direct-cas manifest merge for {scope_key} failed after {MAX_S3_MANIFEST_MERGE_ATTEMPTS} precondition conflicts (412); refusing unconditional overwrite"
    )
}

struct PackedUploadBlob {
    bucket: String,
    key: String,
    wire_bytes: Vec<u8>,
    wire_sha: String,
}

struct PendingUnpackBlob {
    bucket: String,
    key: String,
    payload: Vec<u8>,
    expected_sha: Option<String>,
    dest_dir: PathBuf,
}

impl DirectRemoteCasClient {
    async fn put_packed_blob_http(
        &self,
        http: &Client,
        bucket: &str,
        key: &str,
        wire_bytes: Vec<u8>,
    ) -> Result<DirectCasBlobPutResponse> {
        let url = format!("{}/v1/direct-cas/blob/{bucket}/{key}", self.config.base_url);
        let resp = self
            .apply_auth(
                http.put(&url)
                    .header("content-type", DIRECT_CAS_BLOB_CONTENT_TYPE)
                    .body(wire_bytes),
            )
            .send()
            .await
            .with_context(|| format!("PUT {url}"))?;
        if !resp.status().is_success() {
            let code = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(DirectCasHttpStatus::new("PUT", &url, code, txt).into());
        }
        resp.json()
            .await
            .with_context(|| format!("decoding PUT {url} JSON"))
    }

    async fn put_packed_blobs_single_concurrent(
        &self,
        http: &Client,
        blobs: Vec<PackedUploadBlob>,
        uploaded_meta: &mut BTreeMap<(String, String), DirectCasBlobPutResponse>,
    ) -> Result<()> {
        if blobs.is_empty() {
            return Ok(());
        }
        let client = Arc::new(self.clone());
        let http_ref = http.clone();
        let results: Vec<Result<DirectCasBlobPutResponse>> = stream::iter(blobs)
            .map(|b| {
                let c = Arc::clone(&client);
                let h = http_ref.clone();
                async move {
                    c.put_packed_blob_http(&h, &b.bucket, &b.key, b.wire_bytes)
                        .await
                }
            })
            .buffer_unordered(self.config.concurrency)
            .collect()
            .await;
        for res in results {
            let r = res?;
            uploaded_meta.insert((r.bucket.clone(), r.key.clone()), r);
        }
        Ok(())
    }

    /// Upload pre-packed `(bucket, key, wire_bytes, wire_sha)` blobs over HTTP using `XCB1`
    /// batch chunks for small entries and concurrent single-blob `PUT` for large entries /
    /// legacy servers (avoids re-packing when presign fallback occurs).
    pub(crate) async fn push_prepacked_blobs_http_batched(
        &self,
        http: &Client,
        prepacked: Vec<(String, String, Vec<u8>, String)>,
        uploaded_meta: &mut BTreeMap<(String, String), DirectCasBlobPutResponse>,
    ) -> Result<()> {
        let mut packed_small: Vec<PackedUploadBlob> = Vec::new();
        let mut packed_large: Vec<PackedUploadBlob> = Vec::new();
        for (bucket, key, wire_bytes, wire_sha) in prepacked {
            let item = PackedUploadBlob {
                bucket,
                key,
                wire_bytes,
                wire_sha,
            };
            if item.wire_bytes.len() <= DIRECT_CAS_BATCH_ITEM_MAX_BYTES {
                packed_small.push(item);
            } else {
                packed_large.push(item);
            }
        }
        self.put_packed_blobs_single_concurrent(http, packed_large, uploaded_meta)
            .await?;
        let mut chunks: Vec<Vec<PackedUploadBlob>> = Vec::new();
        let mut cur_chunk: Vec<PackedUploadBlob> = Vec::new();
        let mut cur_bytes = 0usize;
        for item in packed_small {
            let sz = item.wire_bytes.len();
            if !cur_chunk.is_empty()
                && (cur_chunk.len() >= DIRECT_CAS_BATCH_MAX_ITEMS
                    || cur_bytes.saturating_add(sz) > DIRECT_CAS_BATCH_TARGET_BYTES)
            {
                chunks.push(std::mem::take(&mut cur_chunk));
                cur_bytes = 0;
            }
            cur_bytes = cur_bytes.saturating_add(sz);
            cur_chunk.push(item);
        }
        if !cur_chunk.is_empty() {
            chunks.push(cur_chunk);
        }

        let zstd_level = self.config.zstd_level;
        let mut batch_supported = true;
        for chunk in chunks {
            if !batch_supported {
                self.put_packed_blobs_single_concurrent(http, chunk, uploaded_meta)
                    .await?;
                continue;
            }
            let batch_items: Vec<DirectCasBatchItem> = chunk
                .iter()
                .map(|b| DirectCasBatchItem {
                    bucket: b.bucket.clone(),
                    key: b.key.clone(),
                    payload: b.wire_bytes.clone(),
                })
                .collect();
            let frame = tokio::task::spawn_blocking(move || {
                encode_direct_cas_batch(&batch_items, zstd_level.clamp(1, 3))
            })
            .await
            .context("joining XCB1 encode task")??;

            let url = format!("{}/v1/direct-cas/blobs/batch", self.config.base_url);
            let resp = self
                .apply_auth(
                    http.post(&url)
                        .header("content-type", DIRECT_CAS_BATCH_CONTENT_TYPE)
                        .body(frame),
                )
                .send()
                .await
                .with_context(|| format!("POST {url}"))?;
            let status = resp.status();
            if status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED {
                batch_supported = false;
                self.put_packed_blobs_single_concurrent(http, chunk, uploaded_meta)
                    .await?;
                continue;
            }
            if !status.is_success() {
                let txt = resp.text().await.unwrap_or_default();
                return Err(DirectCasHttpStatus::new("POST", &url, status, txt).into());
            }
            let parsed: DirectCasBatchPutResponse = resp
                .json()
                .await
                .with_context(|| format!("decoding POST {url} JSON"))?;
            if !parsed.ok || parsed.stored != chunk.len() {
                bail!(
                    "POST {url} stored {} of {} blobs (ok={})",
                    parsed.stored,
                    chunk.len(),
                    parsed.ok
                );
            }
            for b in chunk {
                let size_bytes = b.wire_bytes.len() as u64;
                uploaded_meta.insert(
                    (b.bucket.clone(), b.key.clone()),
                    DirectCasBlobPutResponse {
                        ok: true,
                        bucket: b.bucket,
                        key: b.key,
                        size_bytes,
                        blob_sha256: b.wire_sha,
                    },
                );
            }
        }
        Ok(())
    }

    /// Prefetch missing entries from an HTTP Direct-CAS server in `XCB1` batches of up to
    /// [`DIRECT_CAS_BATCH_MAX_ITEMS`] refs via `POST /v1/direct-cas/blobs/fetch-batch`.
    /// Transparently falls back to concurrent single-blob `GET` on `404`/`405` (legacy server)
    /// and for any refs omitted due to the server's per-batch byte cap.
    pub(crate) async fn prefetch_entries_http_batched(
        &self,
        http: &Client,
        to_pull: Vec<(DirectCasManifestEntry, PathBuf)>,
    ) -> Result<usize> {
        if to_pull.is_empty() {
            return Ok(0);
        }
        let mut pulled = 0usize;
        let mut batch_supported = true;
        let mut fallback_single: Vec<(DirectCasManifestEntry, PathBuf)> = Vec::new();
        let url = format!("{}/v1/direct-cas/blobs/fetch-batch", self.config.base_url);

        for chunk in to_pull.chunks(DIRECT_CAS_BATCH_MAX_ITEMS) {
            if !batch_supported {
                fallback_single.extend(chunk.iter().cloned());
                continue;
            }
            let refs: Vec<DirectCasRef> = chunk
                .iter()
                .map(|(ent, _)| DirectCasRef {
                    bucket: ent.bucket.clone(),
                    key: ent.key.clone(),
                })
                .collect();
            let mut lookup: BTreeMap<(String, String), (DirectCasManifestEntry, PathBuf)> =
                BTreeMap::new();
            for (ent, dest_dir) in chunk {
                lookup.insert(
                    (ent.bucket.clone(), ent.key.clone()),
                    (ent.clone(), dest_dir.clone()),
                );
            }

            let resp = self
                .apply_auth(http.post(&url).json(&refs))
                .send()
                .await
                .with_context(|| format!("POST {url}"))?;
            let status = resp.status();
            if status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED {
                batch_supported = false;
                fallback_single.extend(chunk.iter().cloned());
                continue;
            }
            if status == StatusCode::PAYLOAD_TOO_LARGE {
                fallback_single.extend(chunk.iter().cloned());
                continue;
            }
            if !status.is_success() {
                let txt = resp.text().await.unwrap_or_default();
                return Err(DirectCasHttpStatus::new("POST", &url, status, txt).into());
            }
            let body = resp
                .bytes()
                .await
                .with_context(|| format!("reading response body for POST {url}"))?;
            let decoded_items = tokio::task::spawn_blocking(move || {
                decode_direct_cas_batch_frames_only(&body).map_err(DirectCasIntegrity::tag)
            })
            .await
            .context("joining XCB1 decode task")??;

            let mut returned_keys: BTreeSet<(String, String)> = BTreeSet::new();
            let mut to_unpack: Vec<PendingUnpackBlob> = Vec::new();
            for item in decoded_items {
                let id = (item.bucket.clone(), item.key.clone());
                if let Some((ent, dest_dir)) = lookup.get(&id)
                    && returned_keys.insert(id)
                {
                    to_unpack.push(PendingUnpackBlob {
                        bucket: item.bucket,
                        key: item.key,
                        payload: item.payload,
                        expected_sha: ent.blob_sha256.clone(),
                        dest_dir: dest_dir.clone(),
                    });
                }
            }

            let unpack_results: Vec<Result<PathBuf>> = stream::iter(to_unpack)
                .map(|pending| async move {
                    tokio::task::spawn_blocking(move || {
                        unpack_direct_cas_entry(
                            &pending.bucket,
                            &pending.key,
                            &pending.payload,
                            pending.expected_sha.as_deref(),
                            &pending.dest_dir,
                        )
                    })
                    .await
                    .context("joining direct-cas unpack task")?
                })
                .buffer_unordered(self.config.concurrency)
                .collect()
                .await;
            for r in unpack_results {
                r?;
                pulled += 1;
            }

            for (ent, dest_dir) in chunk {
                if !returned_keys.contains(&(ent.bucket.clone(), ent.key.clone())) {
                    fallback_single.push((ent.clone(), dest_dir.clone()));
                }
            }
        }

        if !fallback_single.is_empty() {
            let client = Arc::new(self.clone());
            let results: Vec<Result<bool>> = stream::iter(fallback_single)
                .map(|(ent, dest_dir)| {
                    let c = Arc::clone(&client);
                    async move {
                        c.pull_blob(&ent.bucket, &ent.key, ent.blob_sha256.as_deref(), &dest_dir)
                            .await
                    }
                })
                .buffer_unordered(self.config.concurrency)
                .collect()
                .await;
            for r in results {
                if r? {
                    pulled += 1;
                }
            }
        }

        Ok(pulled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s3::S3Config;
    use std::fs;
    use std::sync::Mutex as StdMutex;
    use tempfile::TempDir;

    fn make_valid_wire_blob(
        td: &std::path::Path,
        bucket: &str,
        key: &str,
        bytes: &[u8],
    ) -> Vec<u8> {
        let p = td.join(format!("blob-{bucket}-{key}"));
        fs::write(&p, bytes).unwrap();
        pack_direct_cas_entry(bucket, key, &p, 1).unwrap().0
    }

    fn compress_raw_frame(raw: &[u8]) -> Vec<u8> {
        let mut enc = zstd::Encoder::new(Vec::new(), 1).unwrap();
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn xcb1_roundtrip_and_strict_validation_guards() {
        let td = TempDir::new().unwrap();
        let k1 = "1111111111111111111111111111111111111111111111111111111111111111.o";
        let k2 = format!("fp-{}.o", "a1b2c3d4e5f6".repeat(4));
        let w1 = make_valid_wire_blob(td.path(), "clang", k1, b"clang-object-1");
        let w2 = make_valid_wire_blob(td.path(), "perfile-swift-objs", &k2, b"swift-object-2");

        let items = vec![
            DirectCasBatchItem {
                bucket: "clang".into(),
                key: k1.into(),
                payload: w1.clone(),
            },
            DirectCasBatchItem {
                bucket: "perfile-swift-objs".into(),
                key: k2.clone(),
                payload: w2.clone(),
            },
        ];

        // 1. Roundtrip succeeds and matches bit-for-bit.
        let encoded = encode_direct_cas_batch(&items, 1).unwrap();
        let decoded = decode_direct_cas_batch(&encoded).unwrap();
        assert_eq!(decoded, items);

        // 2. Zstd-bomb guard triggers cleanly under tiny decompressed byte limit!
        let bomb_err = decode_direct_cas_batch_with_limits(&encoded, 128, 64).unwrap_err();
        assert!(
            bomb_err.to_string().contains("safety limit"),
            "unexpected zstd-bomb error: {bomb_err:#}"
        );

        // 3. Bad outer magic rejected.
        let mut bad_magic_raw = Vec::new();
        bad_magic_raw.extend_from_slice(b"BAD!");
        bad_magic_raw.extend_from_slice(&0u32.to_le_bytes());
        assert!(decode_direct_cas_batch(&compress_raw_frame(&bad_magic_raw)).is_err());

        // 4. Invalid inner XDC1 magic / non-XDC1 payload rejected.
        let mut bad_payload_raw = Vec::new();
        bad_payload_raw.extend_from_slice(DIRECT_CAS_BATCH_MAGIC);
        bad_payload_raw.extend_from_slice(&1u32.to_le_bytes());
        bad_payload_raw.extend_from_slice(&(5u16).to_le_bytes());
        bad_payload_raw.extend_from_slice(b"clang");
        bad_payload_raw.extend_from_slice(&(k1.len() as u16).to_le_bytes());
        bad_payload_raw.extend_from_slice(k1.as_bytes());
        let bogus = b"not-a-valid-xdc1-envelope";
        bad_payload_raw.extend_from_slice(&(bogus.len() as u64).to_le_bytes());
        bad_payload_raw.extend_from_slice(bogus);
        assert!(decode_direct_cas_batch(&compress_raw_frame(&bad_payload_raw)).is_err());

        // 5. Path traversal bucket or key rejected on both encode and decode.
        assert!(encode_direct_cas_batch(
            &[DirectCasBatchItem {
                bucket: "../etc".into(),
                key: k1.into(),
                payload: w1.clone(),
            }],
            1
        )
        .is_err());
        assert!(encode_direct_cas_batch(
            &[DirectCasBatchItem {
                bucket: "clang".into(),
                key: "../passwd".into(),
                payload: w1.clone(),
            }],
            1
        )
        .is_err());

        let mut trav_raw = Vec::new();
        trav_raw.extend_from_slice(DIRECT_CAS_BATCH_MAGIC);
        trav_raw.extend_from_slice(&1u32.to_le_bytes());
        trav_raw.extend_from_slice(&(6u16).to_le_bytes());
        trav_raw.extend_from_slice(b"../etc");
        trav_raw.extend_from_slice(&(k1.len() as u16).to_le_bytes());
        trav_raw.extend_from_slice(k1.as_bytes());
        trav_raw.extend_from_slice(&(w1.len() as u64).to_le_bytes());
        trav_raw.extend_from_slice(&w1);
        let trav_err = decode_direct_cas_batch(&compress_raw_frame(&trav_raw)).unwrap_err();
        assert!(
            trav_err.to_string().contains("invalid direct-cas bucket"),
            "unexpected traversal error: {trav_err:#}"
        );
    }

    #[tokio::test]
    async fn s3_conditional_manifest_merge_retries_on_412_and_preserves_both_writers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let scope = "abababababababababababababababababababababababababababababababab";
        let initial_ent = DirectCasManifestEntry {
            bucket: "spm-mod".into(),
            key: "1111111111111111111111111111111111111111111111111111111111111111".into(),
            size_bytes: 100,
            blob_sha256: Some("aa".repeat(32)),
        };
        let concurrent_ent = DirectCasManifestEntry {
            bucket: "spm-mod".into(),
            key: "2222222222222222222222222222222222222222222222222222222222222222".into(),
            size_bytes: 200,
            blob_sha256: Some("bb".repeat(32)),
        };
        let our_ent = DirectCasManifestEntry {
            bucket: "spm-mod".into(),
            key: "3333333333333333333333333333333333333333333333333333333333333333".into(),
            size_bytes: 300,
            blob_sha256: Some("cc".repeat(32)),
        };

        struct MockS3State {
            etag: String,
            body: Vec<u8>,
            put_attempts: usize,
            seen_if_matches: Vec<Option<String>>,
            concurrent_injected: bool,
        }

        let initial_mf = DirectCasManifest {
            scope_key: scope.into(),
            updated_at: 1,
            entries: vec![initial_ent.clone()],
        };
        let concurrent_mf = DirectCasManifest {
            scope_key: scope.into(),
            updated_at: 2,
            entries: vec![initial_ent.clone(), concurrent_ent.clone()],
        };
        let concurrent_bytes = serde_json::to_vec(&concurrent_mf).unwrap();

        let state = Arc::new(StdMutex::new(MockS3State {
            etag: "\"etag-1\"".into(),
            body: serde_json::to_vec(&initial_mf).unwrap(),
            put_attempts: 0,
            seen_if_matches: Vec::new(),
            concurrent_injected: false,
        }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                let conc_bytes = concurrent_bytes.clone();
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
                    let first = lines.next().unwrap_or("");
                    let method = first.split_whitespace().next().unwrap_or("");
                    let mut content_len = 0usize;
                    let mut if_match: Option<String> = None;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            } else if k.eq_ignore_ascii_case("if-match") {
                                if_match = Some(v.trim().to_string());
                            }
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

                    match method {
                        "GET" => {
                            let (data, etag) = {
                                let g = st.lock().unwrap();
                                (g.body.clone(), g.etag.clone())
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&data).await;
                        }
                        "PUT" => {
                            let status = {
                                let mut g = st.lock().unwrap();
                                g.put_attempts += 1;
                                g.seen_if_matches.push(if_match.clone());
                                // Simulate a concurrent writer committing etag-2 right before our
                                // first PUT lands!
                                if !g.concurrent_injected {
                                    g.concurrent_injected = true;
                                    g.etag = "\"etag-2\"".into();
                                    g.body = conc_bytes;
                                }
                                if if_match.as_deref() == Some(g.etag.as_str()) {
                                    g.etag = format!("\"etag-{}\"", g.put_attempts + 2);
                                    g.body = body;
                                    "200 OK"
                                } else {
                                    "412 Precondition Failed"
                                }
                            };
                            let resp = format!(
                                "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                        _ => {}
                    }
                });
            }
        });

        let cli = DirectRemoteCasClient::new_with_s3(
            S3Config {
                endpoint: format!("http://{addr}"),
                region: "auto".into(),
                bucket: "cas-bkt".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
            },
            "team",
            false,
            4,
        )
        .unwrap();

        let res = cli
            .put_manifest_with_options(scope, vec![our_ent.clone()], true)
            .await
            .unwrap();
        assert_eq!(res.entry_count, 3);

        let final_mf = cli.get_manifest(scope).await.unwrap().unwrap();
        let keys: BTreeSet<String> = final_mf.entries.into_iter().map(|e| e.key).collect();
        assert!(keys.contains(&initial_ent.key));
        assert!(
            keys.contains(&concurrent_ent.key),
            "concurrent writer's entry must be preserved after 412 retry"
        );
        assert!(
            keys.contains(&our_ent.key),
            "our writer's entry must be preserved after 412 retry"
        );

        let g = state.lock().unwrap();
        assert_eq!(g.put_attempts, 2);
        assert_eq!(
            g.seen_if_matches,
            vec![Some("\"etag-1\"".into()), Some("\"etag-2\"".into())]
        );

        srv.abort();
    }
}
