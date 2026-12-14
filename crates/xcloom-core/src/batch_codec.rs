use anyhow::{bail, Result};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

const MAGIC: &[u8; 4] = b"VXB1";
const MAX_BATCH_ITEMS: usize = 100_000;
const MAX_DECOMPRESSED_BATCH_BYTES: usize = 512 * 1024 * 1024; // 512 MiB Zstd-bomb guard

/// Compress a slice of `(hex_sha256, bytes)` blobs into a single Zstd-compressed `VXB1` batch frame.
pub fn encode_blob_batch(items: &[(String, Vec<u8>)], zstd_level: i32) -> Result<Vec<u8>> {
    decode_and_encode_guard(items.len())?;
    let mut raw = Vec::new();
    raw.extend_from_slice(MAGIC);
    raw.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for (hex_digest, data) in items {
        let digest_bytes = hex::decode(hex_digest)?;
        if digest_bytes.len() != 32 {
            bail!("invalid sha256 digest length for {hex_digest}");
        }
        raw.extend_from_slice(&digest_bytes);
        raw.extend_from_slice(&(data.len() as u64).to_le_bytes());
        raw.extend_from_slice(data);
    }
    let mut enc = zstd::Encoder::new(Vec::new(), zstd_level)?;
    enc.write_all(&raw)?;
    Ok(enc.finish()?)
}

fn decode_and_encode_guard(count: usize) -> Result<()> {
    if count > MAX_BATCH_ITEMS {
        bail!("batch item count {count} exceeds limit {MAX_BATCH_ITEMS}");
    }
    Ok(())
}

/// Decompress and SHA-256-verify a `VXB1` Zstd batch frame into `(hex_sha256, bytes)` pairs.
pub fn decode_blob_batch(compressed: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    decode_blob_batch_with_limits(compressed, MAX_BATCH_ITEMS, MAX_DECOMPRESSED_BATCH_BYTES)
}

/// Decompress and SHA-256-verify a `VXB1` Zstd batch frame with configurable item and byte caps.
pub fn decode_blob_batch_with_limits(
    compressed: &[u8],
    max_items: usize,
    max_decompressed_bytes: usize,
) -> Result<Vec<(String, Vec<u8>)>> {
    let dec = zstd::Decoder::new(compressed)?;
    let mut raw = Vec::new();
    dec.take((max_decompressed_bytes.saturating_add(1)) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > max_decompressed_bytes {
        bail!(
            "decompressed VXB1 batch exceeds {} byte safety limit",
            max_decompressed_bytes
        );
    }

    if raw.len() < 8 || &raw[0..4] != MAGIC {
        bail!("invalid VXB1 batch header");
    }
    let count = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
    if count > max_items {
        bail!("batch item count {count} exceeds limit {max_items}");
    }

    let mut out = Vec::with_capacity(count);
    let mut pos = 8usize;
    for _ in 0..count {
        if pos + 40 > raw.len() {
            bail!("truncated VXB1 entry header at {pos}");
        }
        let expected_digest = &raw[pos..pos + 32];
        let len = u64::from_le_bytes(raw[pos + 32..pos + 40].try_into().unwrap()) as usize;
        pos += 40;
        if pos.saturating_add(len) > raw.len() {
            bail!("truncated VXB1 entry payload of {len} bytes at {pos}");
        }
        let payload = raw[pos..pos + len].to_vec();
        pos += len;

        let actual = Sha256::digest(&payload);
        if &actual[..] != expected_digest {
            bail!(
                "VXB1 batch sha256 mismatch: expected {}, got {}",
                hex::encode(expected_digest),
                hex::encode(actual)
            );
        }
        out.push((hex::encode(expected_digest), payload));
    }
    Ok(out)
}

#[cfg(test)]
#[path = "batch_codec_tests.rs"]
mod tests;
