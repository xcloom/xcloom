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
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn fast_proptest_config() -> ProptestConfig {
        ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    #[test]
    fn roundtrips_and_verifies_batch() {
        let p1 = b"import SwiftUI\nstruct ViewA {}\n".to_vec();
        let p2 = b"import Foundation\nlet x = 42\n".to_vec();
        let h1 = hex::encode(Sha256::digest(&p1));
        let h2 = hex::encode(Sha256::digest(&p2));
        let encoded =
            encode_blob_batch(&[(h1.clone(), p1.clone()), (h2.clone(), p2.clone())], 1).unwrap();
        let decoded = decode_blob_batch(&encoded).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], (h1, p1));
        assert_eq!(decoded[1], (h2, p2));
    }

    #[test]
    fn empty_batch_roundtrips_cleanly() {
        let encoded = encode_blob_batch(&[], 1).unwrap();
        let decoded = decode_blob_batch(&encoded).unwrap();
        assert!(decoded.is_empty());
    }

    #[test]
    fn rejects_invalid_digest_length_or_hex() {
        assert!(encode_blob_batch(&[("abcd".into(), vec![1, 2, 3])], 1).is_err());
        assert!(encode_blob_batch(&[("not-hex-string".into(), vec![1])], 1).is_err());
    }

    #[test]
    fn rejects_sha256_mismatch_on_tampered_payload() {
        let wrong_digest = hex::encode([0xAAu8; 32]);
        let encoded = encode_blob_batch(&[(wrong_digest, b"hello".to_vec())], 1).unwrap();
        let err = decode_blob_batch(&encoded).unwrap_err();
        assert!(err.to_string().contains("sha256 mismatch"));
    }

    #[test]
    fn enforces_max_item_and_decompressed_byte_limits() {
        let items: Vec<(String, Vec<u8>)> = (0..5u8)
            .map(|i| {
                let data = vec![i; 128];
                (hex::encode(Sha256::digest(&data)), data)
            })
            .collect();
        let encoded = encode_blob_batch(&items, 1).unwrap();

        // Item count limit triggered
        let err_items = decode_blob_batch_with_limits(&encoded, 3, 1024 * 1024).unwrap_err();
        assert!(err_items.to_string().contains("exceeds limit"));

        // Decompressed byte cap (Zstd-bomb guard) triggered cleanly in <1ms with tiny cap!
        let err_bytes = decode_blob_batch_with_limits(&encoded, 100, 256).unwrap_err();
        assert!(err_bytes.to_string().contains("safety limit"));
    }

    #[test]
    fn rejects_corrupt_magic_and_truncated_entries() {
        let mut bad_raw = Vec::new();
        bad_raw.extend_from_slice(b"BAD!");
        bad_raw.extend_from_slice(&0u32.to_le_bytes());
        let mut enc = zstd::Encoder::new(Vec::new(), 1).unwrap();
        enc.write_all(&bad_raw).unwrap();
        let compressed_bad = enc.finish().unwrap();
        assert!(decode_blob_batch(&compressed_bad).is_err());

        // Truncated entry payload
        let mut trunc_raw = Vec::new();
        trunc_raw.extend_from_slice(MAGIC);
        trunc_raw.extend_from_slice(&1u32.to_le_bytes());
        trunc_raw.extend_from_slice(&[0u8; 32]);
        trunc_raw.extend_from_slice(&500u64.to_le_bytes());
        trunc_raw.extend_from_slice(&[1, 2, 3]);
        let mut enc2 = zstd::Encoder::new(Vec::new(), 1).unwrap();
        enc2.write_all(&trunc_raw).unwrap();
        let compressed_trunc = enc2.finish().unwrap();
        assert!(decode_blob_batch(&compressed_trunc).is_err());
    }

    proptest! {
        #![proptest_config(fast_proptest_config())]

        #[test]
        fn prop_vxb1_batch_roundtrips_arbitrary_small_blobs(
            blobs in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..=256), 0..=8)
        ) {
            let keyed: Vec<(String, Vec<u8>)> = blobs
                .into_iter()
                .map(|b| (hex::encode(Sha256::digest(&b)), b))
                .collect();
            let encoded = encode_blob_batch(&keyed, 1).unwrap();
            let decoded = decode_blob_batch(&encoded).unwrap();
            prop_assert_eq!(decoded, keyed);
        }
    }
}
