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
