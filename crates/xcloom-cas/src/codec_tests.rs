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
fn x8_cas_and_kv_envelopes_roundtrip() {
    let refs = vec![vec![1, 2, 3], vec![9, 8, 7, 6]];
    let body = b"compiled swiftmodule bytes";
    let id = derive_x8_cas_id(body, &refs);
    let enc = encode_x8_cas_record(body, &refs);
    let (dec_body, dec_refs) = decode_x8_cas_record(&enc).unwrap();
    assert_eq!(dec_body, body);
    assert_eq!(dec_refs, refs);
    assert_eq!(derive_x8_cas_id(&dec_body, &dec_refs), id);

    let mut kv = HashMap::new();
    kv.insert("llvm.output".to_string(), vec![0xaa, 0xbb]);
    kv.insert("diag".to_string(), vec![]);
    let kv_enc = encode_x8_action_cache(&kv);
    let kv_dec = decode_x8_action_cache(&kv_enc).unwrap();
    assert_eq!(kv_dec, kv);
}

#[test]
fn derive_x8_cas_id_enforces_domain_and_boundary_separation() {
    let id_empty = derive_x8_cas_id(b"", &[]);
    assert_eq!(id_empty.len(), 32);

    // Moving bytes across payload/ref or ref/ref boundaries must never collide.
    let id_a = derive_x8_cas_id(b"abc", &[b"def".to_vec()]);
    let id_b = derive_x8_cas_id(b"abcdef", &[]);
    let id_c = derive_x8_cas_id(b"", &[b"abc".to_vec(), b"def".to_vec()]);
    let id_d = derive_x8_cas_id(b"", &[b"abcdef".to_vec()]);
    assert_ne!(id_a, id_b);
    assert_ne!(id_a, id_c);
    assert_ne!(id_c, id_d);
}

#[test]
fn decode_x8_cas_rejects_malformed_or_truncated_envelopes() {
    assert!(decode_x8_cas_record(b"short").is_err());
    assert!(decode_x8_cas_record(b"BADHDR\x00\x00\x00\x00\x00\x00\x00\x00").is_err());

    // Count exceeds MAX_REFS
    let mut huge_cnt = Vec::from(X8_CAS_HEADER.as_slice());
    huge_cnt.extend_from_slice(&(2_000_000u64).to_be_bytes());
    assert!(decode_x8_cas_record(&huge_cnt).is_err());

    // Truncated reference length header
    let mut trunc_len = Vec::from(X8_CAS_HEADER.as_slice());
    trunc_len.extend_from_slice(&1u64.to_be_bytes());
    trunc_len.extend_from_slice(&[0, 1, 2]);
    assert!(decode_x8_cas_record(&trunc_len).is_err());

    // Reference length exceeds remaining buffer
    let mut trunc_ref = Vec::from(X8_CAS_HEADER.as_slice());
    trunc_ref.extend_from_slice(&1u64.to_be_bytes());
    trunc_ref.extend_from_slice(&64u64.to_be_bytes());
    trunc_ref.extend_from_slice(b"only-ten!!");
    assert!(decode_x8_cas_record(&trunc_ref).is_err());
}

#[test]
fn decode_x8_action_cache_rejects_corrupt_headers_trailing_bytes_and_bad_utf8() {
    assert!(decode_x8_action_cache(b"X8KV").is_err());
    assert!(decode_x8_action_cache(b"WRONG\x00\x00\x00\x00\x00\x00\x00\x00").is_err());

    // Valid 0-entry KV followed by unexpected trailing byte
    let mut trailing = encode_x8_action_cache(&HashMap::new());
    trailing.push(0xff);
    assert!(decode_x8_action_cache(&trailing).is_err());

    // Invalid UTF-8 key
    let mut bad_utf8 = Vec::from(X8_KV_HEADER.as_slice());
    bad_utf8.extend_from_slice(&1u64.to_be_bytes());
    bad_utf8.extend_from_slice(&2u64.to_be_bytes());
    bad_utf8.extend_from_slice(&[0xff, 0xfe]);
    bad_utf8.extend_from_slice(&0u64.to_be_bytes());
    assert!(decode_x8_action_cache(&bad_utf8).is_err());

    // Adversarial u64::MAX / wrapping key & value lengths must return Err cleanly (never panic!)
    let mut wrap_klen = Vec::from(X8_KV_HEADER.as_slice());
    wrap_klen.extend_from_slice(&1u64.to_be_bytes());
    wrap_klen.extend_from_slice(&u64::MAX.to_be_bytes());
    wrap_klen.extend_from_slice(b"pad-bytes");
    assert!(decode_x8_action_cache(&wrap_klen).is_err());

    let mut over_max_klen = Vec::from(X8_KV_HEADER.as_slice());
    over_max_klen.extend_from_slice(&1u64.to_be_bytes());
    over_max_klen.extend_from_slice(&((MAX_KEY_LEN as u64) + 1).to_be_bytes());
    assert!(decode_x8_action_cache(&over_max_klen).is_err());

    let mut wrap_vlen = Vec::from(X8_KV_HEADER.as_slice());
    wrap_vlen.extend_from_slice(&1u64.to_be_bytes());
    wrap_vlen.extend_from_slice(&1u64.to_be_bytes());
    wrap_vlen.push(b'k');
    wrap_vlen.extend_from_slice(&(u64::MAX - 4).to_be_bytes());
    assert!(decode_x8_action_cache(&wrap_vlen).is_err());

    let mut over_max_vlen = Vec::from(X8_KV_HEADER.as_slice());
    over_max_vlen.extend_from_slice(&1u64.to_be_bytes());
    over_max_vlen.extend_from_slice(&1u64.to_be_bytes());
    over_max_vlen.push(b'k');
    over_max_vlen.extend_from_slice(&((MAX_VAL_LEN as u64) + 1).to_be_bytes());
    assert!(decode_x8_action_cache(&over_max_vlen).is_err());
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_x8_cas_record_roundtrip(
        payload in proptest::collection::vec(any::<u8>(), 0..=1024),
        refs in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..=64), 0..=8),
    ) {
        let enc = encode_x8_cas_record(&payload, &refs);
        let (dec_payload, dec_refs) = decode_x8_cas_record(&enc).unwrap();
        prop_assert_eq!(&dec_payload, &payload);
        prop_assert_eq!(&dec_refs, &refs);
        prop_assert_eq!(derive_x8_cas_id(&dec_payload, &dec_refs), derive_x8_cas_id(&payload, &refs));
    }

    #[test]
    fn prop_x8_kv_canonical_encoding_is_deterministic(
        pairs in proptest::collection::vec(("[a-z0-9_.-]{1,24}", proptest::collection::vec(any::<u8>(), 0..=128)), 0..=12),
    ) {
        let mut m1 = HashMap::new();
        for (k, v) in &pairs {
            m1.insert(k.clone(), v.clone());
        }
        let mut m2 = HashMap::new();
        for (k, _) in pairs.iter().rev() {
            if !m2.contains_key(k) {
                // Use exact final values from m1 in reverse insertion order
                m2.insert(k.clone(), m1[k].clone());
            }
        }
        let enc1 = encode_x8_action_cache(&m1);
        let enc2 = encode_x8_action_cache(&m2);
        prop_assert_eq!(&enc1, &enc2);
        let dec = decode_x8_action_cache(&enc1).unwrap();
        prop_assert_eq!(dec, m1);
    }
}
