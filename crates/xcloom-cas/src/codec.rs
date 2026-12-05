use anyhow::{bail, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const X8_CAS_HEADER: &[u8; 6] = b"X8CAS\x01";
pub const X8_KV_HEADER: &[u8; 5] = b"X8KV\x01";

pub const MAX_REFS: usize = 1_000_000;
pub const MAX_REF_LEN: usize = 1024 * 1024;
pub const MAX_KV_ENTRIES: usize = 1_000_000;
pub const MAX_KEY_LEN: usize = 16 * 1024 * 1024;
pub const MAX_VAL_LEN: usize = 256 * 1024 * 1024;

/// Exact X8-compatible CASDataID: `SHA256("X8-CAS-v1" || payload || u64_be(refs.len()) || [u64_be(r.len()) || r]...)`.
pub fn derive_x8_cas_id(payload: &[u8], references: &[Vec<u8>]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"X8-CAS-v1");
    hasher.update(payload);
    hasher.update((references.len() as u64).to_be_bytes());
    for r in references {
        hasher.update((r.len() as u64).to_be_bytes());
        hasher.update(r);
    }
    hasher.finalize().to_vec()
}

pub fn encode_x8_cas_record(payload: &[u8], references: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + 8 + references.len() * 40 + payload.len());
    out.extend_from_slice(X8_CAS_HEADER);
    out.extend_from_slice(&(references.len() as u64).to_be_bytes());
    for r in references {
        out.extend_from_slice(&(r.len() as u64).to_be_bytes());
        out.extend_from_slice(r);
    }
    out.extend_from_slice(payload);
    out
}

pub fn decode_x8_cas_record(data: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    if data.len() < 14 || &data[0..6] != X8_CAS_HEADER {
        bail!("invalid X8CAS envelope header");
    }
    let count_u64 = u64::from_be_bytes(data[6..14].try_into().unwrap());
    let count = usize::try_from(count_u64)
        .ok()
        .filter(|&c| c <= MAX_REFS)
        .ok_or_else(|| anyhow::anyhow!("X8CAS reference count {count_u64} exceeds limit"))?;
    let mut pos = 14usize;
    let mut refs = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        if pos.checked_add(8).is_none_or(|end| end > data.len()) {
            bail!("truncated X8CAS reference length");
        }
        let rlen_u64 = u64::from_be_bytes(data[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let rlen = usize::try_from(rlen_u64)
            .ok()
            .filter(|&l| l <= MAX_REF_LEN)
            .ok_or_else(|| anyhow::anyhow!("invalid X8CAS reference length {rlen_u64}"))?;
        let r_end = pos
            .checked_add(rlen)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| anyhow::anyhow!("invalid X8CAS reference length {rlen}"))?;
        refs.push(data[pos..r_end].to_vec());
        pos = r_end;
    }
    let payload = data[pos..].to_vec();
    Ok((payload, refs))
}

pub fn encode_x8_action_cache(entries: &HashMap<String, Vec<u8>>) -> Vec<u8> {
    let mut sorted: Vec<(&String, &Vec<u8>)> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = Vec::new();
    out.extend_from_slice(X8_KV_HEADER);
    out.extend_from_slice(&(sorted.len() as u64).to_be_bytes());
    for (k, v) in sorted {
        let kb = k.as_bytes();
        out.extend_from_slice(&(kb.len() as u64).to_be_bytes());
        out.extend_from_slice(kb);
        out.extend_from_slice(&(v.len() as u64).to_be_bytes());
        out.extend_from_slice(v);
    }
    out
}

pub fn decode_x8_action_cache(data: &[u8]) -> Result<HashMap<String, Vec<u8>>> {
    if data.len() < 13 || &data[0..5] != X8_KV_HEADER {
        bail!("invalid X8KV envelope header");
    }
    let count_u64 = u64::from_be_bytes(data[5..13].try_into().unwrap());
    let count = usize::try_from(count_u64)
        .ok()
        .filter(|&c| c <= MAX_KV_ENTRIES)
        .ok_or_else(|| anyhow::anyhow!("X8KV entry count {count_u64} exceeds limit"))?;
    let mut pos = 13usize;
    let mut map = HashMap::with_capacity(count.min(256));
    for _ in 0..count {
        if pos.checked_add(8).is_none_or(|end| end > data.len()) {
            bail!("truncated X8KV key length");
        }
        let klen_u64 = u64::from_be_bytes(data[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let klen = usize::try_from(klen_u64)
            .ok()
            .filter(|&l| l <= MAX_KEY_LEN)
            .ok_or_else(|| anyhow::anyhow!("X8KV key length {klen_u64} exceeds MAX_KEY_LEN"))?;
        let k_end = pos
            .checked_add(klen)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| anyhow::anyhow!("truncated X8KV key bytes"))?;
        let key = std::str::from_utf8(&data[pos..k_end])?.to_string();
        pos = k_end;

        if pos.checked_add(8).is_none_or(|end| end > data.len()) {
            bail!("truncated X8KV value length");
        }
        let vlen_u64 = u64::from_be_bytes(data[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let vlen = usize::try_from(vlen_u64)
            .ok()
            .filter(|&l| l <= MAX_VAL_LEN)
            .ok_or_else(|| anyhow::anyhow!("X8KV value length {vlen_u64} exceeds MAX_VAL_LEN"))?;
        let v_end = pos
            .checked_add(vlen)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| anyhow::anyhow!("truncated X8KV value bytes"))?;
        let val = data[pos..v_end].to_vec();
        pos = v_end;
        map.insert(key, val);
    }
    if pos != data.len() {
        bail!("trailing bytes in X8KV envelope");
    }
    Ok(map)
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
}
