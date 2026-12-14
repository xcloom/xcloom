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
#[path = "codec_tests.rs"]
mod tests;
