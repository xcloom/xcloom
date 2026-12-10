//! Tunnel payload compression: raw RFC 1951 Deflate framing compatible with Apple
//! `Compression`, with bounded decompression.

use super::*;

/// Canonical 8-byte wire magic header for `XCLRP1` incremental resource-patch bundles.
pub const RESOURCE_PATCH_BUNDLE_MAGIC: &[u8; 8] = b"XCLRP1\0\0";

/// Typed device-side error kind returned when the resource overlay stack exceeds its layer count
/// or cumulative byte budget after superseding compaction.
pub const RESOURCE_STACK_FULL_ERROR_KIND: &str = "resource_stack_full";

/// True when `bytes` starts with an `XCLRP1\0\0` incremental resource-patch wire bundle header.
pub fn is_resource_patch_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && &bytes[..8] == RESOURCE_PATCH_BUNDLE_MAGIC
}

/// Wire compression mode compatible with Apple `Compression` (`COMPRESSION_ZLIB` `0x205` raw RFC 1951 deflate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PayloadEncoding {
    #[serde(rename = "deflate-raw")]
    DeflateRaw,
    #[serde(rename = "identity")]
    Identity,
}

impl PayloadEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeflateRaw => "deflate-raw",
            Self::Identity => "identity",
        }
    }
}

impl fmt::Display for PayloadEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelPayloadMeta {
    pub raw_len: usize,
    pub compressed_len: usize,
    pub plaintext_sha256: String,
    pub encoding: PayloadEncoding,
    /// Host patch generation, sealed with the payload metadata (AES-GCM authenticated). A device
    /// that persists the highest applied generation per room can refuse a replayed older patch.
    /// Absent on payloads that carry no generation (control messages, device-to-host frames).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// The hot-patch chain link this payload is (see [`super::patch_chain`]), sealed with the
    /// metadata. Absent on everything that is not a chain link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_chain: Option<super::patch_chain::PatchChainMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressedPayload {
    pub data: Vec<u8>,
    pub raw_len: usize,
    pub compressed_len: usize,
    pub plaintext_sha256: String,
    pub encoding: PayloadEncoding,
}

impl CompressedPayload {
    pub fn meta(&self) -> TunnelPayloadMeta {
        TunnelPayloadMeta {
            raw_len: self.raw_len,
            compressed_len: self.compressed_len,
            plaintext_sha256: self.plaintext_sha256.clone(),
            encoding: self.encoding,
            generation: None,
            patch_chain: None,
        }
    }

    pub fn decompress(&self) -> Result<Vec<u8>> {
        decompress_tunnel_payload(
            &self.data,
            self.raw_len,
            self.compressed_len,
            &self.plaintext_sha256,
            self.encoding,
        )
    }
}

/// Compress `raw` using raw RFC 1951 deflate (`flate2::write::DeflateEncoder`, NO `0x78` zlib header),
/// selecting `"deflate-raw"` iff compressed length `< 95%` of `raw.len()`, else `"identity"`.
pub fn compress_tunnel_payload(raw: &[u8]) -> Result<CompressedPayload> {
    if raw.len() > MAX_RAW_PAYLOAD_BYTES {
        bail!(
            "tunnel payload length {} exceeds maximum {} bytes",
            raw.len(),
            MAX_RAW_PAYLOAD_BYTES
        );
    }
    let plaintext_sha256 = hex::encode(Sha256::digest(raw));
    let raw_len = raw.len();
    if raw_len == 0 {
        return Ok(CompressedPayload {
            data: Vec::new(),
            raw_len: 0,
            compressed_len: 0,
            plaintext_sha256,
            encoding: PayloadEncoding::Identity,
        });
    }

    let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw)
        .context("encoding raw RFC 1951 deflate stream")?;
    let deflated = enc
        .finish()
        .context("finishing raw RFC 1951 deflate stream")?;

    if (deflated.len() as u128) * 100 < (raw_len as u128) * 95 {
        let compressed_len = deflated.len();
        Ok(CompressedPayload {
            data: deflated,
            raw_len,
            compressed_len,
            plaintext_sha256,
            encoding: PayloadEncoding::DeflateRaw,
        })
    } else {
        Ok(CompressedPayload {
            data: raw.to_vec(),
            raw_len,
            compressed_len: raw_len,
            plaintext_sha256,
            encoding: PayloadEncoding::Identity,
        })
    }
}

/// Decompress and verify SHA-256 of a tunnel payload encoded via `compress_tunnel_payload`.
pub fn decompress_tunnel_payload(
    encoded: &[u8],
    raw_len: usize,
    compressed_len: usize,
    plaintext_sha256: &str,
    encoding: PayloadEncoding,
) -> Result<Vec<u8>> {
    if raw_len > MAX_RAW_PAYLOAD_BYTES {
        bail!(
            "declared raw_len {} exceeds maximum {} bytes",
            raw_len,
            MAX_RAW_PAYLOAD_BYTES
        );
    }
    if encoded.len() != compressed_len {
        bail!(
            "compressed_len mismatch: header declared {}, actual {}",
            compressed_len,
            encoded.len()
        );
    }
    if !is_valid_sha256_hex(plaintext_sha256) {
        bail!("invalid plaintext_sha256 digest format");
    }

    let out = match encoding {
        PayloadEncoding::Identity => {
            if encoded.len() != raw_len {
                bail!(
                    "identity payload length mismatch: raw_len={}, encoded={}",
                    raw_len,
                    encoded.len()
                );
            }
            encoded.to_vec()
        }
        PayloadEncoding::DeflateRaw => {
            let cap = raw_len.min(4 * 1024 * 1024);
            let mut decoded = Vec::with_capacity(cap);
            let limit = (raw_len as u64).saturating_add(1);
            DeflateDecoder::new(encoded)
                .take(limit)
                .read_to_end(&mut decoded)
                .context("decoding raw RFC 1951 deflate stream")?;
            if decoded.len() != raw_len {
                bail!(
                    "deflate-raw decoded length mismatch: expected {}, got {}",
                    raw_len,
                    decoded.len()
                );
            }
            decoded
        }
    };

    let actual_sha = hex::encode(Sha256::digest(&out));
    let expected_sha = plaintext_sha256.to_ascii_lowercase();
    if !constant_time_eq_bytes(actual_sha.as_bytes(), expected_sha.as_bytes()) {
        bail!(
            "tunnel payload sha256 mismatch: expected {}, got {}",
            expected_sha,
            actual_sha
        );
    }
    Ok(out)
}
