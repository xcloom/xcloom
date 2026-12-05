//! Key material: HKDF-SHA256 derivation, chunk MAC keys and IDs, base64 decoding,
//! the ephemeral P-256 ECDH keypair, and the HKDF salt layout.

use super::*;

/// RFC 5869 `HKDF-SHA256` deriving an exact 32-byte symmetric key (`HKDF-Extract` + `HKDF-Expand`).
pub fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let salt_opt = (!salt.is_empty()).then_some(salt);
    let hk = hkdf::Hkdf::<Sha256>::new(salt_opt, ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out)
        .expect("32-byte HKDF-SHA256 output is always within RFC 5869 limit");
    out
}

/// Derive the room-scoped 32-byte HMAC-SHA256 key used to blind chunk IDs
/// (`HKDF-SHA256(salt = room_id, ikm = session_key, info = "xcloom-e2ee-chunk-id-v1")`).
pub fn derive_chunk_mac_key(session_key: &[u8; 32], room_id: &str) -> [u8; 32] {
    hkdf_sha256_32(room_id.as_bytes(), session_key, HKDF_INFO_CHUNK_ID_V1)
}

/// Compute a room-keyed chunk identifier `hex(HMAC-SHA256(chunk_mac_key, chunk_plaintext))`.
/// Unlike bare `SHA-256(chunk)`, chunk IDs are unlinkable across rooms and resist content confirmation.
pub fn compute_chunk_id_hex(chunk_mac_key: &[u8; 32], chunk_plaintext: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(chunk_mac_key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(chunk_plaintext);
    hex::encode(mac.finalize().into_bytes())
}

pub fn decode_b64_flexible(s: &str) -> Result<Vec<u8>> {
    let trimmed = s.trim();
    B64_STD
        .decode(trimmed)
        .or_else(|_| B64_URL.decode(trimmed))
        .or_else(|_| {
            let no_pad = trimmed.trim_end_matches('=');
            B64_URL.decode(no_pad)
        })
        .context("invalid base64 encoding")
}

/// Ephemeral P-256 ECDH keypair using 65-byte uncompressed SEC1 (`0x04 || X || Y`),
/// matching Apple `CryptoKit` `P256.KeyAgreement.PublicKey.x963Representation`.
#[derive(Clone)]
pub struct TunnelKeyPair {
    pub(super) secret: SecretKey,
}

impl fmt::Debug for TunnelKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelKeyPair")
            .field("public_key_x963_b64", &self.public_key_x963_b64())
            .finish_non_exhaustive()
    }
}

impl TunnelKeyPair {
    pub fn generate() -> Self {
        let secret = SecretKey::random(&mut rand::rngs::OsRng);
        Self { secret }
    }

    pub fn from_secret_scalar_bytes(scalar_be: &[u8; 32]) -> Result<Self> {
        let secret = SecretKey::from_slice(scalar_be)
            .map_err(|e| anyhow!("invalid P-256 secret scalar: {e}"))?;
        Ok(Self { secret })
    }

    pub fn public_key_x963(&self) -> [u8; X963_UNCOMPRESSED_LEN] {
        let ep = self.secret.public_key().to_encoded_point(false);
        let bytes = ep.as_bytes();
        debug_assert_eq!(bytes.len(), X963_UNCOMPRESSED_LEN);
        debug_assert_eq!(bytes[0], 0x04);
        let mut out = [0u8; X963_UNCOMPRESSED_LEN];
        out.copy_from_slice(bytes);
        out
    }

    pub fn public_key_x963_b64(&self) -> String {
        B64_STD.encode(self.public_key_x963())
    }

    pub fn parse_peer_public_key_x963(bytes: &[u8]) -> Result<PublicKey> {
        if bytes.len() != X963_UNCOMPRESSED_LEN || bytes[0] != 0x04 {
            bail!(
                "expected 65-byte uncompressed P-256 SEC1/x963 public key (0x04 || X || Y), got {} bytes",
                bytes.len()
            );
        }
        PublicKey::from_sec1_bytes(bytes)
            .map_err(|e| anyhow!("invalid P-256 curve point in x963 public key: {e}"))
    }

    pub fn parse_peer_public_key_x963_b64(
        b64: &str,
    ) -> Result<([u8; X963_UNCOMPRESSED_LEN], PublicKey)> {
        let raw = decode_b64_flexible(b64)?;
        let pk = Self::parse_peer_public_key_x963(&raw)?;
        let mut fixed = [0u8; X963_UNCOMPRESSED_LEN];
        fixed.copy_from_slice(&raw);
        Ok((fixed, pk))
    }

    pub fn derive_session_key(&self, peer_pubkey_x963: &[u8], room_id: &str) -> Result<[u8; 32]> {
        self.derive_session_key_with_secret(peer_pubkey_x963, room_id, None)
    }

    pub fn derive_session_key_with_secret(
        &self,
        peer_pubkey_x963: &[u8],
        room_id: &str,
        pair_secret: Option<&str>,
    ) -> Result<[u8; 32]> {
        if room_id.is_empty() {
            bail!("room_id must not be empty for HKDF salt");
        }
        let peer_pk = Self::parse_peer_public_key_x963(peer_pubkey_x963)?;
        let shared =
            p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), peer_pk.as_affine());
        let salt = build_hkdf_salt(room_id, pair_secret);
        Ok(hkdf_sha256_32(
            &salt,
            &shared.raw_secret_bytes()[..],
            HKDF_INFO_E2EE_V1,
        ))
    }

    pub fn derive_session(
        &self,
        role: TunnelRole,
        peer_pubkey_x963: &[u8],
        room_id: &str,
    ) -> Result<TunnelSessionCrypto> {
        self.derive_session_with_secret(role, peer_pubkey_x963, room_id, None)
    }

    pub fn derive_session_with_secret(
        &self,
        role: TunnelRole,
        peer_pubkey_x963: &[u8],
        room_id: &str,
        pair_secret: Option<&str>,
    ) -> Result<TunnelSessionCrypto> {
        let key = self.derive_session_key_with_secret(peer_pubkey_x963, room_id, pair_secret)?;
        TunnelSessionCrypto::from_key(role, room_id.to_string(), key)
    }
}

/// Build the canonical HKDF-SHA256 salt: `room_id` when `pair_secret` is absent/empty, or
/// `room_id || 0x00 || pair_secret` when `pair_secret` is non-empty.
pub fn build_hkdf_salt(room_id: &str, pair_secret: Option<&str>) -> Vec<u8> {
    match pair_secret.map(str::trim).filter(|s| !s.is_empty()) {
        Some(sec) => {
            let mut salt = Vec::with_capacity(room_id.len() + 1 + sec.len());
            salt.extend_from_slice(room_id.as_bytes());
            salt.push(0u8);
            salt.extend_from_slice(sec.as_bytes());
            salt
        }
        None => room_id.as_bytes().to_vec(),
    }
}
