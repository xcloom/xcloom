//! Reusable relay pair-code slot owned by one host key (`pclh_`).
//!
//! A `pcl_` claim is random and new on every `xcloom preview --live` run, so an app installed by
//! an earlier run names a claim the relay no longer holds. A host slot is derived from the Mac's
//! persistent P-256 host key, which every `.dev` build already carries as `XCLoomHostPubkey`, so
//! the app and every later run agree on it without storing anything:
//!
//! ```text
//! slot = "pclh_" + hex(SHA-256("xcloom-host-pair-slot-v1:" + host_pub_b64))[..32]
//! ```
//!
//! `host_pub_b64` is the padded standard base64 of the 65-byte X9.63 key (`0x04 || X || Y`),
//! re-encoded from the decoded bytes, so a URL-safe or unpadded spelling of the same key gives
//! the same slot. The relay replaces the record in a host slot only when the request carries
//! `host_sig`, an ECDSA P-256 SHA-256 signature by that key over
//! `"xcloom-pair-slot-v1\n" + claim_id + "\n" + code + "\n" + pair_url`, encoded as base64 of
//! the 64-byte IEEE P1363 `r || s` form (what WebCrypto `verify` takes).
//!
//! The Cloudflare Worker (`deploy/cloudflare-relay/src/pair_code.ts`) and the iOS runtime
//! (`hot_agent_pair_code.swift`) implement the same derivation; the shared vectors live in
//! `crates/xcloom-edge-relay/protocol/host-pair-slot-vectors.json`.

use super::*;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

/// Prefix of a host slot claim id.
pub const HOST_PAIR_SLOT_PREFIX: &str = "pclh_";
/// Lowercase hex digits after the prefix (the first 128 bits of the SHA-256).
pub const HOST_PAIR_SLOT_HEX: usize = 32;
/// Hashed in front of the host key to derive the slot.
pub const HOST_PAIR_SLOT_LABEL_V1: &str = "xcloom-host-pair-slot-v1:";
/// First line of the message the host signs to register a code in its slot.
pub const HOST_PAIR_SIG_LABEL_V1: &str = "xcloom-pair-slot-v1\n";
/// Bytes of an IEEE P1363 P-256 signature (`r || s`, 32 bytes each).
pub const HOST_PAIR_SIG_LEN: usize = 64;

/// `pclh_` followed by exactly 32 lowercase hex digits.
pub fn is_host_pair_slot_id(id: &str) -> bool {
    id.strip_prefix(HOST_PAIR_SLOT_PREFIX).is_some_and(|hex| {
        hex.len() == HOST_PAIR_SLOT_HEX
            && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// The slot of a host key given as its 65 X9.63 bytes.
pub fn derive_host_pair_slot(host_pub_x963: &[u8; X963_UNCOMPRESSED_LEN]) -> String {
    let mut h = Sha256::new();
    h.update(HOST_PAIR_SLOT_LABEL_V1.as_bytes());
    h.update(B64_STD.encode(host_pub_x963).as_bytes());
    let digest = hex::encode(h.finalize());
    format!("{HOST_PAIR_SLOT_PREFIX}{}", &digest[..HOST_PAIR_SLOT_HEX])
}

/// The slot of a host key in any base64 spelling `decode_b64_flexible` reads, or `None` when it
/// is not a P-256 point.
pub fn derive_host_pair_slot_b64(host_pub_b64: &str) -> Option<String> {
    TunnelKeyPair::parse_peer_public_key_x963_b64(host_pub_b64)
        .ok()
        .map(|(raw, _)| derive_host_pair_slot(&raw))
}

/// The exact bytes the host signs for one registration.
pub fn host_pair_slot_message(claim_id: &str, code: &str, pair_url: &str) -> Vec<u8> {
    [HOST_PAIR_SIG_LABEL_V1, claim_id, "\n", code, "\n", pair_url]
        .concat()
        .into_bytes()
}

impl TunnelKeyPair {
    /// The slot of this key.
    pub fn host_pair_slot(&self) -> String {
        derive_host_pair_slot(&self.public_key_x963())
    }

    /// `host_sig` for registering `code` and `pair_url` in `claim_id`: standard base64 of the
    /// 64-byte `r || s` ECDSA P-256 SHA-256 signature (RFC 6979 nonces, so deterministic).
    pub fn sign_host_pair_slot(&self, claim_id: &str, code: &str, pair_url: &str) -> String {
        let key = SigningKey::from(&self.secret);
        let sig: Signature = key.sign(&host_pair_slot_message(claim_id, code, pair_url));
        B64_STD.encode(sig.to_bytes())
    }
}

/// Whether `sig` (64 bytes, `r || s`) is the host key's signature over this registration. Both
/// low and high `s` verify, as in WebCrypto.
pub fn verify_host_pair_slot_sig(
    host_pub_x963: &[u8],
    claim_id: &str,
    code: &str,
    pair_url: &str,
    sig: &[u8],
) -> bool {
    if sig.len() != HOST_PAIR_SIG_LEN {
        return false;
    }
    let Ok(key) = VerifyingKey::from_sec1_bytes(host_pub_x963) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(sig) else {
        return false;
    };
    key.verify(&host_pair_slot_message(claim_id, code, pair_url), &sig)
        .is_ok()
}

#[cfg(test)]
#[path = "host_pair_slot_tests.rs"]
mod tests;
