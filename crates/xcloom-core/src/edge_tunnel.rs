use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use hmac::{Hmac, KeyInit, Mac};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::elliptic_curve::Generate;
use p256::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

#[path = "edge_tunnel_identity.rs"]
mod identity;
pub use identity::{
    host_keypair_from_secret_hex, normalize_tunnel_fingerprint, resolve_default_host_identity_path,
    resolve_default_trusted_devices_path, zeroize_bytes, zeroize_string, HostTunnelIdentity,
    RevokedDeviceEntry, TrustedDeviceEntry, TrustedDeviceLookup, TrustedDeviceRegistry,
};

mod cloudflared;
pub mod crash_report;
mod frame;
mod host_pair_slot;
mod keys;
mod pairing;
pub mod patch_chain;
mod payload;
mod relay;
mod session;

pub use cloudflared::{
    default_cloudflared_registry_dir, extract_trycloudflare_url,
    reap_orphaned_cloudflared_children, CloudflaredTunnelHandle,
};
pub use frame::{
    build_tunnel_aad, build_tunnel_nonce, ReplayWindow, TunnelDirection, TunnelFrameKind,
    TunnelRole,
};
pub use host_pair_slot::{
    derive_host_pair_slot, derive_host_pair_slot_b64, host_pair_slot_message, is_host_pair_slot_id,
    verify_host_pair_slot_sig, HOST_PAIR_SIG_LABEL_V1, HOST_PAIR_SIG_LEN, HOST_PAIR_SLOT_HEX,
    HOST_PAIR_SLOT_LABEL_V1, HOST_PAIR_SLOT_PREFIX,
};
pub use keys::{
    build_hkdf_salt, compute_chunk_id_hex, decode_b64_flexible, derive_chunk_mac_key,
    hkdf_sha256_32, TunnelKeyPair,
};
pub use pairing::{
    compute_pair_hmac_b64, compute_pair_hmac_b64_with_secret, compute_pair_hmac_bytes,
    compute_pair_hmac_bytes_with_secret, compute_pair_hmac_hex, compute_pair_hmac_hex_with_secret,
    compute_relay_pair_gate_bytes, compute_relay_pair_gate_hex, compute_relay_pair_verifier_hex,
    estimate_pair_secret_entropy_bits, generate_pair_secret, validate_pair_secret,
    verify_pair_hmac, verify_pair_hmac_with_secret, verify_relay_pair_gate, MAX_PAIR_SECRET_CHARS,
    MIN_PAIR_SECRET_CHARS, MIN_PAIR_SECRET_ENTROPY_BITS, RELAY_PAIR_GATE_LABEL_V1,
};
pub use payload::{
    compress_tunnel_payload, decompress_tunnel_payload, is_resource_patch_bytes, CompressedPayload,
    PayloadEncoding, TunnelPayloadMeta, RESOURCE_PATCH_BUNDLE_MAGIC,
    RESOURCE_STACK_FULL_ERROR_KIND,
};
pub use relay::{
    fingerprints_match, is_loopback_host, normalize_relay_base_url, relay_url_is_loopback,
    tunnel_key_fingerprint, CreateEdgeRoomRequest, CreateEdgeRoomResponse, EdgePollItem,
    EdgePollResponse, MissingChunksRequest, MissingChunksResponse, PairEdgeRoomRequest,
    PairEdgeRoomResponse, RelayHttpStatus,
};
pub use session::{
    ChunkUploadItem, ChunkedPayloadManifest, MultiChunkPushPlan, OpenedTunnelEnvelope,
    PersistedChunkBinding, PreparedTunnelPush, RawChunkSlice, SealedChunkRef, SealedTunnelPayload,
    TunnelEnvelope, TunnelSessionCrypto, TunnelSessionStateSnapshot,
};

type HmacSha256 = Hmac<Sha256>;

/// Payloads `<= 256 KiB` after compression are sealed inline in a single envelope (`part_idx = 0`).
pub const INLINE_MAX_COMPRESSED_BYTES: usize = 256 * 1024;
/// Payloads `> 256 KiB` after compression split into `512 KiB` compressed plaintext chunks.
pub const CHUNK_PLAINTEXT_BYTES: usize = 512 * 1024;
/// Hard upper bound on chunks per payload (`4096 * 512 KiB = 2 GiB`).
pub const MAX_CHUNKS: usize = 4_096;
/// Hard decompression output limit (`256 MiB`) guarding against crafted deflate bombs.
pub const MAX_RAW_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;
/// Maximum raw ciphertext size accepted for a single relay chunk (`600 KiB`).
pub const MAX_CHUNK_CIPHERTEXT_BYTES: usize = 600 * 1024;
/// Default HTTP/2 concurrent stream fan-out for chunk upload/download.
pub const PARALLEL_HTTP2_STREAMS: usize = 16;
/// Domain-separation info label for RFC 5869 HKDF-SHA256 session key derivation.
pub const HKDF_INFO_E2EE_V1: &[u8] = b"xcloom-e2ee-v1";
/// Domain-separation info label for deriving the room-scoped HMAC-SHA256 chunk-ID key via HKDF.
pub const HKDF_INFO_CHUNK_ID_V1: &[u8] = b"xcloom-e2ee-chunk-id-v1";
/// Uncompressed ANSI X9.63 / SEC1 P-256 public key byte length (`0x04 || X_32B || Y_32B`).
pub const X963_UNCOMPRESSED_LEN: usize = 65;
/// AES-256-GCM authentication tag length in bytes.
pub const AES_GCM_TAG_LEN: usize = 16;
/// AES-256-GCM nonce length in bytes.
pub const AES_GCM_NONCE_LEN: usize = 12;
/// Sliding anti-replay window width in sequence numbers.
pub const REPLAY_WINDOW_BITS: u64 = 128;
/// HTTP header carrying the per-room capability token on `/v1/edge/rooms/:room/...`.
pub const ROOM_TOKEN_HEADER: &str = "x-xcloom-room-token";

/// Constant-time byte slice equality check resistant to both content and length timing leaks.
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    crate::constant_time_eq(a, b)
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
#[path = "edge_tunnel_tests.rs"]
mod policy_tests;

#[cfg(test)]
#[path = "edge_tunnel_unit_tests.rs"]
mod tests;
