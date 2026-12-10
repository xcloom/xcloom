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
    fn rfc5869_hkdf_sha256_official_test_vector_exact() {
        // RFC 5869 Appendix A.1 Test Case 1 (32-byte prefix of OKM)
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = hkdf_sha256_32(&salt, &ikm, &info);
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }

    #[test]
    fn p256_x963_ecdh_key_agreement_matches_symmetric_derivation_and_rejects_bad_points() {
        let host_scalar = [0x11u8; 32];
        let dev_scalar = [0x22u8; 32];
        let host_kp = TunnelKeyPair::from_secret_scalar_bytes(&host_scalar).unwrap();
        let dev_kp = TunnelKeyPair::from_secret_scalar_bytes(&dev_scalar).unwrap();

        let host_x963 = host_kp.public_key_x963();
        let dev_x963 = dev_kp.public_key_x963();
        assert_eq!(host_x963.len(), 65);
        assert_eq!(host_x963[0], 0x04);
        assert_eq!(dev_x963.len(), 65);
        assert_eq!(dev_x963[0], 0x04);

        let k_host = host_kp.derive_session_key(&dev_x963, "rm_alpha").unwrap();
        let k_dev = dev_kp.derive_session_key(&host_x963, "rm_alpha").unwrap();
        assert_eq!(k_host, k_dev);

        // Room salt domain isolation
        let k_other_room = host_kp.derive_session_key(&dev_x963, "rm_beta").unwrap();
        assert_ne!(k_host, k_other_room);

        // Reject compressed 33-byte SEC1, wrong prefix, or off-curve point
        assert!(TunnelKeyPair::parse_peer_public_key_x963(&host_x963[..33]).is_err());
        let mut bad_prefix = host_x963;
        bad_prefix[0] = 0x02;
        assert!(TunnelKeyPair::parse_peer_public_key_x963(&bad_prefix).is_err());
        let mut off_curve = host_x963;
        off_curve[64] ^= 0x01;
        assert!(TunnelKeyPair::parse_peer_public_key_x963(&off_curve).is_err());
    }

    #[test]
    fn aes256_gcm_deterministic_nonce_and_aad_wire_layout_exact() {
        let nonce = build_tunnel_nonce(
            TunnelDirection::HostToDevice,
            TunnelFrameKind::ChunkData,
            0x0205,
            0x0102_0304_0506_0708,
        );
        assert_eq!(
            nonce,
            [0x01, 0x03, 0x02, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        );
        let aad = build_tunnel_aad(
            "rm_test",
            TunnelDirection::HostToDevice,
            TunnelFrameKind::ChunkData,
            7,
            2,
        );
        assert_eq!(aad, "rm_test:1:3:7:2");

        let host_kp = TunnelKeyPair::from_secret_scalar_bytes(&[0x31; 32]).unwrap();
        let dev_kp = TunnelKeyPair::from_secret_scalar_bytes(&[0x42; 32]).unwrap();
        let host_sess = host_kp
            .derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), "rm_vec")
            .unwrap();
        let mut dev_sess = dev_kp
            .derive_session(TunnelRole::Device, &host_kp.public_key_x963(), "rm_vec")
            .unwrap();

        let msg = b"hello-cryptokit-wire";
        let ct = host_sess
            .seal_frame_with_seq(TunnelFrameKind::Inline, 1, 0, msg)
            .unwrap();
        assert_eq!(ct.len(), msg.len() + AES_GCM_TAG_LEN);

        // Tampered AAD component (wrong part_idx or wrong seq) must fail AEAD open
        assert!(dev_sess
            .open_frame_checked(
                TunnelDirection::HostToDevice,
                TunnelFrameKind::Inline,
                1,
                1,
                &ct
            )
            .is_err());
        let opened = dev_sess
            .open_frame_checked(
                TunnelDirection::HostToDevice,
                TunnelFrameKind::Inline,
                1,
                0,
                &ct,
            )
            .unwrap();
        assert_eq!(opened, msg);
    }

    #[test]
    fn raw_rfc1951_deflate_has_no_zlib_header_and_selects_identity_above_95_percent() {
        let repetitive = b"ViewModifier(padding: 16, cornerRadius: 12)\n".repeat(128);
        let comp = compress_tunnel_payload(&repetitive).unwrap();
        assert_eq!(comp.encoding, PayloadEncoding::DeflateRaw);
        assert!(comp.compressed_len < (repetitive.len() * 95) / 100);
        // Raw RFC 1951 deflate MUST NOT start with 2-byte zlib header (0x78 0x01 / 0x78 0x9c / 0x78 0xda)
        assert!(
            !(comp.data.len() >= 2
                && comp.data[0] == 0x78
                && matches!(comp.data[1], 0x01 | 0x5e | 0x9c | 0xda)),
            "stream unexpectedly emitted zlib wrapper header"
        );
        assert_eq!(comp.decompress().unwrap(), repetitive);

        // Pseudo-random incompressible bytes (>= 95% of raw_len) must choose "identity"
        let mut high_entropy = vec![0u8; 4096];
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for b in &mut high_entropy {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xff) as u8;
        }
        let id_comp = compress_tunnel_payload(&high_entropy).unwrap();
        assert_eq!(id_comp.encoding, PayloadEncoding::Identity);
        assert_eq!(id_comp.data, high_entropy);
        assert_eq!(id_comp.decompress().unwrap(), high_entropy);

        // Empty payload -> identity
        let empty_comp = compress_tunnel_payload(b"").unwrap();
        assert_eq!(empty_comp.encoding, PayloadEncoding::Identity);
        assert_eq!(empty_comp.decompress().unwrap(), b"");
    }

    #[test]
    fn decompress_rejects_sha256_mismatch_and_deflate_bomb_overflow() {
        let zeros = vec![0u8; 64 * 1024];
        let comp = compress_tunnel_payload(&zeros).unwrap();
        assert_eq!(comp.encoding, PayloadEncoding::DeflateRaw);

        // Claiming a smaller raw_len than actual decompressed output triggers bounded .take(raw_len + 1) abort
        let err = decompress_tunnel_payload(
            &comp.data,
            1024,
            comp.compressed_len,
            &comp.plaintext_sha256,
            PayloadEncoding::DeflateRaw,
        )
        .unwrap_err();
        assert!(err.to_string().contains("decoded length mismatch"));

        // Corrupted sha256 rejected
        let bad_sha = "0".repeat(64);
        assert!(decompress_tunnel_payload(
            &comp.data,
            comp.raw_len,
            comp.compressed_len,
            &bad_sha,
            PayloadEncoding::DeflateRaw,
        )
        .is_err());
    }

    #[test]
    fn anti_replay_window_rejects_seq_zero_duplicates_stale_and_unauthenticated_window_poisoning() {
        let host_kp = TunnelKeyPair::generate();
        let dev_kp = TunnelKeyPair::generate();
        let host = host_kp
            .derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), "rm_replay")
            .unwrap();
        let mut dev = dev_kp
            .derive_session(TunnelRole::Device, &host_kp.public_key_x963(), "rm_replay")
            .unwrap();

        // seq == 0 rejected on both seal and open
        assert!(host
            .seal_frame_with_seq(TunnelFrameKind::Inline, 0, 0, b"bad")
            .is_err());
        assert!(dev
            .open_frame_checked(
                TunnelDirection::HostToDevice,
                TunnelFrameKind::Inline,
                0,
                0,
                &[0u8; 32]
            )
            .is_err());

        // Forged unauthenticated frame claiming seq = 500_000 MUST NOT advance dev's replay window!
        assert!(dev
            .open_frame_checked(
                TunnelDirection::HostToDevice,
                TunnelFrameKind::Inline,
                500_000,
                0,
                &[0xAA; 32]
            )
            .is_err());
        assert_eq!(dev.rx_highest_seq(), 0);

        // Out-of-order valid frames within 128-bit window succeed once each
        let f5 = host
            .seal_frame_with_seq(TunnelFrameKind::Inline, 5, 0, b"five")
            .unwrap();
        let f3 = host
            .seal_frame_with_seq(TunnelFrameKind::Inline, 3, 0, b"three")
            .unwrap();
        let f200 = host
            .seal_frame_with_seq(TunnelFrameKind::Inline, 200, 0, b"two-hundred")
            .unwrap();
        let f1 = host
            .seal_frame_with_seq(TunnelFrameKind::Inline, 1, 0, b"one")
            .unwrap();

        assert_eq!(
            dev.open_frame_checked(
                TunnelDirection::HostToDevice,
                TunnelFrameKind::Inline,
                5,
                0,
                &f5
            )
            .unwrap(),
            b"five"
        );
        assert_eq!(
            dev.open_frame_checked(
                TunnelDirection::HostToDevice,
                TunnelFrameKind::Inline,
                3,
                0,
                &f3
            )
            .unwrap(),
            b"three"
        );
        // Duplicate seq == 3 rejected!
        assert!(dev
            .open_frame_checked(
                TunnelDirection::HostToDevice,
                TunnelFrameKind::Inline,
                3,
                0,
                &f3
            )
            .is_err());

        // Advance window to 200 -> seq == 1 is now > 128 behind and rejected as stale!
        assert_eq!(
            dev.open_frame_checked(
                TunnelDirection::HostToDevice,
                TunnelFrameKind::Inline,
                200,
                0,
                &f200
            )
            .unwrap(),
            b"two-hundred"
        );
        assert!(dev
            .open_frame_checked(
                TunnelDirection::HostToDevice,
                TunnelFrameKind::Inline,
                1,
                0,
                &f1
            )
            .is_err());
    }

    #[test]
    fn cross_direction_reflection_attack_rejected() {
        let host_kp = TunnelKeyPair::generate();
        let dev_kp = TunnelKeyPair::generate();
        let mut host = host_kp
            .derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), "rm_reflect")
            .unwrap();
        let mut dev = dev_kp
            .derive_session(TunnelRole::Device, &host_kp.public_key_x963(), "rm_reflect")
            .unwrap();

        let sealed_h2d = host.seal_payload(b"reload_patch_1").unwrap();
        // Reflecting HostToDevice envelope back to Host must fail immediately
        let err = host
            .open_payload(&sealed_h2d.envelope, |_| unreachable!())
            .unwrap_err();
        assert!(err.to_string().contains("cross-direction"));

        // Reflecting DeviceToHost envelope back to Device must also fail immediately
        let sealed_d2h = dev.seal_payload(b"ack_patch_1").unwrap();
        let err2 = dev
            .open_payload(&sealed_d2h.envelope, |_| unreachable!())
            .unwrap_err();
        assert!(err2.to_string().contains("cross-direction"));
    }

    #[test]
    fn inline_256kib_boundary_vs_512kib_multichunk_boundary_and_metadata_tamper_rejection() {
        let host_kp = TunnelKeyPair::generate();
        let dev_kp = TunnelKeyPair::generate();
        let mut host = host_kp
            .derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), "rm_bound")
            .unwrap();
        let mut dev = dev_kp
            .derive_session(TunnelRole::Device, &host_kp.public_key_x963(), "rm_bound")
            .unwrap();

        // Deterministic incompressible buffer of exact 256 KiB -> Inline (0 chunk uploads)
        let mut buf = vec![0u8; INLINE_MAX_COMPRESSED_BYTES + 8];
        let mut s = 0x1234_5678_9abc_def0u64;
        for chunk8 in buf.as_chunks_mut::<8>().0 {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *chunk8 = s.to_le_bytes();
        }

        let exact_256k = &buf[..INLINE_MAX_COMPRESSED_BYTES];
        let sealed_inline = host.seal_payload(exact_256k).unwrap();
        assert_eq!(sealed_inline.envelope.frame_kind, TunnelFrameKind::Inline);
        assert_eq!(sealed_inline.uploads.len(), 0);

        // Tampering with encrypted InlineMeta ciphertext must be caught by AEAD without advancing replay
        let mut tampered = sealed_inline.envelope.clone();
        let mut meta_ct =
            decode_b64_flexible(tampered.meta_ciphertext_b64.as_deref().unwrap()).unwrap();
        *meta_ct.last_mut().unwrap() ^= 0x01;
        tampered.meta_ciphertext_b64 = Some(B64_STD.encode(meta_ct));
        assert!(dev.open_payload(&tampered, |_| unreachable!()).is_err());
        // Replay window must NOT have committed failed seq 1!
        let opened_inline = dev
            .open_payload(&sealed_inline.envelope, |_| unreachable!())
            .unwrap();
        assert_eq!(opened_inline, exact_256k);

        // 256 KiB + 1 incompressible bytes -> ChunkedManifest with 1 chunk upload
        let over_256k = &buf[..INLINE_MAX_COMPRESSED_BYTES + 1];
        let sealed_chunked = host.seal_payload(over_256k).unwrap();
        assert_eq!(
            sealed_chunked.envelope.frame_kind,
            TunnelFrameKind::ChunkedManifest
        );
        assert_eq!(sealed_chunked.uploads.len(), 1);
        let map: HashMap<String, Vec<u8>> = sealed_chunked
            .uploads
            .into_iter()
            .map(|u| (u.chunk_id, u.ciphertext))
            .collect();
        let opened_chunked = dev
            .open_payload(&sealed_chunked.envelope, |cid| {
                map.get(cid).cloned().ok_or_else(|| anyhow!("missing"))
            })
            .unwrap();
        assert_eq!(opened_chunked, over_256k);
    }

    #[test]
    fn multichunk_cross_push_deduplication_and_lru_eviction_reseal() {
        let host_kp = TunnelKeyPair::generate();
        let dev_kp = TunnelKeyPair::generate();
        let mut host = host_kp
            .derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), "rm_dedup")
            .unwrap();
        let mut dev = dev_kp
            .derive_session(TunnelRole::Device, &host_kp.public_key_x963(), "rm_dedup")
            .unwrap();

        // Build incompressible 512 KiB head chunk + two 4 KiB tail chunks (fast 8-byte word fill)
        let make_block = |len: usize, seed: u64| -> Vec<u8> {
            let mut v = vec![0u8; len];
            let mut x = seed;
            for chunk8 in v.as_chunks_mut::<8>().0 {
                x = x.wrapping_mul(2862933555777941757).wrapping_add(3037000493);
                *chunk8 = x.to_le_bytes();
            }
            v
        };
        let b0 = make_block(CHUNK_PLAINTEXT_BYTES, 101);
        let b1 = make_block(64, 202);
        let b1_mod = make_block(64, 999);

        let mut push1_raw = Vec::with_capacity(b0.len() + b1.len());
        push1_raw.extend_from_slice(&b0);
        push1_raw.extend_from_slice(&b1);

        let mut relay_cache: HashMap<String, Vec<u8>> = HashMap::new();
        let sealed1 = host.seal_payload(&push1_raw).unwrap();
        assert_eq!(sealed1.total_chunks, 2);
        assert_eq!(sealed1.uploads.len(), 2);
        assert_eq!(sealed1.deduplicated_chunks, 0);
        for u in sealed1.uploads {
            relay_cache.insert(u.chunk_id, u.ciphertext);
        }
        assert_eq!(
            dev.open_payload(&sealed1.envelope, |id| {
                relay_cache.get(id).cloned().ok_or_else(|| anyhow!("404"))
            })
            .unwrap(),
            push1_raw
        );

        // Push 2 modifies ONLY the 4 KiB tail -> 512 KiB b0 chunk deduplicates (only 1 upload!)
        let mut push2_raw = Vec::with_capacity(b0.len() + b1_mod.len());
        push2_raw.extend_from_slice(&b0);
        push2_raw.extend_from_slice(&b1_mod);

        let PreparedTunnelPush::MultiChunk(plan2) = host.prepare_push(&push2_raw).unwrap() else {
            panic!("expected MultiChunk");
        };
        let missing2: HashSet<String> = plan2
            .unique_chunk_ids()
            .into_iter()
            .filter(|id| !relay_cache.contains_key(id))
            .collect();
        assert_eq!(missing2.len(), 1);
        let sealed2 = host
            .finalize_multichunk_push(plan2, Some(&missing2))
            .unwrap();
        assert_eq!(sealed2.uploads.len(), 1);
        assert_eq!(sealed2.deduplicated_chunks, 1);
        for u in sealed2.uploads {
            let ct_len = u.ciphertext.len();
            relay_cache.insert(u.chunk_id.clone(), u.ciphertext);
            host.mark_chunk_uploaded(
                u.chunk_id,
                PersistedChunkBinding {
                    sealed_seq: sealed2.envelope.seq,
                    sealed_part_idx: u.part_idx,
                    ciphertext_len: ct_len,
                },
            );
        }
        assert_eq!(
            dev.open_payload(&sealed2.envelope, |id| {
                relay_cache.get(id).cloned().ok_or_else(|| anyhow!("404"))
            })
            .unwrap(),
            push2_raw
        );

        // Simulate relay LRU evicting b1_mod's chunk -> Push 3 re-seals evicted chunk under seq=3!
        let evicted_id = host.chunk_id_for_slice(&b1_mod);
        relay_cache.remove(&evicted_id);
        let PreparedTunnelPush::MultiChunk(plan3) = host.prepare_push(&push2_raw).unwrap() else {
            panic!("expected MultiChunk");
        };
        let missing3: HashSet<String> = plan3
            .unique_chunk_ids()
            .into_iter()
            .filter(|id| !relay_cache.contains_key(id))
            .collect();
        assert_eq!(missing3.len(), 1);
        let sealed3 = host
            .finalize_multichunk_push(plan3, Some(&missing3))
            .unwrap();
        assert_eq!(sealed3.uploads.len(), 1);
        for u in sealed3.uploads {
            let ct_len = u.ciphertext.len();
            relay_cache.insert(u.chunk_id.clone(), u.ciphertext);
            host.mark_chunk_uploaded(
                u.chunk_id,
                PersistedChunkBinding {
                    sealed_seq: sealed3.envelope.seq,
                    sealed_part_idx: u.part_idx,
                    ciphertext_len: ct_len,
                },
            );
        }
        assert_eq!(
            dev.open_payload(&sealed3.envelope, |id| {
                relay_cache.get(id).cloned().ok_or_else(|| anyhow!("404"))
            })
            .unwrap(),
            push2_raw
        );
    }

    #[test]
    fn session_crypto_rejects_room_id_mismatch_and_nonzero_outer_part_idx() {
        let host_kp = TunnelKeyPair::generate();
        let dev_kp = TunnelKeyPair::generate();
        let mut host_a = host_kp
            .derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), "rm_A")
            .unwrap();
        let mut dev_b = dev_kp
            .derive_session(TunnelRole::Device, &host_kp.public_key_x963(), "rm_B")
            .unwrap();
        let mut dev_a = dev_kp
            .derive_session(TunnelRole::Device, &host_kp.public_key_x963(), "rm_A")
            .unwrap();

        let env = host_a.seal_payload(b"room-bound").unwrap().envelope;
        assert!(dev_b.open_payload(&env, |_| unreachable!()).is_err());

        let mut forged_room = env.clone();
        forged_room.room_id = "rm_B".into();
        assert!(dev_b
            .open_payload(&forged_room, |_| unreachable!())
            .is_err());

        let mut bad_part = env.clone();
        bad_part.part_idx = 1;
        assert!(dev_a.open_payload(&bad_part, |_| unreachable!()).is_err());
        assert_eq!(dev_a.rx_highest_seq(), 0);
    }

    #[test]
    fn chunk_reassembly_rejects_corrupted_or_truncated_chunk_ciphertext() {
        let host_kp = TunnelKeyPair::generate();
        let dev_kp = TunnelKeyPair::generate();
        let mut host = host_kp
            .derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), "rm_tamper")
            .unwrap();
        let mut dev = dev_kp
            .derive_session(TunnelRole::Device, &host_kp.public_key_x963(), "rm_tamper")
            .unwrap();

        let mut raw = vec![0u8; INLINE_MAX_COMPRESSED_BYTES + 2048];
        let mut x = 0xdead_beef_cafe_1234u64;
        for c in raw.as_chunks_mut::<8>().0 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            *c = x.to_le_bytes();
        }
        let sealed = host.seal_payload(&raw).unwrap();
        let OpenedTunnelEnvelope::Chunked(manifest) = dev.open_envelope(&sealed.envelope).unwrap()
        else {
            panic!("expected Chunked");
        };

        let mut bad_map: HashMap<String, Vec<u8>> = sealed
            .uploads
            .iter()
            .map(|u| {
                let mut ct = u.ciphertext.clone();
                ct[0] ^= 0xff;
                (u.chunk_id.clone(), ct)
            })
            .collect();
        assert!(dev.open_and_reassemble_chunks(&manifest, &bad_map).is_err());

        for v in bad_map.values_mut() {
            v.truncate(8);
        }
        assert!(dev.open_and_reassemble_chunks(&manifest, &bad_map).is_err());
    }

    #[test]
    fn constant_time_eq_bytes_handles_empty_equal_length_mismatch_and_bit_flips() {
        assert!(constant_time_eq_bytes(b"", b""));
        assert!(!constant_time_eq_bytes(b"", b"a"));
        assert!(!constant_time_eq_bytes(b"rtk_1234", b"rtk_12345"));
        assert!(constant_time_eq_bytes(
            b"rtk_exact_match",
            b"rtk_exact_match"
        ));
        assert!(!constant_time_eq_bytes(
            b"rtk_exact_match",
            b"rtk_exact_matci"
        ));
    }

    #[test]
    fn pair_hmac_verification_binds_room_token_room_id_and_both_pubkeys() {
        let host_kp = TunnelKeyPair::generate();
        let dev_kp = TunnelKeyPair::generate();
        let h_pub = host_kp.public_key_x963();
        let d_pub = dev_kp.public_key_x963();

        let hex_mac = compute_pair_hmac_hex("rtk_secret123", "rm_99", &h_pub, &d_pub).unwrap();
        let b64_mac = compute_pair_hmac_b64("rtk_secret123", "rm_99", &h_pub, &d_pub).unwrap();

        assert!(verify_pair_hmac("rtk_secret123", "rm_99", &h_pub, &d_pub, &hex_mac).unwrap());
        assert!(verify_pair_hmac("rtk_secret123", "rm_99", &h_pub, &d_pub, &b64_mac).unwrap());
        // Wrong token, wrong room_id, or swapped pubkeys must all return false
        assert!(!verify_pair_hmac("rtk_wrong", "rm_99", &h_pub, &d_pub, &hex_mac).unwrap());
        assert!(!verify_pair_hmac("rtk_secret123", "rm_other", &h_pub, &d_pub, &hex_mac).unwrap());
        assert!(!verify_pair_hmac("rtk_secret123", "rm_99", &d_pub, &h_pub, &hex_mac).unwrap());

        // Pair secret binding in HMAC + HKDF salt domain separation
        let sec_mac_hex = compute_pair_hmac_hex_with_secret(
            "rtk_secret123",
            "rm_99",
            &h_pub,
            &d_pub,
            Some("pin-777"),
        )
        .unwrap();
        let sec_mac_b64 = compute_pair_hmac_b64_with_secret(
            "rtk_secret123",
            "rm_99",
            &h_pub,
            &d_pub,
            Some("pin-777"),
        )
        .unwrap();
        assert_ne!(sec_mac_hex, hex_mac);
        assert!(verify_pair_hmac_with_secret(
            "rtk_secret123",
            "rm_99",
            &h_pub,
            &d_pub,
            &sec_mac_hex,
            Some("pin-777")
        )
        .unwrap());
        assert!(verify_pair_hmac_with_secret(
            "rtk_secret123",
            "rm_99",
            &h_pub,
            &d_pub,
            &sec_mac_b64,
            Some("pin-777")
        )
        .unwrap());
        assert!(!verify_pair_hmac_with_secret(
            "rtk_secret123",
            "rm_99",
            &h_pub,
            &d_pub,
            &sec_mac_hex,
            Some("wrong-pin")
        )
        .unwrap());
        assert!(!verify_pair_hmac_with_secret(
            "rtk_secret123",
            "rm_99",
            &h_pub,
            &d_pub,
            &sec_mac_hex,
            None
        )
        .unwrap());

        let k_no_sec = host_kp
            .derive_session_key_with_secret(&d_pub, "rm_99", None)
            .unwrap();
        let k_empty_sec = host_kp
            .derive_session_key_with_secret(&d_pub, "rm_99", Some("  "))
            .unwrap();
        let k_with_sec = host_kp
            .derive_session_key_with_secret(&d_pub, "rm_99", Some("pin-777"))
            .unwrap();
        let k_dev_sec = dev_kp
            .derive_session_key_with_secret(&h_pub, "rm_99", Some("pin-777"))
            .unwrap();
        let k_wrong_sec = dev_kp
            .derive_session_key_with_secret(&h_pub, "rm_99", Some("pin-778"))
            .unwrap();
        assert_eq!(k_no_sec, k_empty_sec);
        assert_eq!(k_with_sec, k_dev_sec);
        assert_ne!(k_no_sec, k_with_sec);
        assert_ne!(k_with_sec, k_wrong_sec);
    }

    #[test]
    fn session_state_snapshot_export_and_restore_preserves_monotonic_seq_and_chunk_dedup() {
        let host_kp = TunnelKeyPair::from_secret_scalar_bytes(&[0x51; 32]).unwrap();
        let dev_kp = TunnelKeyPair::from_secret_scalar_bytes(&[0x62; 32]).unwrap();

        let mut host_run1 = host_kp
            .derive_session_with_secret(
                TunnelRole::Host,
                &dev_kp.public_key_x963(),
                "rm_persist",
                Some("sec42"),
            )
            .unwrap();
        let mut dev = dev_kp
            .derive_session_with_secret(
                TunnelRole::Device,
                &host_kp.public_key_x963(),
                "rm_persist",
                Some("sec42"),
            )
            .unwrap();

        let mut payload1 = vec![0u8; CHUNK_PLAINTEXT_BYTES + 64];
        let mut s = 0x1234_5678_9abc_def0u64;
        for c in payload1.as_chunks_mut::<8>().0 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            *c = s.to_le_bytes();
        }
        let sealed1 = host_run1.seal_payload(&payload1).unwrap();
        assert_eq!(sealed1.envelope.seq, 1);
        assert_eq!(sealed1.uploads.len(), 2);

        let mut relay_chunks: HashMap<String, Vec<u8>> = sealed1
            .uploads
            .iter()
            .map(|u| (u.chunk_id.clone(), u.ciphertext.clone()))
            .collect();
        let opened1 = dev
            .open_payload(&sealed1.envelope, |cid| Ok(relay_chunks[cid].clone()))
            .unwrap();
        assert_eq!(opened1, payload1);

        // Persist JSON snapshot across separate CLI invocation and restore onto fresh session
        let snap_json = serde_json::to_string(&host_run1.export_state()).unwrap();
        let snap: TunnelSessionStateSnapshot = serde_json::from_str(&snap_json).unwrap();
        assert_eq!(snap.next_tx_seq, 2);

        let mut host_run2 = host_kp
            .derive_session_with_secret(
                TunnelRole::Host,
                &dev_kp.public_key_x963(),
                "rm_persist",
                Some("sec42"),
            )
            .unwrap()
            .with_restored_state(&snap)
            .unwrap();
        assert_eq!(host_run2.next_tx_seq(), 2);

        // Mutate 1 byte in chunk 1; chunk 0 (512 KiB) is reused from restored `uploaded_chunks` under seq=2!
        let mut payload2 = payload1.clone();
        payload2[CHUNK_PLAINTEXT_BYTES] ^= 0xff;
        let sealed2 = host_run2.seal_payload(&payload2).unwrap();
        assert_eq!(sealed2.envelope.seq, 2);
        assert_eq!(sealed2.uploads.len(), 1);
        assert_eq!(sealed2.deduplicated_chunks, 1);
        for u in &sealed2.uploads {
            relay_chunks.insert(u.chunk_id.clone(), u.ciphertext.clone());
        }
        let opened2 = dev
            .open_payload(&sealed2.envelope, |cid| Ok(relay_chunks[cid].clone()))
            .unwrap();
        assert_eq!(opened2, payload2);
    }

    #[test]
    fn cloudflared_stderr_url_parser_extracts_slug_and_ignores_api_endpoint() {
        let log = "\
2026-11-18T07:00:00Z INF Requesting new quick Tunnel on https://api.trycloudflare.com/tunnel\n\
2026-11-18T07:00:01Z INF +--------------------------------------------------------------------------------------------+\n\
2026-11-18T07:00:01Z INF |  https://amber-falcon-9421.trycloudflare.com                                               |\n\
2026-11-18T07:00:01Z INF +--------------------------------------------------------------------------------------------+\n";
        assert_eq!(
            extract_trycloudflare_url(log).as_deref(),
            Some("https://amber-falcon-9421.trycloudflare.com")
        );
        assert_eq!(
            extract_trycloudflare_url("INF contacting https://api.trycloudflare.com"),
            None
        );
        assert_eq!(
            extract_trycloudflare_url("http://insecure-slug.trycloudflare.com"),
            None
        );
    }

    #[test]
    fn cloudflared_tunnel_handle_missing_binary_and_mock_script_clean_drop() {
        let registry = tempfile::tempdir().unwrap();
        let missing = CloudflaredTunnelHandle::spawn_with_bin_in_registry(
            Path::new("/nonexistent/xcloom-missing-cloudflared-bin"),
            19999,
            Duration::from_millis(200),
            registry.path(),
        );
        assert!(missing.is_err());

        #[cfg(unix)]
        {
            let td = tempfile::tempdir().unwrap();
            let script = td.path().join("mock-cloudflared.sh");
            xcloom_test_support::write_cached_stub_script(
                &script,
                "#!/bin/sh\n\
                 echo 'INF contacting https://api.trycloudflare.com' >&2\n\
                 echo '|  https://swift-comet-7788.trycloudflare.com  |' >&2\n\
                 exec tail -f /dev/null\n",
            );

            let mut handle = CloudflaredTunnelHandle::spawn_with_bin_in_registry(
                &script,
                18888,
                Duration::from_secs(10),
                registry.path(),
            )
            .unwrap();
            assert_eq!(
                handle.public_url,
                "https://swift-comet-7788.trycloudflare.com"
            );
            assert_eq!(handle.local_port, 18888);
            assert!(handle.recent_stderr().contains("swift-comet-7788"));
            let pid = handle.child_pid().unwrap();
            assert!(registry.path().join(format!("{pid}.json")).is_file());
            handle.shutdown();
            assert!(!handle.is_alive());
            assert!(!registry.path().join(format!("{pid}.json")).exists());
        }
    }

    proptest! {
        #![proptest_config(fast_proptest_config())]

        #[test]
        fn prop_tunnel_codec_inline_and_compression_roundtrip(
            payload in proptest::collection::vec(any::<u8>(), 0..2048),
            repeat_factor in 1usize..=4usize,
            key_seed in any::<[u8; 32]>(),
        ) {
            let expanded = payload.repeat(repeat_factor);
            let mut host =
                TunnelSessionCrypto::from_key(TunnelRole::Host, "rm_prop".into(), key_seed).unwrap();
            let mut dev =
                TunnelSessionCrypto::from_key(TunnelRole::Device, "rm_prop".into(), key_seed).unwrap();

            let sealed = host.seal_payload(&expanded).unwrap();
            let roundtripped = dev
                .open_payload(&sealed.envelope, |_| unreachable!())
                .unwrap();
            prop_assert_eq!(roundtripped, expanded);
        }
    }

    #[test]
    fn open_envelope_rejects_stripped_inline_meta_without_burning_replay_seq() {
        let key_seed = [0x42u8; 32];
        let mut dev =
            TunnelSessionCrypto::from_key(TunnelRole::Device, "rm_strip".into(), key_seed).unwrap();
        let mut host =
            TunnelSessionCrypto::from_key(TunnelRole::Host, "rm_strip".into(), key_seed).unwrap();

        let compressible = b"xcloom-hot-reload-symbol-table-".repeat(64);
        let sealed = dev.seal_payload(&compressible).unwrap();
        assert_eq!(sealed.envelope.frame_kind, TunnelFrameKind::Inline);
        assert_eq!(sealed.meta.encoding, PayloadEncoding::DeflateRaw);

        // Simulate compromised relay stripping `meta_ciphertext_b64` -> rejected without burning replay seq
        let mut stripped = sealed.envelope.clone();
        stripped.meta_ciphertext_b64 = None;

        let err = host.open_envelope(&stripped).unwrap_err().to_string();
        assert!(
            err.contains("meta_ciphertext_b64"),
            "unexpected error: {err}"
        );

        // Genuine envelope with `meta_ciphertext_b64` intact still opens because `rx_replay` was NOT burned!
        let opened = host
            .open_payload(&sealed.envelope, |_| unreachable!())
            .unwrap();
        assert_eq!(opened, compressible);
    }

    #[test]
    fn envelope_hides_plaintext_metadata_and_blinds_chunk_ids_per_room() {
        let host_kp = TunnelKeyPair::generate();
        let dev_kp = TunnelKeyPair::generate();
        let mut host_a = host_kp
            .derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), "rm_alpha")
            .unwrap();
        let mut dev_a = dev_kp
            .derive_session(TunnelRole::Device, &host_kp.public_key_x963(), "rm_alpha")
            .unwrap();
        let mut host_b = host_kp
            .derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), "rm_beta")
            .unwrap();

        // 1. Inline envelope JSON must carry zero cleartext plaintext metadata fields.
        let inline_sealed = host_a.seal_payload(br#"{"ok":true,"ack_seq":1}"#).unwrap();
        let inline_val = serde_json::to_value(&inline_sealed.envelope).unwrap();
        let inline_obj = inline_val.as_object().unwrap();
        for forbidden in ["plaintext_sha256", "raw_len", "compressed_len", "encoding"] {
            assert!(
                !inline_obj.contains_key(forbidden),
                "inline envelope must not expose cleartext '{forbidden}' to relay: {inline_val}"
            );
        }
        assert!(inline_obj.contains_key("meta_ciphertext_b64"));

        // 2. Chunked envelope JSON hides metadata AND blinds chunk IDs via room-keyed HMAC-SHA256.
        let mut big = vec![0u8; INLINE_MAX_COMPRESSED_BYTES + 4096];
        let mut x = 0x55aa_1234_9876_fedcu64;
        for c in big.as_chunks_mut::<8>().0 {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *c = x.to_le_bytes();
        }
        let chunked_a = host_a.seal_payload(&big).unwrap();
        let chunked_b = host_b.seal_payload(&big).unwrap();
        let chunked_val = serde_json::to_value(&chunked_a.envelope).unwrap();
        let chunked_obj = chunked_val.as_object().unwrap();
        for forbidden in ["plaintext_sha256", "raw_len", "compressed_len", "encoding"] {
            assert!(
                !chunked_obj.contains_key(forbidden),
                "chunked envelope must not expose cleartext '{forbidden}' to relay: {chunked_val}"
            );
        }
        let raw_sha = hex::encode(Sha256::digest(&big[..CHUNK_PLAINTEXT_BYTES.min(big.len())]));
        let cid_a = &chunked_a.uploads[0].chunk_id;
        let cid_b = &chunked_b.uploads[0].chunk_id;
        assert_ne!(cid_a, &raw_sha, "chunk_id must not be bare SHA-256");
        assert_ne!(
            cid_a, cid_b,
            "identical chunks across rooms must have distinct HMAC chunk IDs"
        );
        assert!(is_valid_sha256_hex(cid_a));

        // Round-trip open succeeds on room A.
        let map_a: HashMap<String, Vec<u8>> = chunked_a
            .uploads
            .into_iter()
            .map(|u| (u.chunk_id, u.ciphertext))
            .collect();
        let opened = dev_a
            .open_payload(&chunked_a.envelope, |cid| {
                map_a.get(cid).cloned().ok_or_else(|| anyhow!("missing"))
            })
            .unwrap();
        assert_eq!(opened, big);
    }

    #[test]
    fn pair_secret_policy_rejects_low_entropy_and_accepts_generated_secrets() {
        for weak in [
            "pin42",
            "pin-8842",
            "top-secret-pin",
            "expected-secret-A",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "abababababababababababababababab",
        ] {
            assert!(
                validate_pair_secret(weak).is_err(),
                "weak secret '{weak}' must be rejected"
            );
        }
        assert!(validate_pair_secret("").is_err());
        assert!(validate_pair_secret("has space in the middle of a long secret value!").is_err());
        let generated = generate_pair_secret();
        assert_eq!(generated.len(), 43);
        assert!(estimate_pair_secret_entropy_bits(&generated) >= 128.0);
        validate_pair_secret(&generated).unwrap();
        // 32 random hex characters carry exactly 128 bits.
        validate_pair_secret("9f86d081884c7d659a2feaa0c55ad015").unwrap();
        assert_ne!(generate_pair_secret(), generate_pair_secret());
    }

    #[test]
    fn relay_pair_gate_verifier_roundtrip_is_one_way_and_secret_bound() {
        let secret = generate_pair_secret();
        let gate = compute_relay_pair_gate_hex(&secret).unwrap();
        let verifier = compute_relay_pair_verifier_hex(&secret).unwrap();
        assert!(is_valid_sha256_hex(&gate) && is_valid_sha256_hex(&verifier));
        assert_ne!(gate, verifier);
        assert!(verify_relay_pair_gate(&verifier, &gate));
        assert!(verify_relay_pair_gate(
            &verifier.to_ascii_uppercase(),
            &gate
        ));
        let other_gate = compute_relay_pair_gate_hex(&generate_pair_secret()).unwrap();
        assert!(!verify_relay_pair_gate(&verifier, &other_gate));
        // Presenting the verifier itself (the value the relay stores) must not pass.
        assert!(!verify_relay_pair_gate(&verifier, &verifier));
        assert!(!verify_relay_pair_gate(&verifier, "zz"));
        assert!(!verify_relay_pair_gate("short", &gate));
        // Gate key is domain separated from the pairing HMAC keyed by the same secret.
        let hk = TunnelKeyPair::generate();
        let dk = TunnelKeyPair::generate();
        let mac = compute_pair_hmac_hex(
            &secret,
            "rm_x",
            &hk.public_key_x963(),
            &dk.public_key_x963(),
        )
        .unwrap();
        assert_ne!(mac, gate);
    }

    /// M2: a `cloudflared` child left behind by an xcloom process that died without running its
    /// cleanup is reaped by PID on the next spawn; live owners and non-cloudflared PIDs are untouched.
    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    #[test]
    fn orphaned_cloudflared_children_are_reaped_by_pid_only_when_owner_died() {
        use std::fs;
        use std::process::{Command, Stdio};
        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("blocker.c");
        fs::write(
            &src,
            "#include <unistd.h>\nint main(void){char b[64]; while(read(0,b,sizeof b)>0){} return 0;}\n",
        )
        .unwrap();
        let fake_cf = td.path().join("cloudflared");
        let other = td.path().join("not-a-tunnel");
        assert!(Command::new("/usr/bin/clang")
            .arg("-O1")
            .arg(&src)
            .arg("-o")
            .arg(&fake_cf)
            .status()
            .unwrap()
            .success());
        fs::copy(&fake_cf, &other).unwrap();
        let spawn_blocked = |bin: &Path| {
            Command::new(bin)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap()
        };
        let mut orphan = spawn_blocked(&fake_cf);
        let mut kept_by_live_owner = spawn_blocked(&fake_cf);
        let mut unrelated = spawn_blocked(&other);
        let mut dead_owner = Command::new("/usr/bin/true").spawn().unwrap();
        let dead_pid = dead_owner.id();
        dead_owner.wait().unwrap();

        let registry = td.path().join("registry");
        fs::create_dir_all(&registry).unwrap();
        let record = |owner: u32, child: u32| {
            fs::write(
                registry.join(format!("{child}.json")),
                serde_json::to_vec(&cloudflared::CloudflaredChildRecord {
                    owner_pid: owner,
                    child_pid: child,
                })
                .unwrap(),
            )
            .unwrap();
        };
        record(dead_pid, orphan.id());
        record(std::process::id(), kept_by_live_owner.id());
        record(dead_pid, unrelated.id());

        let reaped = reap_orphaned_cloudflared_children(&registry);
        assert_eq!(reaped, vec![orphan.id()]);
        let status = orphan.wait().unwrap();
        assert!(
            !status.success(),
            "orphan must have been terminated by signal"
        );
        assert!(
            kept_by_live_owner.try_wait().unwrap().is_none(),
            "live owner's child untouched"
        );
        assert!(
            unrelated.try_wait().unwrap().is_none(),
            "non-cloudflared PID untouched"
        );
        assert!(registry
            .join(format!("{}.json", kept_by_live_owner.id()))
            .is_file());
        assert!(!registry.join(format!("{}.json", unrelated.id())).exists());

        for mut c in [kept_by_live_owner, unrelated] {
            drop(c.stdin.take());
            c.wait().unwrap();
        }
    }

    #[test]
    fn sm4_p1_2_equal_rx_highest_seq_or_merges_rx_bitmap() {
        let host_kp = TunnelKeyPair::generate();
        let dev_kp = TunnelKeyPair::generate();
        let mut host_a = host_kp
            .derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), "rm_rx_merge")
            .unwrap();
        let mut host_b = host_kp
            .derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), "rm_rx_merge")
            .unwrap();
        let mut dev = dev_kp
            .derive_session(
                TunnelRole::Device,
                &host_kp.public_key_x963(),
                "rm_rx_merge",
            )
            .unwrap();

        let env1 = dev.seal_payload(b"m1").unwrap().envelope;
        let _env2 = dev.seal_payload(b"m2").unwrap().envelope;
        let env3 = dev.seal_payload(b"m3").unwrap().envelope;
        let _env4 = dev.seal_payload(b"m4").unwrap().envelope;
        let env5 = dev.seal_payload(b"m5").unwrap().envelope;

        // Process A observes seq=5 and seq=1 (highest=5, bits 0 and 4 set).
        host_a.open_envelope(&env5).unwrap();
        host_a.open_envelope(&env1).unwrap();
        // Process B observes seq=5 and seq=3 (highest=5, bits 0 and 2 set).
        host_b.open_envelope(&env5).unwrap();
        host_b.open_envelope(&env3).unwrap();

        let snap_b = host_b.export_state();
        assert_eq!(host_a.rx_highest_seq(), 5);
        assert_eq!(snap_b.rx_highest_seq, 5);

        host_a.restore_state(&snap_b).unwrap();
        let merged = host_a.export_state();
        assert_eq!(
            merged.rx_bitmap,
            (1u128 << 0) | (1u128 << 2) | (1u128 << 4),
            "SM4-P1-2: equal rx_highest_seq must OR-merge rx_bitmap"
        );
        // Replaying seq=3 on host_a must now be rejected!
        assert!(
            host_a.open_envelope(&env3).is_err(),
            "SM4-P1-2: merged replay window must reject seq=3 already seen by sibling"
        );
    }
}
