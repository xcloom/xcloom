//! E2EE edge-tunnel untrusted inputs in `xcloom_core::edge_tunnel`: payload decompression
//! (raw Deflate / identity) with peer-declared lengths, X9.63 peer public keys, and the
//! `cloudflared` stderr URL scraper.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xcloom_core::edge_tunnel::{
    decompress_tunnel_payload, extract_trycloudflare_url, PayloadEncoding, TunnelKeyPair,
};

fuzz_target!(|data: &[u8]| {
    if data.len() >= 9 {
        let raw_len = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
        let enc = if data[4] & 1 == 0 { PayloadEncoding::DeflateRaw } else { PayloadEncoding::Identity };
        let body = &data[5..];
        let _ = decompress_tunnel_payload(body, raw_len, body.len(), &"0".repeat(64), enc);
        let _ = decompress_tunnel_payload(body, raw_len, raw_len, "", enc);
    }
    let _ = TunnelKeyPair::parse_peer_public_key_x963(data);
    let _ = extract_trycloudflare_url(&String::from_utf8_lossy(data));
});
