//! Tests for patch generation binding, chunk reassembly bounds, relay URL policy, key
//! fingerprints, and cloudflared exit reporting.

use super::*;

fn session_pair(room: &str) -> (TunnelSessionCrypto, TunnelSessionCrypto) {
    let host_kp = TunnelKeyPair::generate();
    let dev_kp = TunnelKeyPair::generate();
    let host = host_kp
        .derive_session(TunnelRole::Host, &dev_kp.public_key_x963(), room)
        .unwrap();
    let dev = dev_kp
        .derive_session(TunnelRole::Device, &host_kp.public_key_x963(), room)
        .unwrap();
    (host, dev)
}

fn incompressible(len: usize, seed: u64) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let mut x = seed;
    for chunk8 in v.as_chunks_mut::<8>().0 {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *chunk8 = x.to_le_bytes();
    }
    v
}

/// The chain link of a hot patch travels inside the AEAD-sealed metadata (inline) or manifest
/// (chunked), never in the cleartext envelope, and payloads without one keep the old format.
#[test]
fn patch_chain_link_is_sealed_in_inline_meta_and_chunked_manifest() {
    use super::patch_chain::{BaselineUuid, PatchChainMeta};
    let (mut host, mut dev) = session_pair("rm_patchchain");
    let link = |generation| PatchChainMeta {
        baseline_uuid: BaselineUuid::from_bytes([0xAB; 16]),
        generation,
        parent_gen: generation - 1,
        patch_sha256: "ab".repeat(32),
    };

    host.set_tx_patch_chain(Some(link(3)));
    let inline = host.seal_payload(b"small hot patch").unwrap();
    assert_eq!(inline.meta.patch_chain, Some(link(3)));
    let env_json = serde_json::to_string(&inline.envelope).unwrap();
    assert!(
        !env_json.contains("patch_chain") && !env_json.contains("ABABABAB"),
        "{env_json}"
    );
    dev.open_payload(&inline.envelope, |_| unreachable!())
        .unwrap();
    assert_eq!(dev.last_opened_patch_chain(), Some(&link(3)));

    host.set_tx_patch_chain(Some(link(4)));
    let big = incompressible(INLINE_MAX_COMPRESSED_BYTES + 1, 7);
    let chunked = host.seal_payload(&big).unwrap();
    assert_eq!(
        chunked.envelope.frame_kind,
        TunnelFrameKind::ChunkedManifest
    );
    let map: HashMap<String, Vec<u8>> = chunked
        .uploads
        .into_iter()
        .map(|u| (u.chunk_id, u.ciphertext))
        .collect();
    dev.open_payload(&chunked.envelope, |id| {
        map.get(id).cloned().ok_or_else(|| anyhow!("missing {id}"))
    })
    .unwrap();
    assert_eq!(dev.last_opened_patch_chain(), Some(&link(4)));

    host.set_tx_patch_chain(None);
    let plain = host.seal_payload(b"control").unwrap();
    assert!(!serde_json::to_string(&plain.meta)
        .unwrap()
        .contains("patch_chain"));
    dev.open_payload(&plain.envelope, |_| unreachable!())
        .unwrap();
    assert_eq!(dev.last_opened_patch_chain(), None);
}

#[test]
fn generation_is_sealed_in_inline_meta_and_chunked_manifest() {
    let (mut host, mut dev) = session_pair("rm_patchgen");

    host.set_tx_payload_generation(Some(7));
    let inline = host.seal_payload(b"small hot patch").unwrap();
    assert_eq!(inline.meta.generation, Some(7));
    // The relay sees only ciphertext: the generation is not in the cleartext envelope.
    let env_json = serde_json::to_string(&inline.envelope).unwrap();
    assert!(!env_json.contains("generation"), "{env_json}");
    dev.open_payload(&inline.envelope, |_| unreachable!())
        .unwrap();
    assert_eq!(dev.last_opened_generation(), Some(7));

    // A forged generation needs a forged InlineMeta frame, which AEAD rejects.
    let mut forged = host.seal_payload(b"second patch").unwrap().envelope;
    let mut meta_ct = decode_b64_flexible(forged.meta_ciphertext_b64.as_deref().unwrap()).unwrap();
    meta_ct[0] ^= 0x01;
    forged.meta_ciphertext_b64 = Some(B64_STD.encode(meta_ct));
    assert!(dev.open_payload(&forged, |_| unreachable!()).is_err());

    host.set_tx_payload_generation(Some(9));
    let big = incompressible(INLINE_MAX_COMPRESSED_BYTES + 1, 5);
    let chunked = host.seal_payload(&big).unwrap();
    assert_eq!(
        chunked.envelope.frame_kind,
        TunnelFrameKind::ChunkedManifest
    );
    let map: HashMap<String, Vec<u8>> = chunked
        .uploads
        .into_iter()
        .map(|u| (u.chunk_id, u.ciphertext))
        .collect();
    let opened = dev
        .open_payload(&chunked.envelope, |id| {
            map.get(id).cloned().ok_or_else(|| anyhow!("missing {id}"))
        })
        .unwrap();
    assert_eq!(opened, big);
    assert_eq!(dev.last_opened_generation(), Some(9));

    // Payloads without a generation keep the old wire format (no `generation` key at all).
    host.set_tx_payload_generation(None);
    let plain = host.seal_payload(b"control").unwrap();
    assert_eq!(plain.meta.generation, None);
    assert!(!serde_json::to_string(&plain.meta)
        .unwrap()
        .contains("generation"));
}

#[test]
fn chunk_reassembly_stops_when_running_total_exceeds_compressed_len() {
    let (mut host, dev) = session_pair("rm_reassembly");
    let big = incompressible(INLINE_MAX_COMPRESSED_BYTES + 4096, 11);
    let sealed = host.seal_payload(&big).unwrap();
    let ciphertexts: HashMap<String, Vec<u8>> = sealed
        .uploads
        .iter()
        .map(|u| (u.chunk_id.clone(), u.ciphertext.clone()))
        .collect();
    let mut dev_rx = dev;
    let OpenedTunnelEnvelope::Chunked(mut manifest) =
        dev_rx.open_envelope(&sealed.envelope).unwrap()
    else {
        panic!("expected a chunked manifest");
    };
    // A manifest that repeats its first chunk many times while declaring a small size must be
    // refused before the copies are made.
    let first = manifest.chunks[0].clone();
    manifest.chunks = vec![first; 64];
    manifest.compressed_len = CHUNK_PLAINTEXT_BYTES + 1;
    let err = dev_rx
        .open_and_reassemble_chunks(&manifest, &ciphertexts)
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("running total"),
        "expected the running-total bound, got: {err:#}"
    );
}

#[test]
fn relay_url_policy_allows_https_and_loopback_http_only() {
    for ok in [
        "https://relay.example.com",
        "https://relay.example.com/",
        "http://127.0.0.1:8080",
        "http://localhost:9",
        "http://[::1]:7000",
    ] {
        assert!(normalize_relay_base_url(ok).is_ok(), "{ok}");
    }
    assert_eq!(
        normalize_relay_base_url("https://relay.example.com/").unwrap(),
        "https://relay.example.com"
    );
    for bad in [
        "",
        "http://relay.example.com",
        "http://127.0.0.1.evil.example",
        "ftp://127.0.0.1",
        "https://",
        "https://relay.example.com/a b",
        "relay.example.com",
    ] {
        assert!(normalize_relay_base_url(bad).is_err(), "{bad:?}");
    }
    assert!(relay_url_is_loopback("http://127.0.0.1:4000"));
    assert!(relay_url_is_loopback("http://localhost"));
    assert!(relay_url_is_loopback("http://[::1]:1"));
    assert!(relay_url_is_loopback("https://127.0.0.1"));
    assert!(!relay_url_is_loopback("https://abc.trycloudflare.com"));
    assert!(!relay_url_is_loopback("http://127.0.0.1.evil.example"));
}

#[test]
fn key_fingerprint_is_stable_grouped_hex_and_matches_loosely() {
    let kp = TunnelKeyPair::generate();
    let b64 = kp.public_key_x963_b64();
    let fp = tunnel_key_fingerprint(&b64).unwrap();
    assert_eq!(fp.len(), 19, "{fp}");
    assert_eq!(fp.split(' ').count(), 4);
    assert!(fp
        .chars()
        .all(|c| c == ' ' || c.is_ascii_digit() || c.is_ascii_uppercase()));
    let expected_prefix = hex::encode_upper(&Sha256::digest(kp.public_key_x963())[..2]);
    assert!(fp.starts_with(&expected_prefix));
    assert!(fingerprints_match(
        &fp,
        &fp.to_lowercase().replace(' ', ":")
    ));
    assert!(fingerprints_match(&fp, &fp.replace(' ', "")));
    let other = tunnel_key_fingerprint(&TunnelKeyPair::generate().public_key_x963_b64()).unwrap();
    assert!(!fingerprints_match(&fp, &other));
    assert!(!fingerprints_match(&fp, ""));
    assert!(tunnel_key_fingerprint("not-a-key").is_err());
}

#[cfg(unix)]
#[test]
fn cloudflared_exit_report_names_the_status_once_the_child_dies() {
    let registry = tempfile::tempdir().unwrap();
    let td = tempfile::tempdir().unwrap();
    let script = td.path().join("mock-cloudflared-exits.sh");
    xcloom_test_support::write_cached_stub_script(
        &script,
        "#!/bin/sh\n\
         echo '|  https://brisk-otter-4411.trycloudflare.com  |' >&2\n\
         echo 'ERR connection to edge lost' >&2\n\
         exit 3\n",
    );
    let mut handle = CloudflaredTunnelHandle::spawn_with_bin_in_registry(
        &script,
        18889,
        Duration::from_secs(10),
        registry.path(),
    )
    .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let report = loop {
        if let Some(r) = handle.exit_report() {
            break r;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "mock cloudflared never exited"
        );
        std::thread::yield_now();
    };
    assert!(report.contains("brisk-otter-4411"), "{report}");
    assert!(report.contains('3'), "{report}");
    assert!(!handle.is_alive());
}

#[test]
fn host_tunnel_identity_persists_reloads_enforces_0600_and_refuses_symlinks() {
    let td = tempfile::tempdir().unwrap();
    let id_path = td.path().join("host-tunnel-identity.json");

    let first = HostTunnelIdentity::load_or_create_at(&id_path).unwrap();
    let second = HostTunnelIdentity::load_or_create_at(&id_path).unwrap();
    assert_eq!(first.pubkey_x963_b64(), second.pubkey_x963_b64());
    assert_eq!(first.fingerprint(), second.fingerprint());
    assert_eq!(first.scalar_bytes(), second.scalar_bytes());

    let kp = first.keypair();
    assert_eq!(kp.public_key_x963_b64(), first.pubkey_x963_b64());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&id_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "identity file must be 0600, got {:o}", mode);

        let sym_path = td.path().join("symlink-identity.json");
        std::os::unix::fs::symlink(&id_path, &sym_path).unwrap();
        let err = HostTunnelIdentity::load_or_create_at(&sym_path).unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
    }
}

#[test]
fn trusted_device_registry_records_matches_scopes_by_host_and_revokes() {
    let td = tempfile::tempdir().unwrap();
    let reg_path = td.path().join("trusted-devices.json");

    let host_a = TunnelKeyPair::generate();
    let host_b = TunnelKeyPair::generate();
    let dev_1 = TunnelKeyPair::generate();
    let dev_2 = TunnelKeyPair::generate();

    let host_a_fp = tunnel_key_fingerprint(&host_a.public_key_x963_b64()).unwrap();
    let host_b_fp = tunnel_key_fingerprint(&host_b.public_key_x963_b64()).unwrap();
    let dev_1_pub = dev_1.public_key_x963_b64();
    let dev_1_fp = tunnel_key_fingerprint(&dev_1_pub).unwrap();
    let dev_2_pub = dev_2.public_key_x963_b64();

    // Record exact device public key scoped to host_a.
    let entry = TrustedDeviceRegistry::record_approved_at(
        &reg_path,
        &dev_1_fp,
        Some(&dev_1_pub),
        Some(&host_a_fp),
    )
    .unwrap();
    assert_eq!(entry.fingerprint, dev_1_fp);
    assert_eq!(entry.host_fingerprint.as_deref(), Some(host_a_fp.as_str()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&reg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "trusted-devices file must be 0600, got {:o}",
            mode
        );
    }

    let reg = TrustedDeviceRegistry::load_or_default(&reg_path).unwrap();
    // Exact key + matching host -> trusted.
    assert_eq!(
        reg.lookup_device(&dev_1_pub, Some(&host_a_fp)).unwrap(),
        TrustedDeviceLookup::Trusted {
            fingerprint: dev_1_fp.clone(),
            needs_pubkey_pin: false,
        }
    );
    // Different host -> not trusted.
    assert_eq!(
        reg.lookup_device(&dev_1_pub, Some(&host_b_fp)).unwrap(),
        TrustedDeviceLookup::NotTrusted
    );
    // Different device -> not trusted.
    assert_eq!(
        reg.lookup_device(&dev_2_pub, Some(&host_a_fp)).unwrap(),
        TrustedDeviceLookup::NotTrusted
    );

    // Fingerprint-only pre-approval (from `tunnel approve` before pairing) pins pubkey on first use.
    let dev_2_fp = tunnel_key_fingerprint(&dev_2_pub).unwrap();
    TrustedDeviceRegistry::record_approved_at(&reg_path, &dev_2_fp, None, Some(&host_a_fp))
        .unwrap();
    let reg2 = TrustedDeviceRegistry::load_or_default(&reg_path).unwrap();
    assert_eq!(
        reg2.lookup_device(&dev_2_pub, Some(&host_a_fp)).unwrap(),
        TrustedDeviceLookup::Trusted {
            fingerprint: dev_2_fp,
            needs_pubkey_pin: true,
        }
    );

    // Revoking removes the matching fingerprint cleanly.
    let removed = TrustedDeviceRegistry::revoke_at(&reg_path, &dev_1_fp.to_lowercase()).unwrap();
    assert_eq!(removed, 1);
    let reg3 = TrustedDeviceRegistry::load_or_default(&reg_path).unwrap();
    assert_eq!(
        reg3.lookup_device(&dev_1_pub, Some(&host_a_fp)).unwrap(),
        TrustedDeviceLookup::NotTrusted
    );
    assert_eq!(reg3.devices.len(), 1);
}
