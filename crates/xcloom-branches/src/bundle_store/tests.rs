use super::*;

fn sample_wav_audio() -> Vec<u8> {
    let mut wav = Vec::new();
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&36u32.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&[1, 0, 1, 0, 0x80, 0x3e, 0, 0, 0, 0x7d, 0, 0, 2, 0, 16, 0]);
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&4u32.to_le_bytes());
    wav.extend_from_slice(&[0x10, 0x20, 0x30, 0x40]);
    wav
}

fn sample_opus_audio() -> Vec<u8> {
    let mut ogg = b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();
    ogg.extend_from_slice(b"OpusHead\x01\x01\x38\x01\x80\xbb\x00\x00\x00\x00\x00");
    ogg
}

fn deterministic_dylib_bytes(size: usize) -> Vec<u8> {
    // Deterministic pseudo-random pattern so every 512 KiB chunk is distinct.
    let mut out = vec![0u8; size];
    let mut state: u64 = 0x517c_c1b7_2722_0a95;
    for chunk in out.chunks_mut(8) {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let bytes = state.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
    out
}

fn expect_for(manifest: &BranchManifest, after_sequence: u64) -> XcbrExpectation {
    XcbrExpectation {
        branch_name: manifest.branch_name.clone(),
        head_commit: manifest.head_commit.clone(),
        after_sequence,
    }
}

fn sample_manifest(dylib_bytes: Vec<u8>, head_commit: &str) -> BranchManifest {
    BranchManifest {
        branch_name: "feat/checkout-redesign".into(),
        base_commit: "1111111111111111111111111111111111111111".into(),
        head_commit: head_commit.into(),
        switch_gear: SwitchGear::InProcessDylib,
        api_base_override: Some("https://pr-42.preview.example".into()),
        agent_session_id: Some("sess-checkout-42".into()),
        dylib_bytes,
        assets_car_bytes: Some(vec![0xAB; 64 * 1024]),
        before_after_preview_hashes: BeforeAfterPreviewHashes {
            before_sha256: sha256_hex(b"before-png"),
            after_sha256: sha256_hex(b"after-png"),
            route_previews: BTreeMap::from([(
                "/checkout".into(),
                PreviewHashPair {
                    before_sha256: sha256_hex(b"checkout-before"),
                    after_sha256: sha256_hex(b"checkout-after"),
                },
            )]),
        },
    }
}

#[test]
fn xcbr_seals_dedups_over_50_percent_on_small_edits_and_roundtrips() {
    let key = XcbrKey::generate();
    let mut store = XcbrChunkStore::new();

    // 2 MiB dylib (4 x 512 KiB chunks) + 64 KiB Assets.car (1 chunk) = 5 chunks total.
    let dylib_v1 = deterministic_dylib_bytes(2 * 1024 * 1024);
    let manifest_v1 = sample_manifest(dylib_v1.clone(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let annotation = VoicePinAnnotation {
        audio_opus_or_wav: sample_opus_audio(),
        transcript: "Make the Book button pill-shaped and higher contrast".into(),
        circle_norm_rect: NormalizedRect {
            x: 0.12,
            y: 0.65,
            width: 0.40,
            height: 0.14,
        },
        hit_element_id: "checkout.book_button".into(),
        matched_source_file: Some("Features/Checkout/CheckoutView.swift".into()),
        matched_source_line: Some(84),
        matched_view_type: Some("CheckoutView".into()),
        agent_session_id: Some("sess-checkout-42".into()),
        branch_commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        live_activity_status: LiveActivityStatus::PatchBuilding { progress_pct: 65 },
    };

    let sealed_v1 = seal_branch_bundle(
        &manifest_v1,
        std::slice::from_ref(&annotation),
        &key,
        1,
        &mut store,
    )
    .unwrap();
    assert_eq!(sealed_v1.stats.total_chunks, 5);
    assert_eq!(sealed_v1.stats.reused_chunks, 0);
    assert_eq!(sealed_v1.stats.uploaded_chunks, 5);

    // Small edit: patch 128 bytes inside chunk 1 of the 2 MiB dylib; 4 of 5 chunks (80% > 50%) reuse!
    let mut dylib_v2 = dylib_v1;
    for byte in &mut dylib_v2[XCBR_CHUNK_SIZE + 128..XCBR_CHUNK_SIZE + 256] {
        *byte ^= 0x5A;
    }
    let manifest_v2 = sample_manifest(dylib_v2, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let sealed_v2 = seal_branch_bundle(
        &manifest_v2,
        std::slice::from_ref(&annotation),
        &key,
        2,
        &mut store,
    )
    .unwrap();

    assert_eq!(sealed_v2.stats.total_chunks, 5);
    assert_eq!(sealed_v2.stats.reused_chunks, 4);
    assert_eq!(sealed_v2.stats.uploaded_chunks, 1);
    assert!(
        sealed_v2.stats.reuse_ratio() > 0.50,
        "expected > 50% chunk reuse, got {:.2}%",
        sealed_v2.stats.reuse_ratio() * 100.0
    );

    // Persist and reload chunks from disk cache and verify full round-trip of both versions.
    let td = tempfile::tempdir().unwrap();
    store.save_to_dir(td.path()).unwrap();
    let reloaded_store = XcbrChunkStore::load_from_dir(td.path()).unwrap();

    let opened_v1 = open_branch_bundle(
        &sealed_v1.envelope_bytes,
        &key,
        &reloaded_store,
        &expect_for(&manifest_v1, 0),
    )
    .unwrap();
    assert_eq!(opened_v1.manifest, manifest_v1);
    assert_eq!(opened_v1.annotations, vec![annotation.clone()]);

    let opened_v2 = open_branch_bundle(
        &sealed_v2.envelope_bytes,
        &key,
        &reloaded_store,
        &expect_for(&manifest_v2, 1),
    )
    .unwrap();
    assert_eq!(opened_v2.manifest, manifest_v2);
    assert_eq!(opened_v2.annotations, vec![annotation]);
}

#[test]
fn xcbr_rejects_wrong_key_envelope_tamper_chunk_tamper_and_missing_chunk() {
    let key = XcbrKey::generate();
    let wrong_key = XcbrKey::generate();
    let mut store = XcbrChunkStore::new();

    let dylib = deterministic_dylib_bytes(600 * 1024); // 2 chunks
    let manifest = sample_manifest(dylib, "cccccccccccccccccccccccccccccccccccccccc");
    let sealed = seal_branch_bundle(&manifest, &[], &key, 1, &mut store).unwrap();
    let expect = expect_for(&manifest, 0);

    // 1. Wrong key rejected
    assert!(open_branch_bundle(&sealed.envelope_bytes, &wrong_key, &store, &expect).is_err());

    // 2. Flip a byte in authenticated header (version/flags/nonce/len) -> rejected
    let mut bad_header = sealed.envelope_bytes.clone();
    bad_header[7] ^= 0x01;
    assert!(open_branch_bundle(&bad_header, &key, &store, &expect).is_err());

    // 3. Flip a byte in envelope ciphertext -> rejected
    let mut bad_env_ct = sealed.envelope_bytes.clone();
    let last = bad_env_ct.len() - 1;
    bad_env_ct[last] ^= 0x80;
    assert!(open_branch_bundle(&bad_env_ct, &key, &store, &expect).is_err());

    // 4. Flip a byte in a stored encrypted chunk -> rejected
    let mut tampered_store = store.clone();
    let ids = tampered_store.chunk_ids();
    let first_id = ids[0].clone();
    let second_id = ids[1].clone();
    tampered_store.get_mut(&first_id).unwrap()[0] ^= 0xFF;
    assert!(open_branch_bundle(&sealed.envelope_bytes, &key, &tampered_store, &expect).is_err());

    // 5. Swapping ciphertext between two valid chunk IDs -> rejected
    let mut swapped_store = store.clone();
    let ct0 = swapped_store.get(&first_id).unwrap().to_vec();
    let ct1 = swapped_store.get(&second_id).unwrap().to_vec();
    swapped_store.insert(first_id.clone(), ct1);
    swapped_store.insert(second_id, ct0);
    assert!(open_branch_bundle(&sealed.envelope_bytes, &key, &swapped_store, &expect).is_err());

    // 6. Missing chunk -> rejected
    let mut missing_store = store;
    missing_store.remove(&first_id);
    assert!(open_branch_bundle(&sealed.envelope_bytes, &key, &missing_store, &expect).is_err());
}

#[test]
fn voice_pin_annotation_wire_json_roundtrips_and_validates_inputs() {
    let ann = VoicePinAnnotation {
        audio_opus_or_wav: sample_wav_audio(),
        transcript: "Tighten card padding".into(),
        circle_norm_rect: NormalizedRect {
            x: 0.25,
            y: 0.30,
            width: 0.50,
            height: 0.20,
        },
        hit_element_id: "home.hero_card".into(),
        matched_source_file: Some("App/Home/HeroCard.swift".into()),
        matched_source_line: Some(27),
        matched_view_type: Some("HeroCard".into()),
        agent_session_id: Some("sess-123".into()),
        branch_commit: "deadbeef".into(),
        live_activity_status: LiveActivityStatus::DispatchedToAgent {
            agent_session_id: "sess-123".into(),
        },
    };
    let wire = ann.to_wire_json().unwrap();
    let decoded = VoicePinAnnotation::from_wire_json(&wire).unwrap();
    assert_eq!(decoded, ann);

    // Also accept ISO BMFF .m4a container produced by AVAudioRecorder on iOS.
    let mut m4a_ann = ann.clone();
    m4a_ann.audio_opus_or_wav = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00".to_vec();
    assert!(m4a_ann.validate().is_ok());

    // Backward compatibility: legacy JSON without matched_source_* or agent_session_id still parses.
    let legacy_json = serde_json::json!({
        "audio_opus_or_wav": BASE64_STD.encode(sample_wav_audio()),
        "transcript": "Legacy note",
        "circle_norm_rect": {"x": 0.1, "y": 0.2, "width": 0.3, "height": 0.2},
        "hit_element_id": "legacy.btn",
        "branch_commit": "deadbeef",
        "live_activity_status": {"state": "queued"}
    })
    .to_string();
    let legacy_decoded = VoicePinAnnotation::from_wire_json(&legacy_json).unwrap();
    assert!(legacy_decoded.matched_source_file.is_none());
    assert!(legacy_decoded.agent_session_id.is_none());

    // Reject invalid audio payload
    let mut bad_audio = ann.clone();
    bad_audio.audio_opus_or_wav = b"not-audio".to_vec();
    assert!(bad_audio.validate().is_err());

    // Reject out-of-bounds circle rect
    let mut bad_rect = ann;
    bad_rect.circle_norm_rect.x = 0.8;
    bad_rect.circle_norm_rect.width = 0.5;
    assert!(bad_rect.validate().is_err());

    // Canonical on-device Edge Handle `voice_pin` payload (with m4a audio and without audio).
    let device_m4a = serde_json::json!({
        "kind": "voice_pin",
        "pin_id": "pin-001",
        "branch_commit": "feat-tabs",
        "circle_norm_rect": {"x": 0.15, "y": 0.25, "width": 0.35, "height": 0.15},
        "transcript": "Center icon in tab bar",
        "hit_element_id": "xcloom.src:App/TabView.swift:18:MainTabView",
        "matched_source_file": "App/TabView.swift",
        "matched_source_line": 18,
        "matched_view_type": "MainTabView",
        "audio_opus_or_wav": BASE64_STD.encode(b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00"),
        "live_activity_status": {"state": "queued"}
    })
    .to_string();
    let parsed_m4a = VoicePinAnnotation::from_wire_json(&device_m4a).unwrap();
    assert_eq!(parsed_m4a.transcript, "Center icon in tab bar");
    assert_eq!(
        voice_pin_audio_extension(&parsed_m4a.audio_opus_or_wav),
        Some("m4a")
    );

    // Audio-less note-only device pin decodes cleanly while still rejecting corrupt non-empty audio.
    let note_only = serde_json::json!({
        "kind": "voice_pin",
        "branch_name": "main",
        "normalized_rect": {"x": 0.1, "y": 0.1, "width": 0.2, "height": 0.2},
        "note": "Check dark mode contrast",
        "matched_source_type": "CardView"
    })
    .to_string();
    let parsed_note = VoicePinAnnotation::from_wire_json(&note_only).unwrap();
    assert!(parsed_note.audio_opus_or_wav.is_empty());
    assert_eq!(parsed_note.transcript, "Check dark mode contrast");
    assert_eq!(parsed_note.matched_view_type.as_deref(), Some("CardView"));
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::default()
    })]

    #[test]
    fn prop_xcbr_roundtrips_and_rejects_any_single_bit_envelope_flip(
        key_bytes in proptest::array::uniform32(proptest::prelude::any::<u8>()),
        payload_len in 16usize..4096,
        seed in proptest::prelude::any::<u8>(),
        flip_pos_raw in proptest::prelude::any::<usize>(),
        flip_bit in 0u8..8,
    ) {
        let key = XcbrKey::from_bytes(key_bytes);
        let mut store = XcbrChunkStore::new();
        let dylib: Vec<u8> = (0..payload_len)
            .map(|idx| seed.wrapping_add((idx % 251) as u8))
            .collect();
        let manifest = BranchManifest {
            branch_name: "feat/prop".into(),
            base_commit: "0000000000000000000000000000000000000001".into(),
            head_commit: "0000000000000000000000000000000000000002".into(),
            switch_gear: SwitchGear::InProcessDylib,
            api_base_override: None,
            agent_session_id: None,
            dylib_bytes: dylib,
            assets_car_bytes: None,
            before_after_preview_hashes: BeforeAfterPreviewHashes {
                before_sha256: sha256_hex(b"b"),
                after_sha256: sha256_hex(b"a"),
                route_previews: BTreeMap::new(),
            },
        };

        let sealed = seal_branch_bundle(&manifest, &[], &key, 1, &mut store).unwrap();
    let expect = expect_for(&manifest, 0);
        let opened = open_branch_bundle(&sealed.envelope_bytes, &key, &store, &expect).unwrap();
        proptest::prop_assert_eq!(opened.manifest, manifest);

        let mut flipped = sealed.envelope_bytes;
        let pos = flip_pos_raw % flipped.len();
        flipped[pos] ^= 1u8 << flip_bit;
        proptest::prop_assert!(open_branch_bundle(&flipped, &key, &store, &expect).is_err());
    }
}

#[test]
fn regression_b15_xcbr_binds_branch_commit_and_sequence() {
    let key = XcbrKey::generate();
    let mut store = XcbrChunkStore::new();
    let manifest = sample_manifest(
        deterministic_dylib_bytes(4096),
        "dddddddddddddddddddddddddddddddddddddddd",
    );
    let sealed = seal_branch_bundle(&manifest, &[], &key, 7, &mut store).unwrap();
    assert_eq!(sealed.sequence, 7);

    let ok = open_branch_bundle(
        &sealed.envelope_bytes,
        &key,
        &store,
        &expect_for(&manifest, 6),
    );
    assert!(ok.is_ok(), "{ok:?}");

    let mut other_branch = expect_for(&manifest, 0);
    other_branch.branch_name = "feat/other".into();
    let err = open_branch_bundle(&sealed.envelope_bytes, &key, &store, &other_branch).unwrap_err();
    assert!(
        format!("{err:#}").contains("another branch or commit"),
        "{err:#}"
    );

    let mut other_commit = expect_for(&manifest, 0);
    other_commit.head_commit = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into();
    assert!(open_branch_bundle(&sealed.envelope_bytes, &key, &store, &other_commit).is_err());

    for after in [7, 8] {
        let err = open_branch_bundle(
            &sealed.envelope_bytes,
            &key,
            &store,
            &expect_for(&manifest, after),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("replayed or stale"), "{err:#}");
    }

    // Raising the header sequence to get past a replay check breaks authentication.
    let mut bumped = sealed.envelope_bytes.clone();
    bumped[20..28].copy_from_slice(&100u64.to_le_bytes());
    assert!(open_branch_bundle(&bumped, &key, &store, &expect_for(&manifest, 7)).is_err());

    assert!(seal_branch_bundle(&manifest, &[], &key, 0, &mut store).is_err());
}

#[test]
fn regression_p2_chunk_nonce_derives_from_encrypted_framed_bytes() {
    let key = XcbrKey::generate();
    let plain = vec![7u8; 4096];
    let zstd_framed = frame_chunk_payload(&plain).unwrap();
    let mut raw_framed = vec![CHUNK_CODEC_RAW];
    raw_framed.extend_from_slice(&plain);
    assert_ne!(zstd_framed, raw_framed);
    // Two encodings of the same plaintext must never share a key/nonce pair.
    let (k1, n1) = derive_chunk_key_and_nonce(&key, &sha256_bytes(&zstd_framed));
    let (k2, n2) = derive_chunk_key_and_nonce(&key, &sha256_bytes(&raw_framed));
    assert_ne!(n1, n2);
    assert_ne!(k1, k2);

    let mut store = XcbrChunkStore::new();
    let mut stats = XcbrDedupStats {
        total_chunks: 0,
        reused_chunks: 0,
        uploaded_chunks: 0,
        total_plaintext_bytes: 0,
        uploaded_ciphertext_bytes: 0,
    };
    let descs = seal_blob_chunks(&plain, &key, &mut store, &mut stats).unwrap();
    assert_eq!(
        descs[0].framed_sha256,
        hex::encode(sha256_bytes(&zstd_framed))
    );
    assert_eq!(open_blob_chunks(&descs, &key, &store).unwrap(), plain);
}

#[cfg(unix)]
#[test]
fn regression_p2_chunk_store_writes_only_new_chunks_atomically() {
    use std::os::unix::fs::MetadataExt;
    let td = tempfile::tempdir().unwrap();
    let id_a = sha256_hex(b"a");
    let id_b = sha256_hex(b"b");
    let mut store = XcbrChunkStore::new();
    store.insert(id_a.clone(), b"chunk-a".to_vec());
    assert_eq!(store.save_to_dir(td.path()).unwrap(), 1);
    let path_a = td.path().join(format!("{id_a}.xcbrchunk"));
    let ino_before = fs::metadata(&path_a).unwrap().ino();

    store.insert(id_b.clone(), b"chunk-b".to_vec());
    assert_eq!(
        store.save_to_dir(td.path()).unwrap(),
        1,
        "only the new chunk is written"
    );
    assert_eq!(
        fs::metadata(&path_a).unwrap().ino(),
        ino_before,
        "existing chunk untouched"
    );
    assert!(td.path().join(XCBR_STORE_LOCK_FILENAME).is_file());
    let leftovers: Vec<_> = fs::read_dir(td.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty());
    let reloaded = XcbrChunkStore::load_from_dir(td.path()).unwrap();
    assert_eq!(reloaded.get(&id_b), Some(&b"chunk-b"[..]));
}
