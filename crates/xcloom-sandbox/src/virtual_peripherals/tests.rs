use super::*;
use proptest::prelude::*;
use std::collections::BTreeMap;
use tempfile::TempDir;

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_wav_pcm16_mono_stereo_round_trip(
        sample_rate in prop::sample::select(vec![8_000u32, 16_000, 22_050, 44_100, 48_000]),
        channels in prop::sample::select(vec![1u16, 2u16]),
        frames in 0usize..=512,
        seed in any::<u64>(),
    ) {
        let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
        let count = frames * usize::from(channels);
        let mut samples = Vec::with_capacity(count);
        for _ in 0..count {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            samples.push((state & 0xffff) as i16);
        }
        let wav = WavPcm16 {
            sample_rate,
            channels,
            samples,
        };
        let encoded = encode_wav_pcm16(&wav).unwrap();
        prop_assert_eq!(&encoded[0..4], b"RIFF");
        prop_assert_eq!(&encoded[8..12], b"WAVE");
        prop_assert_eq!(encoded.len(), 44 + count * 2);

        let decoded = decode_wav_pcm16(&encoded).unwrap();
        prop_assert_eq!(decoded, wav);
    }
}

#[test]
fn sine_wave_generation_and_controller_fixtures_round_trip() {
    let tmp = TempDir::new().unwrap();
    let ctrl = VirtualPeripheralController::new(tmp.path()).unwrap();

    let sine = generate_sine_wave_pcm16(440.0, 16_000, 1, 800, 0.8).unwrap();
    assert_eq!(sine.samples.len(), 800);
    assert!(sine.samples.iter().any(|&s| s > 20_000));
    assert!(sine.samples.iter().any(|&s| s < -20_000));

    ctrl.write_audio_wav(&sine).unwrap();
    assert_eq!(ctrl.read_audio_wav().unwrap(), sine);

    // Camera RGBA round-trip
    let rgba = vec![
        10, 20, 30, 255, 40, 50, 60, 255, // row 0
        70, 80, 90, 255, 100, 110, 120, 255, // row 1
    ];
    ctrl.write_camera_rgba(2, 2, &rgba).unwrap();
    let (w, h, read_rgba) = ctrl.read_camera_rgba().unwrap();
    assert_eq!((w, h, read_rgba), (2, 2, rgba));

    // GPS tunnel -> street transition
    let tunnel = VirtualLocation {
        lat: 37.7749,
        lon: -122.4194,
        accuracy_m: 150.0,
        signal_lost: true,
    };
    ctrl.set_location(&tunnel).unwrap();
    assert_eq!(ctrl.read_location().unwrap(), tunnel);

    let street = VirtualLocation {
        lat: 37.7755,
        lon: -122.4188,
        accuracy_m: 4.5,
        signal_lost: false,
    };
    ctrl.set_location(&street).unwrap();
    assert_eq!(ctrl.read_location().unwrap(), street);

    // StoreKit default + per-product override
    let mut overrides = BTreeMap::new();
    overrides.insert("com.example.yearly".to_string(), StoreKitSimState::Refunded);
    ctrl.set_storekit_entitlements(StoreKitSimState::BillingRetry, &overrides)
        .unwrap();
    assert_eq!(
        ctrl.read_storekit_state(None).unwrap(),
        StoreKitSimState::BillingRetry
    );
    assert_eq!(
        ctrl.read_storekit_state(Some("com.example.monthly"))
            .unwrap(),
        StoreKitSimState::BillingRetry
    );
    assert_eq!(
        ctrl.read_storekit_state(Some("com.example.yearly"))
            .unwrap(),
        StoreKitSimState::Refunded
    );
}

#[test]
fn tcc_symbol_gate_detects_forbidden_symbols_and_accepts_libc() {
    let clean = vec![
        "_fopen".to_string(),
        "_fread".to_string(),
        "_strtod".to_string(),
    ];
    assert!(assert_zero_tcc_media_symbols(&clean).is_ok());

    for bad in [
        "_OBJC_CLASS_$_AVCaptureSession",
        "_AudioUnitInitialize",
        "_AVAudioRecorder",
    ] {
        let syms = vec!["_fopen".to_string(), bad.to_string()];
        assert!(
            assert_zero_tcc_media_symbols(&syms).is_err(),
            "must reject forbidden symbol {bad}"
        );
    }
}

#[test]
fn wav_decoder_rejects_malformed_and_unsupported_inputs() {
    // Truncated header
    assert!(decode_wav_pcm16(b"RIFF").is_err());

    // Valid baseline, then corrupt key fields
    let valid = encode_wav_pcm16(&WavPcm16 {
        sample_rate: 16_000,
        channels: 1,
        samples: vec![100, -100, 200, -200],
    })
    .unwrap();

    // Non-PCM format (IEEE float = 3)
    let mut non_pcm = valid.clone();
    non_pcm[20..22].copy_from_slice(&3u16.to_le_bytes());
    assert!(decode_wav_pcm16(&non_pcm).is_err());

    // Unsupported channel count (3 channels)
    let mut bad_ch = valid.clone();
    bad_ch[22..24].copy_from_slice(&3u16.to_le_bytes());
    assert!(decode_wav_pcm16(&bad_ch).is_err());

    // Unsupported 24-bit depth
    let mut bad_bps = valid.clone();
    bad_bps[34..36].copy_from_slice(&24u16.to_le_bytes());
    assert!(decode_wav_pcm16(&bad_bps).is_err());

    // Unaligned data chunk size (odd byte count)
    let mut bad_data = valid;
    bad_data[40..44].copy_from_slice(&5u32.to_le_bytes());
    assert!(decode_wav_pcm16(&bad_data).is_err());
}

#[test]
fn virtual_peripherals_platform_validation_accepts_macos_and_ios_simulator_only() {
    assert_eq!(
        validate_virtual_peripherals_platform("macos").unwrap(),
        "macos"
    );
    assert_eq!(
        validate_virtual_peripherals_platform("ios-simulator").unwrap(),
        "ios-simulator"
    );
    let td = tempfile::TempDir::new().unwrap();
    for unsupported in ["ios", "ios-device", "visionos"] {
        let err =
            compile_virtual_peripherals_dylib_for_platform(td.path(), unsupported).unwrap_err();
        assert!(
            err.to_string()
                .contains("XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED"),
            "expected XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED for {unsupported}, got: {err}"
        );
    }
}

#[test]
fn virtual_peripheral_config_rejects_invalid_network_chaos_and_ignores_nested_unrelated_keys() {
    let nested_unrelated: VirtualPeripheralConfig = serde_json::from_str(
        r#"{"unrelated":{"lat":1.23,"lon":4.56,"state":"expired","network_chaos":{"mode":"http-fault"}}}"#,
    )
    .expect("parse unrelated nested config");
    assert!(nested_unrelated.location.is_none());
    assert!(nested_unrelated.effective_storekit_state().is_none());
    assert!(nested_unrelated.network_chaos.is_none());

    let bad_status = VirtualPeripheralConfig {
        network_chaos: Some(VirtualNetworkChaosConfig {
            mode: "http-fault".to_string(),
            match_hosts: vec!["127.0.0.1".to_string()],
            path_prefix: "/api/fault".to_string(),
            status_code: Some(200),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(bad_status.validate().is_err());

    let blackhole_with_latency = VirtualPeripheralConfig {
        network_chaos: Some(VirtualNetworkChaosConfig {
            mode: "blackhole".to_string(),
            match_hosts: vec!["127.0.0.1".to_string()],
            path_prefix: "/api/fault".to_string(),
            latency_ms: Some(1500),
            ..Default::default()
        }),
        ..Default::default()
    };
    let bh_err = blackhole_with_latency
        .validate()
        .expect_err("blackhole + latency_ms > 0 must fail closed");
    assert!(
        bh_err.to_string().contains("XCLOOM-SANDBOX-CHAOS-INVALID"),
        "expected XCLOOM-SANDBOX-CHAOS-INVALID, got: {bh_err}"
    );
}
