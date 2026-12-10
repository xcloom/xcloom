//! Fast T0 unit and property tests for `zstd_patch` planning, serde wire contract, single-shot
//! `ZSTD_compress2` `--patch-from` encoding, and preallocated `mmap` reconstruction.

use std::fs;
use std::path::Path;

use proptest::prelude::*;
use tempfile::TempDir;
use xcloom_core::fs_safe::read_bounded_regular_bytes;
use zstd::zstd_safe::{zstd_sys, CCtx, CParameter, InBuffer, OutBuffer};

use super::codec::{
    apply_patch_file, compress_prefix_single_shot, encode_patch_file,
    encode_patch_file_with_policy, parse_zstd_frame_window_size, sha256_hex, DeltaApplyError,
    DeltaEncodeError,
};
use super::plan::{
    effective_window_log, max_acceptable_patch_bytes, patch_meets_savings_threshold,
    plan_delta_transfer, ArtifactFileMeta, CandidatePatchMeta, DeltaConfig, DeltaDeliveryPolicy,
    DeltaPatchManifest, DeltaPlanError, DeltaTransferPlan, WholeFileFallbackReason,
    BASIS_POINTS_DENOM, DEFAULT_COMPRESSION_LEVEL, DEFAULT_WINDOW_LOG, DELTA_PATCH_SCHEMA_VERSION,
    MAX_DELTA_INPUT_BYTES, MAX_MANIFEST_JSON_BYTES, MAX_WINDOW_LOG, MIN_WINDOW_LOG,
};

fn deterministic_high_entropy_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed;
    while out.len() < len {
        // SplitMix64 yields high-entropy incompressible bytes so plain zstd cannot compress
        // without referencing the base prefix.
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

fn read_test_bytes(path: &Path) -> Vec<u8> {
    read_bounded_regular_bytes(path, MAX_DELTA_INPUT_BYTES, None).expect("read bounded test bytes")
}

fn dir_entry_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

fn sha_repeat(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn make_unknown_content_size_zstd_frame(payload: &[u8], window_log: u32) -> Vec<u8> {
    let mut cctx = CCtx::try_create().expect("create CCtx");
    cctx.set_parameter(CParameter::CompressionLevel(3))
        .expect("set level");
    cctx.set_parameter(CParameter::WindowLog(window_log))
        .expect("set window log");
    cctx.set_parameter(CParameter::ContentSizeFlag(false))
        .expect("disable content size");
    cctx.set_pledged_src_size(None).expect("unset pledged size");

    let mut compressed = Vec::new();
    let mut scratch = vec![0u8; 64 * 1024];
    let mut in_buf = InBuffer::around(payload);
    while in_buf.pos < in_buf.src.len() {
        let mut out_buf = OutBuffer::around(&mut scratch[..]);
        cctx.compress_stream2(
            &mut out_buf,
            &mut in_buf,
            zstd_sys::ZSTD_EndDirective::ZSTD_e_continue,
        )
        .expect("compress stream continue");
        compressed.extend_from_slice(out_buf.as_slice());
    }
    loop {
        let mut empty = InBuffer::around(&[]);
        let mut out_buf = OutBuffer::around(&mut scratch[..]);
        let rem = cctx
            .compress_stream2(
                &mut out_buf,
                &mut empty,
                zstd_sys::ZSTD_EndDirective::ZSTD_e_end,
            )
            .expect("compress stream end");
        compressed.extend_from_slice(out_buf.as_slice());
        if rem == 0 {
            break;
        }
    }
    compressed
}

#[test]
fn policy_defaults_disabled_and_config_defaults_match_spec() {
    assert_eq!(
        DeltaDeliveryPolicy::default(),
        DeltaDeliveryPolicy::Disabled
    );
    let cfg = DeltaConfig::default();
    assert_eq!(cfg.compression_level, DEFAULT_COMPRESSION_LEVEL);
    assert_eq!(cfg.compression_level, 9);
    assert_eq!(cfg.window_log, DEFAULT_WINDOW_LOG);
    assert_eq!(cfg.window_log, 28);
    assert_eq!(cfg.max_input_bytes, MAX_DELTA_INPUT_BYTES);
    assert_eq!(cfg.max_input_bytes, 256 * 1024 * 1024);
    assert_eq!(cfg.min_savings_bps, 0);
    assert_eq!(cfg.validate(), Ok(()));

    // Encode config still enforces compression_level bounds.
    assert_eq!(
        DeltaConfig {
            compression_level: 0,
            ..DeltaConfig::default()
        }
        .validate(),
        Err(DeltaPlanError::InvalidCompressionLevel(0))
    );
}

#[test]
fn serde_json_wire_contract_golden_locks_all_reasons_and_manifest_fields() {
    let reason_cases = [
        (
            WholeFileFallbackReason::PolicyDisabled,
            "\"policy_disabled\"",
        ),
        (WholeFileFallbackReason::MissingBase, "\"missing_base\""),
        (WholeFileFallbackReason::BaseTooLarge, "\"base_too_large\""),
        (
            WholeFileFallbackReason::TargetTooLarge,
            "\"target_too_large\"",
        ),
        (
            WholeFileFallbackReason::IdenticalToBase,
            "\"identical_to_base\"",
        ),
        (
            WholeFileFallbackReason::PatchNotSmaller,
            "\"patch_not_smaller\"",
        ),
        (
            WholeFileFallbackReason::CorruptOrUnsupported,
            "\"corrupt_or_unsupported\"",
        ),
    ];
    for (reason, expected_json) in reason_cases {
        let encoded = serde_json::to_string(&reason).expect("serialize reason");
        assert_eq!(encoded, expected_json);
        let decoded: WholeFileFallbackReason =
            serde_json::from_str(&encoded).expect("deserialize reason");
        assert_eq!(decoded, reason);

        let plan = DeltaTransferPlan::WholeFile { reason };
        let plan_json = serde_json::to_string(&plan).expect("serialize whole-file plan");
        assert_eq!(
            plan_json,
            format!("{{\"kind\":\"whole_file\",\"reason\":{expected_json}}}")
        );
        let decoded_plan: DeltaTransferPlan =
            serde_json::from_str(&plan_json).expect("deserialize whole-file plan");
        assert_eq!(decoded_plan, plan);
    }

    assert_eq!(
        serde_json::to_string(&DeltaDeliveryPolicy::Disabled).expect("serialize disabled"),
        "{\"mode\":\"disabled\"}"
    );
    let enabled_json = serde_json::to_string(&DeltaDeliveryPolicy::Enabled(DeltaConfig::default()))
        .expect("serialize enabled");
    assert_eq!(
        enabled_json,
        "{\"mode\":\"enabled\",\"compression_level\":9,\"window_log\":28,\"max_input_bytes\":268435456,\"min_savings_bps\":0}"
    );

    let manifest_wire = format!(
        "{{\"schema_version\":1,\"base_sha256\":\"{}\",\"target_sha256\":\"{}\",\"patch_sha256\":\"{}\",\"base_size_bytes\":1024,\"target_size_bytes\":2048,\"patch_size_bytes\":128,\"window_log\":27,\"compression_level\":9}}",
        sha_repeat('a'),
        sha_repeat('b'),
        sha_repeat('c'),
    );
    let parsed =
        DeltaPatchManifest::from_json_bytes(manifest_wire.as_bytes()).expect("parse golden json");
    assert_eq!(
        String::from_utf8(parsed.to_json_bytes().expect("serialize golden")).expect("utf8"),
        manifest_wire
    );

    let delta_plan = DeltaTransferPlan::DeltaPatch {
        manifest: parsed.clone(),
    };
    let delta_plan_json = serde_json::to_string(&delta_plan).expect("serialize delta_patch plan");
    assert_eq!(
        delta_plan_json,
        format!("{{\"kind\":\"delta_patch\",\"manifest\":{manifest_wire}}}")
    );
    let decoded_delta_plan: DeltaTransferPlan =
        serde_json::from_str(&delta_plan_json).expect("deserialize delta_patch plan");
    assert_eq!(decoded_delta_plan, delta_plan);

    // Omitted compression_level deserializes to 0 and still validates for decode.
    let no_level_wire = format!(
        "{{\"schema_version\":1,\"base_sha256\":\"{}\",\"target_sha256\":\"{}\",\"patch_sha256\":\"{}\",\"base_size_bytes\":1024,\"target_size_bytes\":2048,\"patch_size_bytes\":128,\"window_log\":28}}",
        sha_repeat('a'),
        sha_repeat('b'),
        sha_repeat('c'),
    );
    let parsed_no_level = DeltaPatchManifest::from_json_bytes(no_level_wire.as_bytes())
        .expect("decode validation must not depend on compression_level");
    assert_eq!(parsed_no_level.compression_level, 0);
}

#[test]
fn plan_delta_transfer_covers_all_fallback_reasons_and_success() {
    let base = ArtifactFileMeta {
        sha256: sha_repeat('a'),
        size_bytes: 1_000_000,
    };
    let target = ArtifactFileMeta {
        sha256: sha_repeat('b'),
        size_bytes: 1_000_500,
    };
    let good_patch = CandidatePatchMeta {
        patch_sha256: sha_repeat('c'),
        patch_size_bytes: 25_000,
        window_log: 22,
        compression_level: 9,
    };
    let enabled = DeltaDeliveryPolicy::Enabled(DeltaConfig::default());

    assert_eq!(
        plan_delta_transfer(
            &DeltaDeliveryPolicy::Disabled,
            Some(&base),
            &target,
            Some(&good_patch),
        ),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::PolicyDisabled,
        }
    );

    assert_eq!(
        plan_delta_transfer(&enabled, None, &target, Some(&good_patch)),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::MissingBase,
        }
    );

    let huge_base = ArtifactFileMeta {
        sha256: sha_repeat('a'),
        size_bytes: MAX_DELTA_INPUT_BYTES + 1,
    };
    assert_eq!(
        plan_delta_transfer(&enabled, Some(&huge_base), &target, Some(&good_patch)),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::BaseTooLarge,
        }
    );

    let huge_target = ArtifactFileMeta {
        sha256: sha_repeat('b'),
        size_bytes: MAX_DELTA_INPUT_BYTES + 1,
    };
    assert_eq!(
        plan_delta_transfer(&enabled, Some(&base), &huge_target, Some(&good_patch)),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::TargetTooLarge,
        }
    );

    assert_eq!(
        plan_delta_transfer(&enabled, Some(&base), &base, Some(&good_patch)),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::IdenticalToBase,
        }
    );

    let mismatched_same_sha = ArtifactFileMeta {
        sha256: base.sha256.clone(),
        size_bytes: base.size_bytes + 1,
    };
    assert_eq!(
        plan_delta_transfer(
            &enabled,
            Some(&base),
            &mismatched_same_sha,
            Some(&good_patch)
        ),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::CorruptOrUnsupported,
        }
    );

    let equal_patch = CandidatePatchMeta {
        patch_size_bytes: target.size_bytes,
        ..good_patch.clone()
    };
    assert_eq!(
        plan_delta_transfer(&enabled, Some(&base), &target, Some(&equal_patch)),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::PatchNotSmaller,
        }
    );

    let strict_policy = DeltaDeliveryPolicy::Enabled(DeltaConfig {
        min_savings_bps: 1_000,
        ..DeltaConfig::default()
    });
    let shallow_patch = CandidatePatchMeta {
        patch_size_bytes: 950_000,
        ..good_patch.clone()
    };
    assert_eq!(
        plan_delta_transfer(&strict_policy, Some(&base), &target, Some(&shallow_patch)),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::PatchNotSmaller,
        }
    );

    let wlog_27_policy = DeltaDeliveryPolicy::Enabled(DeltaConfig {
        window_log: 27,
        ..DeltaConfig::default()
    });
    let wlog_28_patch = CandidatePatchMeta {
        window_log: 28,
        ..good_patch.clone()
    };
    assert_eq!(
        plan_delta_transfer(&wlog_27_policy, Some(&base), &target, Some(&wlog_28_patch)),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::CorruptOrUnsupported,
        }
    );

    assert_eq!(
        plan_delta_transfer(&enabled, Some(&base), &target, None),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::CorruptOrUnsupported,
        }
    );
    let bad_sha_patch = CandidatePatchMeta {
        patch_sha256: "UPPERCASE_INVALID".to_string(),
        ..good_patch.clone()
    };
    assert_eq!(
        plan_delta_transfer(&enabled, Some(&base), &target, Some(&bad_sha_patch)),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::CorruptOrUnsupported,
        }
    );

    let plan = plan_delta_transfer(&enabled, Some(&base), &target, Some(&good_patch));
    let expected = DeltaPatchManifest {
        schema_version: DELTA_PATCH_SCHEMA_VERSION,
        base_sha256: base.sha256,
        target_sha256: target.sha256,
        patch_sha256: good_patch.patch_sha256,
        base_size_bytes: base.size_bytes,
        target_size_bytes: target.size_bytes,
        patch_size_bytes: good_patch.patch_size_bytes,
        window_log: good_patch.window_log,
        compression_level: good_patch.compression_level,
    };
    assert_eq!(plan, DeltaTransferPlan::DeltaPatch { manifest: expected });
}

#[test]
fn manifest_json_round_trip_and_negative_validation() {
    let valid = DeltaPatchManifest {
        schema_version: DELTA_PATCH_SCHEMA_VERSION,
        base_sha256: sha_repeat('0'),
        target_sha256: sha_repeat('1'),
        patch_sha256: sha_repeat('2'),
        base_size_bytes: 1024,
        target_size_bytes: 2048,
        patch_size_bytes: 128,
        window_log: 27,
        compression_level: 9,
    };
    let json = valid.to_json_bytes().expect("serialize manifest");
    let parsed = DeltaPatchManifest::from_json_bytes(&json).expect("parse manifest");
    assert_eq!(parsed, valid);

    // Oversized JSON rejected before parsing.
    let oversized = vec![b' '; MAX_MANIFEST_JSON_BYTES + 1];
    assert!(matches!(
        DeltaPatchManifest::from_json_bytes(&oversized),
        Err(DeltaPlanError::ManifestJsonTooLarge { .. })
    ));

    // Invalid schema version, uppercase SHA, window_log bounds, zero patch size, > 256 MiB.
    assert_eq!(
        DeltaPatchManifest {
            schema_version: 2,
            ..valid.clone()
        }
        .validate(),
        Err(DeltaPlanError::InvalidSchemaVersion(2))
    );
    assert!(matches!(
        DeltaPatchManifest {
            base_sha256: sha_repeat('A'),
            ..valid.clone()
        }
        .validate(),
        Err(DeltaPlanError::InvalidSha256 {
            field: "base_sha256",
            ..
        })
    ));
    assert_eq!(
        DeltaPatchManifest {
            window_log: MAX_WINDOW_LOG + 1,
            ..valid.clone()
        }
        .validate(),
        Err(DeltaPlanError::InvalidWindowLog(29))
    );
    assert_eq!(
        DeltaPatchManifest {
            window_log: MIN_WINDOW_LOG - 1,
            ..valid.clone()
        }
        .validate(),
        Err(DeltaPlanError::InvalidWindowLog(9))
    );
    assert_eq!(
        DeltaPatchManifest {
            patch_size_bytes: 0,
            ..valid.clone()
        }
        .validate(),
        Err(DeltaPlanError::EmptyPatchPayload)
    );
    assert!(matches!(
        DeltaPatchManifest {
            target_size_bytes: MAX_DELTA_INPUT_BYTES + 1,
            ..valid.clone()
        }
        .validate(),
        Err(DeltaPlanError::InputExceedsMaxBytes {
            field: "target_size_bytes",
            ..
        })
    ));
    // Decode manifest validation is decoupled from encoder compression_level provenance.
    assert_eq!(
        DeltaPatchManifest {
            compression_level: -5,
            ..valid
        }
        .validate(),
        Ok(())
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 40,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn savings_threshold_matches_max_acceptable_patch_bytes(
        target_bytes in 0u64..=MAX_DELTA_INPUT_BYTES,
        patch_bytes in 0u64..=MAX_DELTA_INPUT_BYTES,
        min_savings_bps in 0u32..=BASIS_POINTS_DENOM,
    ) {
        let max_ok = max_acceptable_patch_bytes(target_bytes, min_savings_bps);
        let accepted = patch_meets_savings_threshold(patch_bytes, target_bytes, min_savings_bps);
        let expected = patch_bytes > 0 && patch_bytes <= max_ok;
        prop_assert_eq!(accepted, expected);
    }

    #[test]
    fn effective_window_log_stays_within_bounds_and_covers_combined_size(
        base_bytes in 0u64..=MAX_DELTA_INPUT_BYTES,
        target_bytes in 0u64..=MAX_DELTA_INPUT_BYTES,
        max_wlog in MIN_WINDOW_LOG..=MAX_WINDOW_LOG,
    ) {
        let wlog = effective_window_log(base_bytes, target_bytes, max_wlog);
        prop_assert!(wlog >= MIN_WINDOW_LOG && wlog <= max_wlog);
        let combined = base_bytes.saturating_add(target_bytes);
        if combined <= (1u64 << max_wlog) {
            prop_assert!((1u64 << wlog) >= combined);
        } else {
            prop_assert_eq!(wlog, max_wlog);
        }
    }
}

#[test]
fn multi_mib_binary_delta_round_trip_and_window_log_enforcement() {
    let td = TempDir::new().expect("tempdir");
    let size = 2 * 1024 * 1024; // 2 MiB incompressible high-entropy payload.
    let base_bytes = deterministic_high_entropy_bytes(size, 0x1122_3344_5566_7788);

    // Simulate a size-shifting 1-line edit in the middle of a 2 MiB binary.
    let mut target_bytes = Vec::with_capacity(size + 96);
    let splice = size / 2;
    target_bytes.extend_from_slice(&base_bytes[..splice]);
    target_bytes.extend_from_slice(&deterministic_high_entropy_bytes(96, 0xfeed_face));
    target_bytes.extend_from_slice(&base_bytes[splice..]);

    let base_path = td.path().join("base.dylib");
    let target_path = td.path().join("target.dylib");
    let patch_path = td.path().join("delta.zst");
    let out_dir = td.path().join("out");
    let reconstructed_path = out_dir.join("reconstructed.dylib");
    fs::write(&base_path, &base_bytes).expect("write base");
    fs::write(&target_path, &target_bytes).expect("write target");

    let cfg = DeltaConfig::default();
    let plan = encode_patch_file(&base_path, &target_path, &patch_path, &cfg).expect("encode");
    let DeltaTransferPlan::DeltaPatch { manifest } = plan else {
        panic!("expected DeltaPatch plan, got {plan:?}");
    };

    assert_eq!(manifest.base_size_bytes, base_bytes.len() as u64);
    assert_eq!(manifest.target_size_bytes, target_bytes.len() as u64);
    assert_eq!(manifest.base_sha256, sha256_hex(&base_bytes));
    assert_eq!(manifest.target_sha256, sha256_hex(&target_bytes));
    assert_eq!(manifest.compression_level, 9);
    assert_eq!(manifest.window_log, 23);

    // Patch must be strictly < 5% of the 2 MiB target despite incompressible payload bytes.
    assert!(
        manifest.patch_size_bytes * 20 < manifest.target_size_bytes,
        "expected patch ({} B) < 5% of target ({} B)",
        manifest.patch_size_bytes,
        manifest.target_size_bytes
    );

    // Decoding the wlog-22/23 (2 MiB frame window) patch under manifest.window_log = 20 (1 MiB)
    // must fail closed before allocating or writing output.
    let tight_manifest = DeltaPatchManifest {
        window_log: 20,
        ..manifest.clone()
    };
    let tight_err = apply_patch_file(
        &base_path,
        &patch_path,
        &tight_manifest,
        &reconstructed_path,
    )
    .expect_err("wlog 20 decoder must reject 2 MiB frame window");
    assert!(matches!(tight_err, DeltaApplyError::PatchCorrupt { .. }));
    assert!(tight_err.should_fallback_to_whole_file());
    assert!(!reconstructed_path.exists());

    let report = apply_patch_file(&base_path, &patch_path, &manifest, &reconstructed_path)
        .expect("apply patch");
    assert_eq!(report.target_size_bytes, target_bytes.len() as u64);
    assert_eq!(report.target_sha256, manifest.target_sha256);
    assert_eq!(read_test_bytes(&reconstructed_path), target_bytes);
    assert_eq!(
        dir_entry_names(&out_dir),
        vec!["reconstructed.dylib".to_string()],
        "no stray temp files should remain after apply"
    );

    // Multi-segment (Window_Descriptor present) frame encoded with wlog = 22 must also fail when
    // decoded under manifest.window_log = 20.
    let multi_seg_patch = make_unknown_content_size_zstd_frame(&target_bytes[..64 * 1024], 22);
    let multi_seg_path = td.path().join("multi_seg_w22.zst");
    fs::write(&multi_seg_path, &multi_seg_patch).expect("write multi_seg");
    let multi_seg_manifest = DeltaPatchManifest {
        schema_version: DELTA_PATCH_SCHEMA_VERSION,
        base_sha256: sha256_hex(&base_bytes),
        target_sha256: sha256_hex(&target_bytes[..64 * 1024]),
        patch_sha256: sha256_hex(&multi_seg_patch),
        base_size_bytes: base_bytes.len() as u64,
        target_size_bytes: 64 * 1024,
        patch_size_bytes: multi_seg_patch.len() as u64,
        window_log: 20,
        compression_level: 3,
    };
    let multi_seg_out = td.path().join("multi_seg_out.bin");
    let multi_seg_err = apply_patch_file(
        &base_path,
        &multi_seg_path,
        &multi_seg_manifest,
        &multi_seg_out,
    )
    .expect_err("wlog 20 decoder must reject multi-segment wlog 22 window descriptor");
    assert!(matches!(
        multi_seg_err,
        DeltaApplyError::PatchCorrupt { .. }
    ));
    assert!(!multi_seg_out.exists());

    // Explicitly clamped wlog smaller than input size (wlog 14 = 16 KiB on 256 KiB inputs,
    // modeling wlog 27 on > 128 MiB binaries) encodes and decodes cleanly.
    let clamped_base = vec![0x22u8; 256 * 1024];
    let mut clamped_target = clamped_base.clone();
    clamped_target[100_000..100_064].fill(0x99);
    let cb_path = td.path().join("clamped_base.bin");
    let ct_path = td.path().join("clamped_target.bin");
    let cp_path = td.path().join("clamped.zst");
    let co_path = td.path().join("clamped_out.bin");
    fs::write(&cb_path, &clamped_base).expect("write clamped base");
    fs::write(&ct_path, &clamped_target).expect("write clamped target");

    let clamped_cfg = DeltaConfig {
        window_log: 14,
        ..DeltaConfig::default()
    };
    let DeltaTransferPlan::DeltaPatch {
        manifest: clamped_manifest,
    } = encode_patch_file(&cb_path, &ct_path, &cp_path, &clamped_cfg).expect("encode clamped wlog")
    else {
        panic!("expected DeltaPatch for clamped window_log");
    };
    assert_eq!(clamped_manifest.window_log, 14);
    apply_patch_file(&cb_path, &cp_path, &clamped_manifest, &co_path)
        .expect("apply clamped wlog patch");
    assert_eq!(read_test_bytes(&co_path), clamped_target);
}

#[test]
fn encoder_policy_fallbacks_never_create_patch_or_empty_parent_dirs() {
    let td = TempDir::new().expect("tempdir");
    let base_bytes = deterministic_high_entropy_bytes(64 * 1024, 0x1001);
    let unrelated_target = deterministic_high_entropy_bytes(64 * 1024, 0x9999);

    let base_path = td.path().join("base.bin");
    let same_path = td.path().join("same.bin");
    let unrelated_path = td.path().join("unrelated.bin");
    let uncreated_parent = td.path().join("never_created_parent");
    let patch_path = uncreated_parent.join("nested/patch.zst");
    fs::write(&base_path, &base_bytes).expect("write base");
    fs::write(&same_path, &base_bytes).expect("write same");
    fs::write(&unrelated_path, &unrelated_target).expect("write unrelated");

    assert_eq!(
        encode_patch_file_with_policy(
            Some(&base_path),
            &unrelated_path,
            &patch_path,
            &DeltaDeliveryPolicy::default(),
        )
        .expect("policy disabled"),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::PolicyDisabled,
        }
    );
    assert!(!uncreated_parent.exists());

    assert_eq!(
        encode_patch_file_with_policy(
            None,
            &unrelated_path,
            &patch_path,
            &DeltaDeliveryPolicy::Enabled(DeltaConfig::default()),
        )
        .expect("missing base"),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::MissingBase,
        }
    );
    assert!(!uncreated_parent.exists());

    assert_eq!(
        encode_patch_file(&base_path, &same_path, &patch_path, &DeltaConfig::default())
            .expect("identical"),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::IdenticalToBase,
        }
    );
    assert!(!uncreated_parent.exists());

    // Incompressible target triggers PatchNotSmaller via ZSTD_compress2 dstSize_tooSmall and must
    // NOT create missing parent directories.
    assert_eq!(
        encode_patch_file(
            &base_path,
            &unrelated_path,
            &patch_path,
            &DeltaConfig::default(),
        )
        .expect("incompressible fallback"),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::PatchNotSmaller,
        }
    );
    assert!(!patch_path.exists());
    assert!(
        !uncreated_parent.exists(),
        "PatchNotSmaller fallback must not create empty parent directories"
    );

    let small_cap = DeltaConfig {
        max_input_bytes: 16 * 1024,
        ..DeltaConfig::default()
    };
    let small_bytes = deterministic_high_entropy_bytes(8 * 1024, 0x2002);
    let small_path = td.path().join("small.bin");
    fs::write(&small_path, &small_bytes).expect("write small");
    assert_eq!(
        encode_patch_file(&base_path, &small_path, &patch_path, &small_cap).expect("base > cap"),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::BaseTooLarge,
        }
    );
    assert_eq!(
        encode_patch_file(&small_path, &unrelated_path, &patch_path, &small_cap)
            .expect("target > cap"),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::TargetTooLarge,
        }
    );
    assert!(!uncreated_parent.exists());
}

#[test]
fn zero_byte_base_and_zero_byte_target_handle_empty_files_cleanly() {
    let td = TempDir::new().expect("tempdir");
    let empty_path = td.path().join("empty.bin");
    let compressible_target = vec![0x5au8; 8192];
    let target_path = td.path().join("target.bin");
    let patch_path = td.path().join("empty_to_target.zst");
    let out_path = td.path().join("reconstructed.bin");
    fs::write(&empty_path, b"").expect("write empty");
    fs::write(&target_path, &compressible_target).expect("write target");

    // 0-byte base -> compressible 8 KiB target round-trips cleanly.
    let cfg = DeltaConfig::default();
    let plan = encode_patch_file(&empty_path, &target_path, &patch_path, &cfg)
        .expect("encode from 0-byte base");
    let DeltaTransferPlan::DeltaPatch { manifest } = plan else {
        panic!("expected DeltaPatch for compressible target, got {plan:?}");
    };
    assert_eq!(manifest.base_size_bytes, 0);
    apply_patch_file(&empty_path, &patch_path, &manifest, &out_path)
        .expect("apply with 0-byte base");
    assert_eq!(read_test_bytes(&out_path), compressible_target);

    // Non-empty base -> 0-byte target: encode_patch_file falls back (frame > 0 bytes).
    let to_empty_patch = td.path().join("to_empty.zst");
    assert_eq!(
        encode_patch_file(&target_path, &empty_path, &to_empty_patch, &cfg)
            .expect("encode to 0-byte target"),
        DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::PatchNotSmaller,
        }
    );
    assert!(!to_empty_patch.exists());

    // Direct 0-byte target reconstruction via apply_patch_file exercises the no-mmap empty-output
    // branch cleanly.
    let raw_patch = compress_prefix_single_shot(&compressible_target, b"", &cfg, 14, None)
        .expect("raw compress 0-byte target")
        .expect("unbounded");
    fs::write(&to_empty_patch, &raw_patch).expect("write 0-byte target patch");
    let zero_manifest = DeltaPatchManifest {
        schema_version: DELTA_PATCH_SCHEMA_VERSION,
        base_sha256: sha256_hex(&compressible_target),
        target_sha256: sha256_hex(b""),
        patch_sha256: sha256_hex(&raw_patch),
        base_size_bytes: compressible_target.len() as u64,
        target_size_bytes: 0,
        patch_size_bytes: raw_patch.len() as u64,
        window_log: 14,
        compression_level: cfg.compression_level,
    };
    let zero_out = td.path().join("zero_out.bin");
    let report = apply_patch_file(&target_path, &to_empty_patch, &zero_manifest, &zero_out)
        .expect("apply 0-byte target");
    assert_eq!(report.target_size_bytes, 0);
    assert_eq!(read_test_bytes(&zero_out), b"");
}

#[test]
fn apply_patch_fails_closed_on_corrupt_skippable_multiframe_mismatched_and_bomb_inputs() {
    let td = TempDir::new().expect("tempdir");
    let base_bytes = deterministic_high_entropy_bytes(256 * 1024, 0xaaaa);
    let mut target_bytes = base_bytes.clone();
    target_bytes[65_536..65_600].fill(0x42);

    let base_path = td.path().join("base.dylib");
    let target_path = td.path().join("target.dylib");
    let patch_path = td.path().join("valid.zst");
    fs::write(&base_path, &base_bytes).expect("write base");
    fs::write(&target_path, &target_bytes).expect("write target");

    let cfg = DeltaConfig::default();
    let DeltaTransferPlan::DeltaPatch { manifest } =
        encode_patch_file(&base_path, &target_path, &patch_path, &cfg).expect("encode valid")
    else {
        panic!("expected DeltaPatch");
    };
    let valid_patch_bytes = read_test_bytes(&patch_path);

    let out_dir = td.path().join("apply_out");
    fs::create_dir_all(&out_dir).expect("mkdir out_dir");
    let out_path = out_dir.join("target.dylib");
    let sentinel = b"existing-good-file-must-stay-untouched";
    fs::write(&out_path, sentinel).expect("write sentinel");

    let assert_untouched = || {
        assert_eq!(read_test_bytes(&out_path), sentinel);
        assert_eq!(
            dir_entry_names(&out_dir),
            vec!["target.dylib".to_string()],
            "failed apply must clean up all temp files"
        );
    };

    // 1. Bit-flipped patch (manifest patch_sha256 unchanged).
    let mut flipped = valid_patch_bytes.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    let flipped_path = td.path().join("flipped.zst");
    fs::write(&flipped_path, &flipped).expect("write flipped");
    let err = apply_patch_file(&base_path, &flipped_path, &manifest, &out_path)
        .expect_err("flipped patch must fail");
    assert!(matches!(err, DeltaApplyError::PatchCorrupt { .. }));
    assert!(err.should_fallback_to_whole_file());
    assert_untouched();

    // 2. Bit-flipped patch WITH updated manifest patch_sha256 (hits libzstd decoder directly).
    let flipped_manifest = DeltaPatchManifest {
        patch_sha256: sha256_hex(&flipped),
        ..manifest.clone()
    };
    let err = apply_patch_file(&base_path, &flipped_path, &flipped_manifest, &out_path)
        .expect_err("flipped patch with matching SHA must fail in zstd decode");
    assert!(matches!(err, DeltaApplyError::PatchCorrupt { .. }));
    assert!(err.should_fallback_to_whole_file());
    assert_untouched();

    // 3. Truncated patch (both original manifest size mismatch and updated manifest).
    let truncated = &valid_patch_bytes[..valid_patch_bytes.len() - 5];
    let trunc_path = td.path().join("truncated.zst");
    fs::write(&trunc_path, truncated).expect("write truncated");
    let err = apply_patch_file(&base_path, &trunc_path, &manifest, &out_path)
        .expect_err("truncated patch must fail");
    assert!(matches!(err, DeltaApplyError::PatchCorrupt { .. }));
    assert_untouched();

    let trunc_manifest = DeltaPatchManifest {
        patch_size_bytes: truncated.len() as u64,
        patch_sha256: sha256_hex(truncated),
        ..manifest.clone()
    };
    let err = apply_patch_file(&base_path, &trunc_path, &trunc_manifest, &out_path)
        .expect_err("truncated patch with matching SHA must fail");
    assert!(matches!(err, DeltaApplyError::PatchCorrupt { .. }));
    assert_untouched();

    // 4. Skippable zstd frame (0x184D2A50..=0x184D2A5F) explicitly rejected.
    let skippable = [0x50u8, 0x2A, 0x4D, 0x18, 0x04, 0x00, 0x00, 0x00, 1, 2, 3, 4];
    let skippable_path = td.path().join("skippable.zst");
    fs::write(&skippable_path, skippable).expect("write skippable");
    let skippable_manifest = DeltaPatchManifest {
        patch_size_bytes: skippable.len() as u64,
        patch_sha256: sha256_hex(&skippable),
        ..manifest.clone()
    };
    let err = apply_patch_file(&base_path, &skippable_path, &skippable_manifest, &out_path)
        .expect_err("skippable zstd frame must fail");
    assert!(matches!(err, DeltaApplyError::PatchCorrupt { .. }));
    assert!(err.to_string().contains("skippable"));
    assert_untouched();

    // 5. Concatenated multi-frame zstd patch rejected by find_frame_compressed_size.
    let mut multi_frame = valid_patch_bytes.clone();
    multi_frame.extend_from_slice(&valid_patch_bytes);
    let multi_frame_path = td.path().join("multi_frame.zst");
    fs::write(&multi_frame_path, &multi_frame).expect("write multi_frame");
    let multi_frame_manifest = DeltaPatchManifest {
        patch_size_bytes: multi_frame.len() as u64,
        patch_sha256: sha256_hex(&multi_frame),
        ..manifest.clone()
    };
    let err = apply_patch_file(
        &base_path,
        &multi_frame_path,
        &multi_frame_manifest,
        &out_path,
    )
    .expect_err("concatenated multi-frame patch must fail");
    assert!(matches!(err, DeltaApplyError::PatchCorrupt { .. }));
    assert_untouched();

    // 6. Wrong base file (same length, different bytes) and missing base file.
    let wrong_base_path = td.path().join("wrong_base.dylib");
    fs::write(
        &wrong_base_path,
        deterministic_high_entropy_bytes(base_bytes.len(), 0xbbbb),
    )
    .expect("write wrong base");
    let err = apply_patch_file(&wrong_base_path, &patch_path, &manifest, &out_path)
        .expect_err("wrong base must fail");
    assert!(matches!(err, DeltaApplyError::BaseMismatch { .. }));
    assert!(err.should_fallback_to_whole_file());
    assert_untouched();

    let err = apply_patch_file(
        &td.path().join("missing_base.dylib"),
        &patch_path,
        &manifest,
        &out_path,
    )
    .expect_err("missing base must fail");
    assert!(matches!(err, DeltaApplyError::BaseMismatch { .. }));
    assert!(err.should_fallback_to_whole_file());
    assert_untouched();

    // 7. Wrong expected target_sha256 (reconstructed output rejected before persist).
    let bad_target_manifest = DeltaPatchManifest {
        target_sha256: sha_repeat('f'),
        ..manifest.clone()
    };
    let err = apply_patch_file(&base_path, &patch_path, &bad_target_manifest, &out_path)
        .expect_err("wrong target sha must fail");
    assert!(matches!(err, DeltaApplyError::TargetHashMismatch { .. }));
    assert!(err.should_fallback_to_whole_file());
    assert_untouched();

    // 8. Manifest window_log > 28 and declared size > 256 MiB rejected before I/O.
    let bad_wlog_manifest = DeltaPatchManifest {
        window_log: 29,
        ..manifest.clone()
    };
    let err = apply_patch_file(&base_path, &patch_path, &bad_wlog_manifest, &out_path)
        .expect_err("wlog > 28 must fail");
    assert!(matches!(
        err,
        DeltaApplyError::InvalidManifest(DeltaPlanError::InvalidWindowLog(29))
    ));
    assert!(err.should_fallback_to_whole_file());
    assert_untouched();

    let huge_target_manifest = DeltaPatchManifest {
        target_size_bytes: MAX_DELTA_INPUT_BYTES + 1,
        ..manifest.clone()
    };
    let err = apply_patch_file(&base_path, &patch_path, &huge_target_manifest, &out_path)
        .expect_err("declared target > 256 MiB must fail");
    assert!(matches!(
        err,
        DeltaApplyError::InvalidManifest(DeltaPlanError::InputExceedsMaxBytes {
            field: "target_size_bytes",
            ..
        })
    ));
    assert_untouched();

    // 9. Declared-size zstd decompression bomb (frameContentSize = 512 KiB, manifest says 4 KiB).
    let bomb_plain = vec![0u8; 512 * 1024];
    let known_bomb = compress_prefix_single_shot(b"", &bomb_plain, &cfg, 20, None)
        .expect("compress bomb")
        .expect("unbounded");
    let known_bomb_path = td.path().join("known_bomb.zst");
    fs::write(&known_bomb_path, &known_bomb).expect("write known bomb");
    let known_bomb_manifest = DeltaPatchManifest {
        schema_version: DELTA_PATCH_SCHEMA_VERSION,
        base_sha256: sha256_hex(&base_bytes),
        target_sha256: sha_repeat('e'),
        patch_sha256: sha256_hex(&known_bomb),
        base_size_bytes: base_bytes.len() as u64,
        target_size_bytes: 4096,
        patch_size_bytes: known_bomb.len() as u64,
        window_log: 20,
        compression_level: 9,
    };
    let err = apply_patch_file(
        &base_path,
        &known_bomb_path,
        &known_bomb_manifest,
        &out_path,
    )
    .expect_err("declared-size bomb must fail");
    assert!(matches!(
        err,
        DeltaApplyError::DecompressedSizeMismatch {
            expected: 4096,
            observed: 524_288,
        }
    ));
    assert!(err.should_fallback_to_whole_file());
    assert_untouched();

    // 10. Unknown-content-size zstd bomb caught by single-shot dstSize_tooSmall overflow error.
    let unknown_bomb = make_unknown_content_size_zstd_frame(&vec![0u8; 256 * 1024], 16);
    let unknown_bomb_path = td.path().join("unknown_bomb.zst");
    fs::write(&unknown_bomb_path, &unknown_bomb).expect("write unknown bomb");
    let unknown_bomb_manifest = DeltaPatchManifest {
        schema_version: DELTA_PATCH_SCHEMA_VERSION,
        base_sha256: sha256_hex(&base_bytes),
        target_sha256: sha_repeat('d'),
        patch_sha256: sha256_hex(&unknown_bomb),
        base_size_bytes: base_bytes.len() as u64,
        target_size_bytes: 4096,
        patch_size_bytes: unknown_bomb.len() as u64,
        window_log: 20,
        compression_level: 3,
    };
    let err = apply_patch_file(
        &base_path,
        &unknown_bomb_path,
        &unknown_bomb_manifest,
        &out_path,
    )
    .expect_err("unknown-content-size bomb must fail");
    assert!(
        matches!(
            err,
            DeltaApplyError::DecompressedSizeMismatch { expected: 4096, .. }
        ),
        "expected DecompressedSizeMismatch for unknown-size bomb, got {err:?}"
    );
    assert!(err.should_fallback_to_whole_file());
    assert_untouched();

    // 11. 0-byte target unknown-content-size bomb caught by single-shot decompress(&mut []).
    let tiny_bomb = make_unknown_content_size_zstd_frame(&[0x77u8; 128], 16);
    let tiny_bomb_path = td.path().join("tiny_bomb.zst");
    fs::write(&tiny_bomb_path, &tiny_bomb).expect("write tiny bomb");
    let tiny_bomb_manifest = DeltaPatchManifest {
        schema_version: DELTA_PATCH_SCHEMA_VERSION,
        base_sha256: sha256_hex(&base_bytes),
        target_sha256: sha256_hex(b""),
        patch_sha256: sha256_hex(&tiny_bomb),
        base_size_bytes: base_bytes.len() as u64,
        target_size_bytes: 0,
        patch_size_bytes: tiny_bomb.len() as u64,
        window_log: 16,
        compression_level: 3,
    };
    let err = apply_patch_file(&base_path, &tiny_bomb_path, &tiny_bomb_manifest, &out_path)
        .expect_err("0-byte target bomb must fail");
    assert!(
        matches!(
            err,
            DeltaApplyError::DecompressedSizeMismatch { expected: 0, .. }
        ),
        "expected DecompressedSizeMismatch for 0-byte target bomb, got {err:?}"
    );
    assert!(err.should_fallback_to_whole_file());
    assert_untouched();

    // 12. Unknown-content-size frame decompressing to fewer bytes than manifest.target_size_bytes.
    let short_unknown = make_unknown_content_size_zstd_frame(&[0x33u8; 100], 16);
    let short_unknown_path = td.path().join("short_unknown.zst");
    fs::write(&short_unknown_path, &short_unknown).expect("write short unknown");
    let short_unknown_manifest = DeltaPatchManifest {
        schema_version: DELTA_PATCH_SCHEMA_VERSION,
        base_sha256: sha256_hex(&base_bytes),
        target_sha256: sha_repeat('9'),
        patch_sha256: sha256_hex(&short_unknown),
        base_size_bytes: base_bytes.len() as u64,
        target_size_bytes: 4096,
        patch_size_bytes: short_unknown.len() as u64,
        window_log: 16,
        compression_level: 3,
    };
    let err = apply_patch_file(
        &base_path,
        &short_unknown_path,
        &short_unknown_manifest,
        &out_path,
    )
    .expect_err("underflowing unknown-content-size frame must fail");
    assert!(
        matches!(
            err,
            DeltaApplyError::DecompressedSizeMismatch {
                expected: 4096,
                observed: 100,
            }
        ),
        "expected DecompressedSizeMismatch(4096, 100), got {err:?}"
    );
    assert!(err.should_fallback_to_whole_file());
    assert_untouched();
}

#[cfg(unix)]
#[test]
fn symlinked_and_non_regular_paths_fail_closed_without_fallback() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let td = TempDir::new().expect("tempdir");
    let base_bytes = deterministic_high_entropy_bytes(64 * 1024, 0x3333);
    let mut target_bytes = base_bytes.clone();
    target_bytes[1024..1088].fill(0x11);

    let base_path = td.path().join("base.dylib");
    let target_path = td.path().join("target.dylib");
    let patch_path = td.path().join("patch.zst");
    let real_out = td.path().join("real_out.dylib");
    fs::write(&base_path, &base_bytes).expect("write base");
    fs::write(&target_path, &target_bytes).expect("write target");

    let cfg = DeltaConfig::default();
    let DeltaTransferPlan::DeltaPatch { manifest } =
        encode_patch_file(&base_path, &target_path, &patch_path, &cfg).expect("encode")
    else {
        panic!("expected DeltaPatch");
    };

    let base_link = td.path().join("base.link");
    let target_link = td.path().join("target.link");
    let patch_link = td.path().join("patch.link");
    let out_link = td.path().join("out.link");
    let real_dir = td.path().join("real_dir");
    let dir_link = td.path().join("dir.link");
    let fifo_path = td.path().join("dest.fifo");
    fs::create_dir_all(&real_dir).expect("mkdir real_dir");
    symlink(&base_path, &base_link).expect("symlink base");
    symlink(&target_path, &target_link).expect("symlink target");
    symlink(&patch_path, &patch_link).expect("symlink patch");
    symlink(&real_out, &out_link).expect("symlink dangling out");
    symlink(&real_dir, &dir_link).expect("symlink dir");
    let ancestor_out = dir_link.join("nested.dylib");

    let fifo_c = CString::new(fifo_path.as_os_str().as_bytes()).expect("fifo cstring");
    // SAFETY: `fifo_c` is a valid NUL-terminated path inside our temp directory.
    assert_eq!(
        unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) },
        0,
        "mkfifo failed"
    );

    // Encoder rejects symlinked inputs/outputs, symlinked ancestor dirs, and non-regular dests.
    for (b, t, o) in [
        (&base_link, &target_path, td.path().join("p1.zst")),
        (&base_path, &target_link, td.path().join("p2.zst")),
        (&base_path, &target_path, out_link.clone()),
        (&base_path, &target_path, ancestor_out.clone()),
        (&base_path, &target_path, real_dir.clone()),
        (&base_path, &target_path, fifo_path.clone()),
    ] {
        assert!(
            matches!(
                encode_patch_file(b, t, &o, &cfg),
                Err(DeltaEncodeError::UnsafePath { .. })
            ),
            "encoder must reject unsafe path '{}'",
            o.display()
        );
    }

    // Decoder rejects symlinked inputs/outputs, symlinked ancestor dirs, and non-regular dests
    // without masking as whole-file fallback.
    for (b, p, o) in [
        (&base_link, &patch_path, &real_out),
        (&base_path, &patch_link, &real_out),
        (&base_path, &patch_path, &out_link),
        (&base_path, &patch_path, &ancestor_out),
        (&base_path, &patch_path, &real_dir),
        (&base_path, &patch_path, &fifo_path),
    ] {
        let err = apply_patch_file(b, p, &manifest, o).expect_err("unsafe path must fail");
        assert!(
            matches!(err, DeltaApplyError::UnsafePath { .. }),
            "expected UnsafePath for '{}', got {err:?}",
            o.display()
        );
        assert!(
            !err.should_fallback_to_whole_file(),
            "local path refusal must not trigger silent whole-file fallback"
        );
    }
    assert!(!real_out.exists());
    assert!(!real_dir.join("nested.dylib").exists());
}

#[test]
fn rfc8878_nonzero_mantissa_and_reserved_bit_fail_closed() {
    // Window_Descriptor = (10 << 3) | 1 => windowLog = 20 (1 MiB) + 1/8 (128 KiB) = 1,179,648 B.
    let mantissa_hdr = [0x28u8, 0xB5, 0x2F, 0xFD, 0x00, (10 << 3) | 1];
    assert_eq!(
        parse_zstd_frame_window_size(&mantissa_hdr, None).expect("parse non-zero mantissa"),
        1_179_648
    );

    // Reserved bit (fhd & 0x08 != 0) rejected explicitly by header parser.
    let reserved_hdr = [0x28u8, 0xB5, 0x2F, 0xFD, 0x08, 10 << 3];
    let reserved_err = parse_zstd_frame_window_size(&reserved_hdr, None)
        .expect_err("reserved bit in FHD must fail");
    assert!(
        matches!(reserved_err, DeltaApplyError::PatchCorrupt { .. })
            && reserved_err.to_string().contains("reserved bit"),
        "unexpected error: {reserved_err:?}"
    );

    // End-to-end apply_patch_file rejection for a structurally valid zstd frame whose non-zero
    // mantissa pushes windowSize (1 MiB + 128 KiB) strictly above manifest.window_log = 20 (1 MiB).
    let td = TempDir::new().expect("tempdir");
    let base_bytes = vec![0x11u8; 4096];
    let payload = vec![0x22u8; 4096];
    let mut frame = make_unknown_content_size_zstd_frame(&payload, 20);
    assert_eq!(frame[4] & 0x20, 0, "expected multi-segment frame");
    assert_eq!(frame[5], 10 << 3, "expected wlog 20 mantissa 0 descriptor");
    frame[5] = (10 << 3) | 1; // 1 MiB + 128 KiB > 1 MiB.

    let base_path = td.path().join("base.bin");
    let patch_path = td.path().join("mantissa.zst");
    let out_path = td.path().join("out.bin");
    fs::write(&base_path, &base_bytes).expect("write base");
    fs::write(&patch_path, &frame).expect("write mantissa frame");
    let manifest = DeltaPatchManifest {
        schema_version: DELTA_PATCH_SCHEMA_VERSION,
        base_sha256: sha256_hex(&base_bytes),
        target_sha256: sha256_hex(&payload),
        patch_sha256: sha256_hex(&frame),
        base_size_bytes: base_bytes.len() as u64,
        target_size_bytes: payload.len() as u64,
        patch_size_bytes: frame.len() as u64,
        window_log: 20,
        compression_level: 3,
    };
    let err = apply_patch_file(&base_path, &patch_path, &manifest, &out_path)
        .expect_err("non-zero mantissa exceeding 1 << 20 must fail");
    assert!(
        matches!(err, DeltaApplyError::PatchCorrupt { .. }) && err.to_string().contains("1179648"),
        "expected PatchCorrupt citing 1179648 windowSize, got {err:?}"
    );
    assert!(!out_path.exists());

    // End-to-end apply_patch_file rejection when FHD reserved bit is set.
    let mut reserved_frame = make_unknown_content_size_zstd_frame(&payload, 16);
    reserved_frame[4] |= 0x08;
    let reserved_path = td.path().join("reserved.zst");
    fs::write(&reserved_path, &reserved_frame).expect("write reserved frame");
    let reserved_manifest = DeltaPatchManifest {
        patch_sha256: sha256_hex(&reserved_frame),
        patch_size_bytes: reserved_frame.len() as u64,
        window_log: 16,
        ..manifest
    };
    let err2 = apply_patch_file(&base_path, &reserved_path, &reserved_manifest, &out_path)
        .expect_err("reserved FHD bit must fail");
    assert!(matches!(err2, DeltaApplyError::PatchCorrupt { .. }));
    assert!(!out_path.exists());
}

#[cfg(unix)]
#[test]
fn apply_patch_preserves_base_and_existing_destination_posix_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let td = TempDir::new().expect("tempdir");
    let base_bytes = deterministic_high_entropy_bytes(64 * 1024, 0x5555);
    let mut target_bytes = base_bytes.clone();
    target_bytes[4096..4160].fill(0x7e);

    let base_exec = td.path().join("base_exec.dylib");
    let base_reg = td.path().join("base_reg.dylib");
    let base_ro = td.path().join("base_ro.dylib");
    let target_path = td.path().join("target.dylib");
    let patch_path = td.path().join("delta.zst");
    fs::write(&base_exec, &base_bytes).expect("write base_exec");
    fs::write(&base_reg, &base_bytes).expect("write base_reg");
    fs::write(&base_ro, &base_bytes).expect("write base_ro");
    fs::write(&target_path, &target_bytes).expect("write target");
    fs::set_permissions(&base_exec, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    fs::set_permissions(&base_reg, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    fs::set_permissions(&base_ro, fs::Permissions::from_mode(0o555)).expect("chmod 555");

    let cfg = DeltaConfig::default();
    let DeltaTransferPlan::DeltaPatch { manifest } =
        encode_patch_file(&base_exec, &target_path, &patch_path, &cfg).expect("encode")
    else {
        panic!("expected DeltaPatch");
    };

    // 1. New output copies 0o755 from base.
    let new_exec_out = td.path().join("new_exec.dylib");
    apply_patch_file(&base_exec, &patch_path, &manifest, &new_exec_out)
        .expect("apply to new output");
    assert_eq!(
        fs::metadata(&new_exec_out)
            .expect("stat new_exec")
            .permissions()
            .mode()
            & 0o777,
        0o755
    );

    // 2. Overwriting existing 0o644 destination preserves 0o644 (even though base is 0o755).
    let existing_644 = td.path().join("existing_644.dylib");
    fs::write(&existing_644, b"old").expect("write existing_644");
    fs::set_permissions(&existing_644, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    apply_patch_file(&base_exec, &patch_path, &manifest, &existing_644)
        .expect("apply over existing 644");
    assert_eq!(
        fs::metadata(&existing_644)
            .expect("stat existing_644")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );

    // 3. Overwriting existing 0o755 destination preserves 0o755 (even though base is 0o644).
    let existing_755 = td.path().join("existing_755.dylib");
    fs::write(&existing_755, b"old").expect("write existing_755");
    fs::set_permissions(&existing_755, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    apply_patch_file(&base_reg, &patch_path, &manifest, &existing_755)
        .expect("apply over existing 755");
    assert_eq!(
        fs::metadata(&existing_755)
            .expect("stat existing_755")
            .permissions()
            .mode()
            & 0o777,
        0o755
    );

    // 4. Read-only 0o555 base applies cleanly (permissions applied after writes and sync).
    let new_ro_out = td.path().join("new_ro.dylib");
    apply_patch_file(&base_ro, &patch_path, &manifest, &new_ro_out).expect("apply from 0o555 base");
    assert_eq!(
        fs::metadata(&new_ro_out)
            .expect("stat new_ro")
            .permissions()
            .mode()
            & 0o777,
        0o555
    );

    // 5. 0-byte target reconstruction also preserves base 0o755 permissions.
    let zero_patch = compress_prefix_single_shot(&base_bytes, b"", &cfg, 18, None)
        .expect("compress 0-byte")
        .expect("unbounded");
    let zero_patch_path = td.path().join("zero_perm.zst");
    fs::write(&zero_patch_path, &zero_patch).expect("write zero_perm");
    let zero_manifest = DeltaPatchManifest {
        schema_version: DELTA_PATCH_SCHEMA_VERSION,
        base_sha256: sha256_hex(&base_bytes),
        target_sha256: sha256_hex(b""),
        patch_sha256: sha256_hex(&zero_patch),
        base_size_bytes: base_bytes.len() as u64,
        target_size_bytes: 0,
        patch_size_bytes: zero_patch.len() as u64,
        window_log: 18,
        compression_level: cfg.compression_level,
    };
    let zero_exec_out = td.path().join("zero_exec.bin");
    apply_patch_file(&base_exec, &zero_patch_path, &zero_manifest, &zero_exec_out)
        .expect("apply 0-byte target preserving 0o755");
    assert_eq!(
        fs::metadata(&zero_exec_out)
            .expect("stat zero_exec")
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
}
