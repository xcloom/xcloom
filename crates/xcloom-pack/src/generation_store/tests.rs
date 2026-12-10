//! Unit tests and TLA+ counterexample replay tests for `generation_store`.

use super::*;
use std::collections::{BTreeMap, BTreeSet};

const UPPER_UUID: &str = "11111111-2222-3333-4444-AABBCCDDEEFF";

fn sha(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn manifest(
    gen_id: u64,
    parent_gen_id: Option<u64>,
    build: &str,
    code_ch: Option<char>,
    res_ch: Option<char>,
    patch_chs: &[char],
) -> GenerationManifest {
    let patch_shas: Vec<String> = patch_chs.iter().map(|&c| sha(c)).collect();
    let patch_links: Vec<GenerationPatchLink> = patch_shas
        .iter()
        .enumerate()
        .map(|(i, digest)| GenerationPatchLink {
            patch_gen: (i as u64) + 1,
            parent_gen: i as u64,
            sha256: digest.clone(),
        })
        .collect();
    GenerationManifest {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        gen_id,
        parent_gen_id,
        bundle_build_id: build.to_string(),
        code_object_sha: code_ch.map(sha),
        code_uuid: code_ch.map(|_| UPPER_UUID.to_string()),
        resource_object_sha: res_ch.map(sha),
        patch_shas,
        patch_links,
    }
}

/// Replays `XCLoomGenerationStore_BugRollbackCycle.cfg`:
/// A patched generation crashes through Rung 1 -> Rung 2 -> Rung 3 and terminates at Gen-0
/// without cycling even when `last_healthy_gen` itself carried hot patches.
#[test]
fn three_rung_ladder_rollback_terminates_at_gen0_without_cycle() {
    let build = "ipa-build-100";
    let g1 = manifest(1, None, build, Some('1'), Some('2'), &['3']);
    let g2 = manifest(2, Some(1), build, Some('4'), Some('5'), &['6']);

    // Gen 1 became healthy, then Gen 2 (base + patch) was installed.
    let mut head = HeadState {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        bundle_build_id: build.to_string(),
        current_gen: 2,
        last_healthy_gen: 1,
        launch_crash_count: 0,
        rollback_stage: RollbackStage::None,
        max_crashes_before_rollback: 3,
        boot_in_progress: false,
        next_gen_id: 3,
    };

    // Launches 1..=3 on Gen 2 crash before mark_healthy -> crash counts 0, 1, 2.
    for expected_obs in 0..3 {
        let d = plan_cold_launch(ColdLaunchInput {
            head: HeadLoadState::Loaded(head.clone()),
            bundle_build_id: build.to_string(),
            current_gen_manifest: Some(g2.clone()),
            last_healthy_manifest: Some(g1.clone()),
            min_next_gen_id: head.next_gen_id,
            default_max_crashes: 3,
        });
        assert_eq!(
            d.outcome,
            ColdLaunchOutcome::BootGeneration {
                gen_id: 2,
                observed_crash_count: expected_obs,
            }
        );
        head = d.next_head;
    }

    // Launch 4 hits strike 3 -> Rung 1 strips patches into Gen 3.
    let r1 = plan_cold_launch(ColdLaunchInput {
        head: HeadLoadState::Loaded(head.clone()),
        bundle_build_id: build.to_string(),
        current_gen_manifest: Some(g2),
        last_healthy_manifest: Some(g1.clone()),
        min_next_gen_id: head.next_gen_id,
        default_max_crashes: 3,
    });
    let g3 = match r1.outcome {
        ColdLaunchOutcome::TruncatedPatches {
            previous_gen: 2,
            target_gen: 3,
            observed_crash_count: 3,
            new_manifest: Some(m),
        } => m,
        other => panic!("expected Rung 1 TruncatedPatches -> Gen 3, got {other:?}"),
    };
    assert!(g3.patch_shas.is_empty());
    assert_eq!(g3.code_object_sha, Some(sha('4')));
    assert_eq!(r1.next_head.rollback_stage, RollbackStage::PatchesTruncated);
    assert_eq!(r1.next_head.last_healthy_gen, 1);
    head = r1.next_head;

    // 2 more crashes on Gen 3, then strike 3 -> Rung 2.
    for expected_obs in 1..3 {
        let d = plan_cold_launch(ColdLaunchInput {
            head: HeadLoadState::Loaded(head.clone()),
            bundle_build_id: build.to_string(),
            current_gen_manifest: Some(g3.clone()),
            last_healthy_manifest: Some(g1.clone()),
            min_next_gen_id: head.next_gen_id,
            default_max_crashes: 3,
        });
        assert_eq!(
            d.outcome,
            ColdLaunchOutcome::BootGeneration {
                gen_id: 3,
                observed_crash_count: expected_obs,
            }
        );
        head = d.next_head;
    }

    let r2 = plan_cold_launch(ColdLaunchInput {
        head: HeadLoadState::Loaded(head.clone()),
        bundle_build_id: build.to_string(),
        current_gen_manifest: Some(g3),
        last_healthy_manifest: Some(g1.clone()),
        min_next_gen_id: head.next_gen_id,
        default_max_crashes: 3,
    });
    assert_eq!(
        r2.outcome,
        ColdLaunchOutcome::RolledBackToPreviousGen {
            previous_gen: 3,
            target_gen: 1,
            observed_crash_count: 3,
            corrupt_current: false,
        }
    );
    assert_eq!(
        r2.next_head.rollback_stage,
        RollbackStage::RolledBackToPreviousGen
    );
    head = r2.next_head;

    // Gen 1 carries a hot patch (`'3'`), yet 3 more crashes must advance to Rung 3 (Gen-0).
    for expected_obs in 1..3 {
        let d = plan_cold_launch(ColdLaunchInput {
            head: HeadLoadState::Loaded(head.clone()),
            bundle_build_id: build.to_string(),
            current_gen_manifest: Some(g1.clone()),
            last_healthy_manifest: Some(g1.clone()),
            min_next_gen_id: head.next_gen_id,
            default_max_crashes: 3,
        });
        assert_eq!(
            d.outcome,
            ColdLaunchOutcome::BootGeneration {
                gen_id: 1,
                observed_crash_count: expected_obs,
            }
        );
        head = d.next_head;
    }

    let r3 = plan_cold_launch(ColdLaunchInput {
        head: HeadLoadState::Loaded(head.clone()),
        bundle_build_id: build.to_string(),
        current_gen_manifest: Some(g1),
        last_healthy_manifest: None,
        min_next_gen_id: head.next_gen_id,
        default_max_crashes: 3,
    });
    assert_eq!(
        r3.outcome,
        ColdLaunchOutcome::RolledBackToGen0 {
            previous_gen: 1,
            observed_crash_count: 3,
            corrupt_state: false,
        }
    );
    assert_eq!(r3.next_head.current_gen, GEN_ZERO);
    assert_eq!(r3.next_head.last_healthy_gen, GEN_ZERO);
    assert_eq!(r3.next_head.rollback_stage, RollbackStage::RolledBackToGen0);
    assert!(!r3.next_head.boot_in_progress);
}

/// Replays `XCLoomGenerationStore_BugReplayTruncateResetStage.cfg`:
/// Truncating hot patches mid-replay after Rung 2 preserves `RolledBackToPreviousGen`,
/// `boot_in_progress`, and `launch_crash_count`, and clears `last_healthy_gen` when truncating
/// `current_gen == last_healthy_gen` so crashes still terminate at Gen-0 without cycling.
#[test]
fn replay_truncate_preserves_monotonic_stage_and_terminates_at_gen0() {
    let build = "ipa-build-100";
    let g1_patched = manifest(1, None, build, Some('a'), None, &['1', '2']);

    let head_after_rung2 = HeadState {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        bundle_build_id: build.to_string(),
        current_gen: 1,
        last_healthy_gen: 1,
        launch_crash_count: 1,
        rollback_stage: RollbackStage::RolledBackToPreviousGen,
        max_crashes_before_rollback: 3,
        boot_in_progress: true,
        next_gen_id: 4,
    };

    let trunc = plan_replay_truncate(ReplayTruncateInput {
        head: head_after_rung2,
        bundle_build_id: build.to_string(),
        current_manifest: Some(g1_patched.clone()),
        through_patch_gen: 1,
        min_next_gen_id: 4,
    })
    .expect("partial replay truncation produces Gen 4");

    assert_eq!(
        trunc.next_head.rollback_stage,
        RollbackStage::RolledBackToPreviousGen,
    );
    assert!(trunc.next_head.boot_in_progress);
    assert_eq!(trunc.next_head.launch_crash_count, 1);
    assert_eq!(trunc.next_head.last_healthy_gen, GEN_ZERO);

    let g4 = match trunc.outcome {
        ReplayTruncateOutcome::TruncatedToGeneration {
            previous_gen: 1,
            target_gen: 4,
            new_manifest,
        } => new_manifest,
        other => panic!("expected TruncatedToGeneration -> 4, got {other:?}"),
    };
    assert_eq!(g4.patch_shas, vec![sha('1')]);

    let d1 = plan_cold_launch(ColdLaunchInput {
        head: HeadLoadState::Loaded(trunc.next_head),
        bundle_build_id: build.to_string(),
        current_gen_manifest: Some(g4.clone()),
        last_healthy_manifest: Some(g1_patched.clone()),
        min_next_gen_id: 5,
        default_max_crashes: 3,
    });
    assert_eq!(
        d1.outcome,
        ColdLaunchOutcome::BootGeneration {
            gen_id: 4,
            observed_crash_count: 2,
        }
    );

    let d2 = plan_cold_launch(ColdLaunchInput {
        head: HeadLoadState::Loaded(d1.next_head),
        bundle_build_id: build.to_string(),
        current_gen_manifest: Some(g4),
        last_healthy_manifest: Some(g1_patched),
        min_next_gen_id: 5,
        default_max_crashes: 3,
    });
    assert_eq!(
        d2.outcome,
        ColdLaunchOutcome::RolledBackToGen0 {
            previous_gen: 4,
            observed_crash_count: 3,
            corrupt_state: false,
        }
    );
    assert_eq!(d2.next_head.current_gen, GEN_ZERO);
    assert_eq!(d2.next_head.last_healthy_gen, GEN_ZERO);
}

/// Replays `XCLoomGenerationStore_Buggy.cfg`:
/// Under zero quota, GC still pins `current_gen`, `last_healthy_gen`, and every object they
/// reference while evicting unreferenced generations and orphan objects.
#[test]
fn gc_pins_current_and_last_healthy_objects_under_tight_quota() {
    let build = "ipa-build-gc";
    let g1 = manifest(1, None, build, Some('a'), Some('b'), &[]);
    let g2 = manifest(2, Some(1), build, Some('c'), None, &['d']);
    let g3 = manifest(3, Some(2), build, Some('e'), Some('b'), &[]);

    let head = HeadState {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        bundle_build_id: build.to_string(),
        current_gen: 3,
        last_healthy_gen: 1,
        launch_crash_count: 0,
        rollback_stage: RollbackStage::None,
        max_crashes_before_rollback: 3,
        boot_in_progress: false,
        next_gen_id: 4,
    };

    let mut objects = BTreeMap::new();
    for c in ['a', 'b', 'c', 'd', 'e', 'f'] {
        objects.insert(sha(c), 1024);
    }
    let inventory = StoreInventory {
        generations: vec![
            ManifestInventoryEntry {
                gen_id: 1,
                manifest: Some(g1),
            },
            ManifestInventoryEntry {
                gen_id: 2,
                manifest: Some(g2),
            },
            ManifestInventoryEntry {
                gen_id: 3,
                manifest: Some(g3),
            },
        ],
        objects,
    };

    let plan = plan_gc(
        &head,
        &inventory,
        GcQuota {
            max_retained_generations: 0,
            max_store_bytes: 0,
        },
    );

    assert_eq!(plan.kept_generations, BTreeSet::from([1, 3]));
    assert_eq!(plan.evict_generations, vec![2]);
    assert_eq!(
        plan.kept_objects,
        BTreeSet::from([sha('a'), sha('b'), sha('e')])
    );
    assert_eq!(plan.evict_objects, vec![sha('c'), sha('d'), sha('f')]);
}

/// Replays `XCLoomGenerationStore_BugStaleBuildId.cfg`:
/// Changing `bundle_build_id` resets `HEAD` to Gen-0 and schedules GC so stale generations from an
/// older IPA build are never activated.
#[test]
fn bundle_build_id_change_resets_head_and_rejects_stale_generations() {
    let head = HeadState {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        bundle_build_id: "ipa-build-1".to_string(),
        current_gen: 2,
        last_healthy_gen: 1,
        launch_crash_count: 0,
        rollback_stage: RollbackStage::None,
        max_crashes_before_rollback: 3,
        boot_in_progress: false,
        next_gen_id: 3,
    };

    let decision = plan_cold_launch(ColdLaunchInput {
        head: HeadLoadState::Loaded(head),
        bundle_build_id: "ipa-build-2".to_string(),
        current_gen_manifest: Some(manifest(2, Some(1), "ipa-build-1", Some('a'), None, &[])),
        last_healthy_manifest: Some(manifest(1, None, "ipa-build-1", Some('b'), None, &[])),
        min_next_gen_id: 3,
        default_max_crashes: 3,
    });

    assert_eq!(
        decision.outcome,
        ColdLaunchOutcome::BundleBuildIdReset {
            previous_bundle_build_id: "ipa-build-1".to_string(),
        }
    );
    assert!(decision.needs_gc);
    assert_eq!(decision.next_head.bundle_build_id, "ipa-build-2");
    assert_eq!(decision.next_head.current_gen, GEN_ZERO);
    assert_eq!(decision.next_head.last_healthy_gen, GEN_ZERO);
    assert_eq!(decision.next_head.next_gen_id, 3);
}

/// Replays `XCLoomGenerationStore_BugWriteOrderCrash.cfg`:
/// If a crash left `HEAD` pointing at a generation whose manifest or objects are missing (`None`),
/// cold launch fails closed to verified `last_healthy_gen` (or Gen-0 if none exists) and never
/// activates the incomplete generation.
#[test]
fn cold_launch_fails_closed_when_manifest_or_object_missing() {
    let build = "ipa-build-write";
    let g1 = manifest(1, None, build, Some('a'), None, &[]);
    let head = HeadState {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        bundle_build_id: build.to_string(),
        current_gen: 2,
        last_healthy_gen: 1,
        launch_crash_count: 0,
        rollback_stage: RollbackStage::None,
        max_crashes_before_rollback: 3,
        boot_in_progress: false,
        next_gen_id: 3,
    };

    let fallback = plan_cold_launch(ColdLaunchInput {
        head: HeadLoadState::Loaded(head.clone()),
        bundle_build_id: build.to_string(),
        current_gen_manifest: None,
        last_healthy_manifest: Some(g1),
        min_next_gen_id: 3,
        default_max_crashes: 3,
    });
    assert_eq!(
        fallback.outcome,
        ColdLaunchOutcome::RolledBackToPreviousGen {
            previous_gen: 2,
            target_gen: 1,
            observed_crash_count: 0,
            corrupt_current: true,
        }
    );
    assert_eq!(fallback.next_head.current_gen, 1);

    let gen0 = plan_cold_launch(ColdLaunchInput {
        head: HeadLoadState::Loaded(head),
        bundle_build_id: build.to_string(),
        current_gen_manifest: None,
        last_healthy_manifest: None,
        min_next_gen_id: 3,
        default_max_crashes: 3,
    });
    assert_eq!(
        gen0.outcome,
        ColdLaunchOutcome::RolledBackToGen0 {
            previous_gen: 2,
            observed_crash_count: 0,
            corrupt_state: true,
        }
    );
    assert_eq!(gen0.next_head.current_gen, GEN_ZERO);
    assert_eq!(gen0.next_head.last_healthy_gen, GEN_ZERO);
}

/// Replays `XCLoomGenerationStore_BugStaleMarkHealthy.cfg`:
/// `plan_mark_healthy` rejects any `gen_id != HEAD.current_gen` or unverified manifest.
#[test]
fn mark_healthy_rejects_stale_generation_mismatch() {
    let head = HeadState {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        bundle_build_id: "ipa-build-mh".to_string(),
        current_gen: 2,
        last_healthy_gen: 1,
        launch_crash_count: 2,
        rollback_stage: RollbackStage::PatchesTruncated,
        max_crashes_before_rollback: 3,
        boot_in_progress: true,
        next_gen_id: 3,
    };

    assert!(plan_mark_healthy(&head, 1, true).is_none());
    assert!(plan_mark_healthy(&head, 3, true).is_none());
    assert!(plan_mark_healthy(&head, 2, false).is_none());

    let promoted = plan_mark_healthy(&head, 2, true).expect("matching verified gen succeeds");
    assert_eq!(promoted.last_healthy_gen, 2);
    assert_eq!(promoted.launch_crash_count, 0);
    assert_eq!(promoted.rollback_stage, RollbackStage::None);
    assert!(!promoted.boot_in_progress);
}

#[test]
fn patch_only_rung1_falls_through_to_rung2_when_distinct_healthy_exists() {
    let build = "ipa-build-po";
    let g1 = manifest(1, None, build, Some('a'), None, &[]);
    let g2_patch_only = manifest(2, Some(1), build, None, None, &['b']);

    let head = HeadState {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        bundle_build_id: build.to_string(),
        current_gen: 2,
        last_healthy_gen: 1,
        launch_crash_count: 2,
        rollback_stage: RollbackStage::None,
        max_crashes_before_rollback: 3,
        boot_in_progress: true,
        next_gen_id: 3,
    };

    let d = plan_cold_launch(ColdLaunchInput {
        head: HeadLoadState::Loaded(head),
        bundle_build_id: build.to_string(),
        current_gen_manifest: Some(g2_patch_only),
        last_healthy_manifest: Some(g1),
        min_next_gen_id: 3,
        default_max_crashes: 3,
    });
    assert_eq!(
        d.outcome,
        ColdLaunchOutcome::RolledBackToPreviousGen {
            previous_gen: 2,
            target_gen: 1,
            observed_crash_count: 3,
            corrupt_current: false,
        }
    );
    assert_eq!(d.next_head.current_gen, 1);
    assert_eq!(d.next_head.last_healthy_gen, 1);
    assert_eq!(
        d.next_head.rollback_stage,
        RollbackStage::RolledBackToPreviousGen
    );
}

#[test]
fn seven_field_head_json_defaults_next_gen_id_and_rejects_invalid_explicit_value() {
    let seven_field = r#"{
        "schema_version": 1,
        "bundle_build_id": "ipa-build-7",
        "current_gen": 2,
        "last_healthy_gen": 1,
        "launch_crash_count": 0,
        "rollback_stage": "none",
        "max_crashes_before_rollback": 3
    }"#;
    let decoded: HeadState = serde_json::from_str(seven_field).expect("decode 7-field HEAD.json");
    assert_eq!(decoded.next_gen_id, 3);
    assert!(!decoded.boot_in_progress);
    decoded.validate().expect("7-field HEAD.json must validate");

    let bad_explicit = r#"{
        "schema_version": 1,
        "bundle_build_id": "ipa-build-7",
        "current_gen": 2,
        "last_healthy_gen": 1,
        "launch_crash_count": 0,
        "rollback_stage": "none",
        "max_crashes_before_rollback": 3,
        "next_gen_id": 2
    }"#;
    let bad: HeadState = serde_json::from_str(bad_explicit).expect("deserialize raw fields");
    assert_eq!(bad.next_gen_id, 2);
    assert!(bad.validate().is_err());
}

#[test]
fn validate_canonical_uuid_enforces_strict_uppercase_parity_with_swift() {
    validate_canonical_uuid(UPPER_UUID).expect("uppercase A-F UUID must pass");
    assert!(
        validate_canonical_uuid("11111111-2222-3333-4444-aabbccddeeff").is_err(),
        "lowercase hex UUID must fail to match Swift isValidCanonicalUUID"
    );
    assert!(validate_canonical_uuid(" 11111111-2222-3333-4444-AABBCCDDEEFF ").is_err());
    assert!(validate_canonical_uuid("not-a-uuid").is_err());
}

#[test]
fn pure_reducer_rejects_invalid_manifest_even_if_caller_supplies_one() {
    let build = "ipa-build-bad";
    let mut bad_manifest = manifest(2, Some(1), build, Some('a'), None, &[]);
    bad_manifest.code_object_sha = Some("not-a-sha256".to_string());

    let head = HeadState {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        bundle_build_id: build.to_string(),
        current_gen: 2,
        last_healthy_gen: 0,
        launch_crash_count: 0,
        rollback_stage: RollbackStage::None,
        max_crashes_before_rollback: 3,
        boot_in_progress: false,
        next_gen_id: 3,
    };

    let d = plan_cold_launch(ColdLaunchInput {
        head: HeadLoadState::Loaded(head),
        bundle_build_id: build.to_string(),
        current_gen_manifest: Some(bad_manifest),
        last_healthy_manifest: None,
        min_next_gen_id: 3,
        default_max_crashes: 3,
    });
    assert_eq!(
        d.outcome,
        ColdLaunchOutcome::RolledBackToGen0 {
            previous_gen: 2,
            observed_crash_count: 0,
            corrupt_state: true,
        }
    );
    assert_eq!(d.next_head.current_gen, GEN_ZERO);
}

#[test]
fn golden_vector_suite_matches_explicit_expected_transitions() {
    let raw = golden_vector_suite_json().expect("serialize golden suite");
    let suite: GoldenVectorSuite = serde_json::from_str(&raw).expect("round-trip golden suite");
    assert_eq!(
        suite.constants.schema_version,
        GENERATION_STORE_SCHEMA_VERSION
    );
    assert_eq!(
        suite.constants.max_patch_shas_per_generation,
        MAX_PATCH_SHAS_PER_GENERATION
    );
    assert_eq!(
        suite.constants.default_max_crashes_before_rollback,
        DEFAULT_MAX_CRASHES_BEFORE_ROLLBACK
    );

    // Explicitly assert key expected outcomes in the generated suite (never comparing plan_* to itself).
    let find_cold = |name: &str| {
        suite
            .cold_launch
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("missing cold_launch case {name}"))
    };
    assert_eq!(
        find_cold("invalid_loaded_head_rolls_back_to_gen0")
            .expected
            .outcome,
        ColdLaunchOutcome::RolledBackToGen0 {
            previous_gen: GEN_ZERO,
            observed_crash_count: 0,
            corrupt_state: true,
        }
    );
    let rung1_self = find_cold("rung1_base_overlay_clears_self_healthy_gen");
    assert_eq!(rung1_self.expected.next_head.current_gen, 3);
    assert_eq!(rung1_self.expected.next_head.last_healthy_gen, GEN_ZERO);
    assert_eq!(
        rung1_self.expected.next_head.rollback_stage,
        RollbackStage::PatchesTruncated
    );
    assert_eq!(
        find_cold("rung1_patch_only_with_healthy_falls_through_to_rung2")
            .expected
            .outcome,
        ColdLaunchOutcome::RolledBackToPreviousGen {
            previous_gen: 2,
            target_gen: 1,
            observed_crash_count: 3,
            corrupt_current: false,
        }
    );

    let omit_trunc = suite
        .replay_truncate
        .iter()
        .find(|c| c.name == "omitted_patch_links_synthesizes_links_and_truncates")
        .expect("missing omitted_patch_links case")
        .expected
        .as_ref()
        .expect("must truncate");
    match &omit_trunc.outcome {
        ReplayTruncateOutcome::TruncatedToGeneration {
            previous_gen: 2,
            target_gen: 3,
            new_manifest,
        } => {
            assert_eq!(new_manifest.patch_shas, vec![sha('e')]);
            assert_eq!(new_manifest.patch_links.len(), 1);
            assert_eq!(new_manifest.patch_links[0].patch_gen, 1);
            assert_eq!(new_manifest.patch_links[0].parent_gen, 0);
        }
        other => panic!("unexpected omitted_patch_links outcome: {other:?}"),
    }

    let nz_gc = suite
        .gc
        .iter()
        .find(|c| c.name == "nonzero_quota_retains_newest_within_gen_and_byte_bounds")
        .expect("missing nonzero_quota GC case");
    assert_eq!(nz_gc.expected.kept_generations, BTreeSet::from([1, 4, 5]));
    assert_eq!(nz_gc.expected.evict_generations, vec![2, 3]);
    assert_eq!(
        nz_gc.expected.kept_objects,
        BTreeSet::from([sha('0'), sha('1'), sha('4'), sha('5')])
    );
    assert_eq!(nz_gc.expected.evict_objects, vec![sha('2'), sha('3')]);

    let upper_case = suite
        .manifest_validate
        .iter()
        .find(|c| c.name == "uppercase_hex_code_uuid_accepted")
        .expect("missing uppercase_hex_code_uuid_accepted");
    assert!(upper_case.expect_valid);
    assert!(upper_case.manifest.validate().is_ok());
    let lower_case = suite
        .manifest_validate
        .iter()
        .find(|c| c.name == "lowercase_hex_code_uuid_rejected")
        .expect("missing lowercase_hex_code_uuid_rejected");
    assert!(!lower_case.expect_valid);
    assert!(lower_case.manifest.validate().is_err());

    for c in &suite.head_decode {
        let parsed: HeadState = serde_json::from_str(&c.raw_json).expect(&c.name);
        assert_eq!(parsed.validate().is_ok(), c.expect_valid, "{}", c.name);
        if let Some(exp_next) = c.expected_next_gen_id {
            assert_eq!(parsed.next_gen_id, exp_next, "{}", c.name);
        }
    }
}
