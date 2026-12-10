//! Deterministic golden transition-vector generator shared between Rust unit tests and the
//! compiled Swift 6 runtime oracle (`XCLoomHotPatchChainStore`).

use crate::generation_store::reducer::{
    plan_cold_launch, plan_gc, plan_mark_healthy, plan_replay_truncate,
};
use crate::generation_store::types::{
    ColdLaunchDecision, ColdLaunchInput, GcPlan, GcQuota, GenerationManifest, GenerationPatchLink,
    HeadLoadState, HeadState, ManifestInventoryEntry, ReplayTruncateDecision, ReplayTruncateInput,
    RollbackStage, StoreInventory, DEFAULT_MAX_CRASHES_BEFORE_ROLLBACK,
    GENERATION_STORE_SCHEMA_VERSION, MAX_PATCH_SHAS_PER_GENERATION,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Shared store constants exported to Swift so cross-language parity checks catch constant drift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenStoreConstants {
    pub schema_version: u32,
    pub max_patch_shas_per_generation: usize,
    pub default_max_crashes_before_rollback: u32,
}

/// Golden test case for [`plan_cold_launch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenColdLaunchCase {
    pub name: String,
    pub input: ColdLaunchInput,
    pub expected: ColdLaunchDecision,
}

/// Golden test case for [`plan_replay_truncate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenReplayTruncateCase {
    pub name: String,
    pub input: ReplayTruncateInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<ReplayTruncateDecision>,
}

/// Golden test case for [`plan_mark_healthy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenMarkHealthyCase {
    pub name: String,
    pub head: HeadState,
    pub gen_id: u64,
    pub manifest_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<HeadState>,
}

/// Golden test case for [`plan_gc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenGcCase {
    pub name: String,
    pub head: HeadState,
    pub inventory: StoreInventory,
    pub quota: GcQuota,
    pub expected: GcPlan,
}

/// Golden test case for wire JSON `HEAD.json` decode + validation (including 7-field omitted
/// `next_gen_id` compatibility and invalid explicit `next_gen_id` rejection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenHeadDecodeCase {
    pub name: String,
    pub raw_json: String,
    pub expect_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_next_gen_id: Option<u64>,
}

/// Golden test case for `GenerationManifest::validate` / Swift `GenerationManifest.isValid`
/// (including strict uppercase `A-F` vs lowercase `a-f` `code_uuid` parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenManifestValidateCase {
    pub name: String,
    pub manifest: GenerationManifest,
    pub expect_valid: bool,
}

/// Complete cross-language golden transition vector suite generated from the canonical Rust core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenVectorSuite {
    pub constants: GoldenStoreConstants,
    pub cold_launch: Vec<GoldenColdLaunchCase>,
    pub replay_truncate: Vec<GoldenReplayTruncateCase>,
    pub mark_healthy: Vec<GoldenMarkHealthyCase>,
    pub gc: Vec<GoldenGcCase>,
    pub head_decode: Vec<GoldenHeadDecodeCase>,
    pub manifest_validate: Vec<GoldenManifestValidateCase>,
}

const CANONICAL_UPPER_UUID: &str = "11111111-2222-3333-4444-AABBCCDDEEFF";
const LOWERCASE_UUID: &str = "11111111-2222-3333-4444-aabbccddeeff";

fn sha(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn sample_manifest(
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
        code_uuid: code_ch.map(|_| CANONICAL_UPPER_UUID.to_string()),
        resource_object_sha: res_ch.map(sha),
        patch_shas,
        patch_links,
    }
}

/// Build the deterministic golden transition vector suite directly from Rust's pure reducers.
pub fn build_golden_vector_suite() -> GoldenVectorSuite {
    let build1 = "ipa-build-1";
    let build2 = "ipa-build-2";

    let g1_healthy_base = sample_manifest(1, None, build1, Some('a'), Some('b'), &[]);
    let g2_base_patched = sample_manifest(2, Some(1), build1, Some('c'), Some('d'), &['e', 'f']);
    let g2_patch_only = sample_manifest(2, Some(1), build1, None, None, &['e', 'f']);
    let g3_truncated_base = sample_manifest(3, Some(2), build1, Some('c'), Some('d'), &[]);
    let g1_healthy_patched = sample_manifest(1, None, build1, Some('a'), None, &['1', '2']);
    let mut g2_omitted_links = sample_manifest(2, Some(1), build1, Some('c'), None, &['e', 'f']);
    g2_omitted_links.patch_links.clear();

    let cold_inputs: Vec<(&str, ColdLaunchInput)> = vec![
        (
            "missing_head_boots_gen0",
            ColdLaunchInput {
                head: HeadLoadState::Missing,
                bundle_build_id: build1.to_string(),
                current_gen_manifest: None,
                last_healthy_manifest: None,
                min_next_gen_id: 1,
                default_max_crashes: DEFAULT_MAX_CRASHES_BEFORE_ROLLBACK,
            },
        ),
        (
            "corrupt_head_rolls_back_to_gen0",
            ColdLaunchInput {
                head: HeadLoadState::Corrupt("corrupt json".to_string()),
                bundle_build_id: build1.to_string(),
                current_gen_manifest: None,
                last_healthy_manifest: None,
                min_next_gen_id: 5,
                default_max_crashes: DEFAULT_MAX_CRASHES_BEFORE_ROLLBACK,
            },
        ),
        (
            "invalid_loaded_head_rolls_back_to_gen0",
            ColdLaunchInput {
                head: HeadLoadState::Loaded(HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 2,
                    last_healthy_gen: 1,
                    launch_crash_count: 0,
                    rollback_stage: RollbackStage::None,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: false,
                    next_gen_id: 2,
                }),
                bundle_build_id: build1.to_string(),
                current_gen_manifest: Some(g2_base_patched.clone()),
                last_healthy_manifest: Some(g1_healthy_base.clone()),
                min_next_gen_id: 4,
                default_max_crashes: DEFAULT_MAX_CRASHES_BEFORE_ROLLBACK,
            },
        ),
        (
            "bundle_build_id_mismatch_resets_to_gen0",
            ColdLaunchInput {
                head: HeadLoadState::Loaded(HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 2,
                    last_healthy_gen: 1,
                    launch_crash_count: 1,
                    rollback_stage: RollbackStage::None,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: true,
                    next_gen_id: 3,
                }),
                bundle_build_id: build2.to_string(),
                current_gen_manifest: None,
                last_healthy_manifest: None,
                min_next_gen_id: 3,
                default_max_crashes: 3,
            },
        ),
        (
            "normal_boot_increments_crash_count_below_threshold",
            ColdLaunchInput {
                head: HeadLoadState::Loaded(HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 2,
                    last_healthy_gen: 1,
                    launch_crash_count: 1,
                    rollback_stage: RollbackStage::None,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: true,
                    next_gen_id: 3,
                }),
                bundle_build_id: build1.to_string(),
                current_gen_manifest: Some(g2_base_patched.clone()),
                last_healthy_manifest: Some(g1_healthy_base.clone()),
                min_next_gen_id: 3,
                default_max_crashes: 3,
            },
        ),
        (
            "rung1_base_plus_patches_truncates_patches",
            ColdLaunchInput {
                head: HeadLoadState::Loaded(HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 2,
                    last_healthy_gen: 1,
                    launch_crash_count: 2,
                    rollback_stage: RollbackStage::None,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: true,
                    next_gen_id: 3,
                }),
                bundle_build_id: build1.to_string(),
                current_gen_manifest: Some(g2_base_patched.clone()),
                last_healthy_manifest: Some(g1_healthy_base.clone()),
                min_next_gen_id: 3,
                default_max_crashes: 3,
            },
        ),
        (
            "rung1_base_overlay_clears_self_healthy_gen",
            ColdLaunchInput {
                head: HeadLoadState::Loaded(HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 2,
                    last_healthy_gen: 2,
                    launch_crash_count: 2,
                    rollback_stage: RollbackStage::None,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: true,
                    next_gen_id: 3,
                }),
                bundle_build_id: build1.to_string(),
                current_gen_manifest: Some(g2_base_patched.clone()),
                last_healthy_manifest: Some(g2_base_patched.clone()),
                min_next_gen_id: 3,
                default_max_crashes: 3,
            },
        ),
        (
            "rung1_patch_only_with_healthy_falls_through_to_rung2",
            ColdLaunchInput {
                head: HeadLoadState::Loaded(HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 2,
                    last_healthy_gen: 1,
                    launch_crash_count: 2,
                    rollback_stage: RollbackStage::None,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: true,
                    next_gen_id: 3,
                }),
                bundle_build_id: build1.to_string(),
                current_gen_manifest: Some(g2_patch_only.clone()),
                last_healthy_manifest: Some(g1_healthy_base.clone()),
                min_next_gen_id: 3,
                default_max_crashes: 3,
            },
        ),
        (
            "rung1_patch_only_without_healthy_drops_to_gen0",
            ColdLaunchInput {
                head: HeadLoadState::Loaded(HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 2,
                    last_healthy_gen: 0,
                    launch_crash_count: 2,
                    rollback_stage: RollbackStage::None,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: true,
                    next_gen_id: 3,
                }),
                bundle_build_id: build1.to_string(),
                current_gen_manifest: Some(g2_patch_only),
                last_healthy_manifest: None,
                min_next_gen_id: 3,
                default_max_crashes: 3,
            },
        ),
        (
            "rung2_from_patches_truncated_rolls_back_to_last_healthy",
            ColdLaunchInput {
                head: HeadLoadState::Loaded(HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 3,
                    last_healthy_gen: 1,
                    launch_crash_count: 2,
                    rollback_stage: RollbackStage::PatchesTruncated,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: true,
                    next_gen_id: 4,
                }),
                bundle_build_id: build1.to_string(),
                current_gen_manifest: Some(g3_truncated_base),
                last_healthy_manifest: Some(g1_healthy_base.clone()),
                min_next_gen_id: 4,
                default_max_crashes: 3,
            },
        ),
        (
            "rung3_from_previous_gen_rolls_back_to_gen0",
            ColdLaunchInput {
                head: HeadLoadState::Loaded(HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 1,
                    last_healthy_gen: 1,
                    launch_crash_count: 2,
                    rollback_stage: RollbackStage::RolledBackToPreviousGen,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: true,
                    next_gen_id: 4,
                }),
                bundle_build_id: build1.to_string(),
                current_gen_manifest: Some(g1_healthy_patched.clone()),
                last_healthy_manifest: Some(g1_healthy_patched.clone()),
                min_next_gen_id: 4,
                default_max_crashes: 3,
            },
        ),
        (
            "corrupt_current_with_healthy_fallback_recovers_to_previous",
            ColdLaunchInput {
                head: HeadLoadState::Loaded(HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 2,
                    last_healthy_gen: 1,
                    launch_crash_count: 0,
                    rollback_stage: RollbackStage::None,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: false,
                    next_gen_id: 3,
                }),
                bundle_build_id: build1.to_string(),
                current_gen_manifest: None,
                last_healthy_manifest: Some(g1_healthy_base.clone()),
                min_next_gen_id: 3,
                default_max_crashes: 3,
            },
        ),
    ];

    let cold_launch: Vec<GoldenColdLaunchCase> = cold_inputs
        .into_iter()
        .map(|(name, input)| {
            let expected = plan_cold_launch(input.clone());
            GoldenColdLaunchCase {
                name: name.to_string(),
                input,
                expected,
            }
        })
        .collect();

    let truncate_inputs: Vec<(&str, ReplayTruncateInput)> = vec![
        (
            "partial_truncate_preserves_boot_crashes_and_previous_stage",
            ReplayTruncateInput {
                head: HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 1,
                    last_healthy_gen: 1,
                    launch_crash_count: 2,
                    rollback_stage: RollbackStage::RolledBackToPreviousGen,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: true,
                    next_gen_id: 4,
                },
                bundle_build_id: build1.to_string(),
                current_manifest: Some(g1_healthy_patched),
                through_patch_gen: 1,
                min_next_gen_id: 4,
            },
        ),
        (
            "omitted_patch_links_synthesizes_links_and_truncates",
            ReplayTruncateInput {
                head: HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 2,
                    last_healthy_gen: 1,
                    launch_crash_count: 1,
                    rollback_stage: RollbackStage::None,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: true,
                    next_gen_id: 3,
                },
                bundle_build_id: build1.to_string(),
                current_manifest: Some(g2_omitted_links),
                through_patch_gen: 1,
                min_next_gen_id: 3,
            },
        ),
        (
            "full_truncate_patch_only_after_rung2_drops_to_gen0",
            ReplayTruncateInput {
                head: HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 2,
                    last_healthy_gen: 2,
                    launch_crash_count: 1,
                    rollback_stage: RollbackStage::RolledBackToPreviousGen,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: true,
                    next_gen_id: 3,
                },
                bundle_build_id: build1.to_string(),
                current_manifest: Some(sample_manifest(2, None, build1, None, None, &['e', 'f'])),
                through_patch_gen: 0,
                min_next_gen_id: 3,
            },
        ),
        (
            "noop_truncate_when_all_links_kept",
            ReplayTruncateInput {
                head: HeadState {
                    schema_version: GENERATION_STORE_SCHEMA_VERSION,
                    bundle_build_id: build1.to_string(),
                    current_gen: 2,
                    last_healthy_gen: 1,
                    launch_crash_count: 1,
                    rollback_stage: RollbackStage::None,
                    max_crashes_before_rollback: 3,
                    boot_in_progress: true,
                    next_gen_id: 3,
                },
                bundle_build_id: build1.to_string(),
                current_manifest: Some(g2_base_patched.clone()),
                through_patch_gen: 2,
                min_next_gen_id: 3,
            },
        ),
    ];

    let replay_truncate: Vec<GoldenReplayTruncateCase> = truncate_inputs
        .into_iter()
        .map(|(name, input)| {
            let expected = plan_replay_truncate(input.clone());
            GoldenReplayTruncateCase {
                name: name.to_string(),
                input,
                expected,
            }
        })
        .collect();

    let mh_head = HeadState {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        bundle_build_id: build1.to_string(),
        current_gen: 2,
        last_healthy_gen: 1,
        launch_crash_count: 2,
        rollback_stage: RollbackStage::PatchesTruncated,
        max_crashes_before_rollback: 3,
        boot_in_progress: true,
        next_gen_id: 3,
    };
    let mark_healthy = vec![
        GoldenMarkHealthyCase {
            name: "accepts_matching_verified_current_gen".to_string(),
            head: mh_head.clone(),
            gen_id: 2,
            manifest_verified: true,
            expected: plan_mark_healthy(&mh_head, 2, true),
        },
        GoldenMarkHealthyCase {
            name: "rejects_stale_gen_mismatch".to_string(),
            head: mh_head.clone(),
            gen_id: 1,
            manifest_verified: true,
            expected: plan_mark_healthy(&mh_head, 1, true),
        },
        GoldenMarkHealthyCase {
            name: "rejects_unverified_manifest".to_string(),
            head: mh_head,
            gen_id: 2,
            manifest_verified: false,
            expected: None,
        },
    ];

    let gc_head = HeadState {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        bundle_build_id: build1.to_string(),
        current_gen: 3,
        last_healthy_gen: 1,
        launch_crash_count: 0,
        rollback_stage: RollbackStage::None,
        max_crashes_before_rollback: 3,
        boot_in_progress: false,
        next_gen_id: 4,
    };
    let mut gc_objects = BTreeMap::new();
    for ch in ['a', 'b', 'c', 'd', 'e', 'f'] {
        gc_objects.insert(sha(ch), 100);
    }
    gc_objects.insert(sha('9'), 50);
    let gc_inventory = StoreInventory {
        generations: vec![
            ManifestInventoryEntry {
                gen_id: 1,
                manifest: Some(g1_healthy_base.clone()),
            },
            ManifestInventoryEntry {
                gen_id: 2,
                manifest: Some(g2_base_patched),
            },
            ManifestInventoryEntry {
                gen_id: 3,
                manifest: Some(sample_manifest(
                    3,
                    Some(2),
                    build1,
                    Some('c'),
                    Some('d'),
                    &[],
                )),
            },
        ],
        objects: gc_objects,
    };
    let tight_quota = GcQuota {
        max_retained_generations: 0,
        max_store_bytes: 0,
    };

    // Non-zero quota GC case across 5 generations to cross-test newest-first retention loop and
    // shared-object byte accounting across both Rust and Swift.
    let nz_head = HeadState {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        bundle_build_id: build1.to_string(),
        current_gen: 5,
        last_healthy_gen: 1,
        launch_crash_count: 0,
        rollback_stage: RollbackStage::None,
        max_crashes_before_rollback: 3,
        boot_in_progress: false,
        next_gen_id: 6,
    };
    let mut nz_objects = BTreeMap::new();
    nz_objects.insert(sha('1'), 100); // g1 (pinned)
    nz_objects.insert(sha('2'), 100); // g2
    nz_objects.insert(sha('3'), 100); // g3
    nz_objects.insert(sha('4'), 80); // g4 (fits within 300B alongside g1+g5)
    nz_objects.insert(sha('5'), 100); // g5 (pinned)
    nz_objects.insert(sha('0'), 40); // shared between g1 and g4 (0 extra bytes for g4)
    let nz_inventory = StoreInventory {
        generations: vec![
            ManifestInventoryEntry {
                gen_id: 1,
                manifest: Some(sample_manifest(1, None, build1, Some('1'), Some('0'), &[])),
            },
            ManifestInventoryEntry {
                gen_id: 2,
                manifest: Some(sample_manifest(2, Some(1), build1, Some('2'), None, &[])),
            },
            ManifestInventoryEntry {
                gen_id: 3,
                manifest: Some(sample_manifest(3, Some(2), build1, Some('3'), None, &[])),
            },
            ManifestInventoryEntry {
                gen_id: 4,
                manifest: Some(sample_manifest(
                    4,
                    Some(3),
                    build1,
                    Some('4'),
                    Some('0'),
                    &[],
                )),
            },
            ManifestInventoryEntry {
                gen_id: 5,
                manifest: Some(sample_manifest(5, Some(4), build1, Some('5'), None, &[])),
            },
        ],
        objects: nz_objects,
    };
    // Pinned bytes: sha('1') 100 + sha('0') 40 + sha('5') 100 = 240.
    // Candidate 4 adds sha('4') 80 -> 320 <= 350 (kept! 3 gens kept).
    // Candidate 3 stopped by max_retained_generations == 3 AND byte cap 350 (420 > 350).
    let nz_quota = GcQuota {
        max_retained_generations: 3,
        max_store_bytes: 350,
    };

    let gc = vec![
        GoldenGcCase {
            name: "tight_quota_pins_current_and_last_healthy_objects".to_string(),
            head: gc_head.clone(),
            inventory: gc_inventory.clone(),
            quota: tight_quota,
            expected: plan_gc(&gc_head, &gc_inventory, tight_quota),
        },
        GoldenGcCase {
            name: "nonzero_quota_retains_newest_within_gen_and_byte_bounds".to_string(),
            head: nz_head.clone(),
            inventory: nz_inventory.clone(),
            quota: nz_quota,
            expected: plan_gc(&nz_head, &nz_inventory, nz_quota),
        },
    ];

    let head_decode = vec![
        GoldenHeadDecodeCase {
            name: "seven_field_head_defaults_next_gen_above_current".to_string(),
            raw_json: r#"{"schema_version":1,"bundle_build_id":"ipa-build-1","current_gen":2,"last_healthy_gen":1,"launch_crash_count":0,"rollback_stage":"none","max_crashes_before_rollback":3}"#.to_string(),
            expect_valid: true,
            expected_next_gen_id: Some(3),
        },
        GoldenHeadDecodeCase {
            name: "explicit_invalid_next_gen_is_rejected".to_string(),
            raw_json: r#"{"schema_version":1,"bundle_build_id":"ipa-build-1","current_gen":2,"last_healthy_gen":1,"launch_crash_count":0,"rollback_stage":"none","max_crashes_before_rollback":3,"next_gen_id":2}"#.to_string(),
            expect_valid: false,
            expected_next_gen_id: None,
        },
    ];

    let mut lowercase_uuid_manifest = g1_healthy_base.clone();
    lowercase_uuid_manifest.code_uuid = Some(LOWERCASE_UUID.to_string());
    let manifest_validate = vec![
        GoldenManifestValidateCase {
            name: "uppercase_hex_code_uuid_accepted".to_string(),
            manifest: g1_healthy_base,
            expect_valid: true,
        },
        GoldenManifestValidateCase {
            name: "lowercase_hex_code_uuid_rejected".to_string(),
            manifest: lowercase_uuid_manifest,
            expect_valid: false,
        },
    ];

    GoldenVectorSuite {
        constants: GoldenStoreConstants {
            schema_version: GENERATION_STORE_SCHEMA_VERSION,
            max_patch_shas_per_generation: MAX_PATCH_SHAS_PER_GENERATION,
            default_max_crashes_before_rollback: DEFAULT_MAX_CRASHES_BEFORE_ROLLBACK,
        },
        cold_launch,
        replay_truncate,
        mark_healthy,
        gc,
        head_decode,
        manifest_validate,
    }
}

/// Serialize the golden transition vector suite as canonical pretty JSON.
pub fn golden_vector_suite_json() -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&build_golden_vector_suite())
}
