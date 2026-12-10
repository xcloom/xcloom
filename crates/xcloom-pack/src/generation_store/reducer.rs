//! Pure zero-I/O state-machine reducers for the unified Application Support generation store.
//!
//! Every transition in `HEAD.json` (cold launch, 3-rung ladder rollback, mid-replay chain
//! truncation, `mark_healthy`, and quota-bounded GC) is defined here as a total pure function and
//! mirrored identically in Swift (`XCLoomHotPatchChainStore`).

use crate::generation_store::types::{
    ColdLaunchDecision, ColdLaunchInput, ColdLaunchOutcome, GcPlan, GcQuota, GenerationManifest,
    HeadLoadState, HeadState, ReplayTruncateDecision, ReplayTruncateInput, ReplayTruncateOutcome,
    RollbackStage, StoreInventory, GENERATION_STORE_SCHEMA_VERSION, GEN_ZERO,
};
use std::collections::{BTreeMap, BTreeSet};

fn gen0_rollback_decision(
    bundle_build_id: String,
    previous_gen: u64,
    observed_crash_count: u32,
    corrupt_state: bool,
    max_crashes: u32,
    next_gen_id: u64,
) -> ColdLaunchDecision {
    let mut next_head = HeadState::new_gen0(bundle_build_id, max_crashes, next_gen_id);
    next_head.rollback_stage = RollbackStage::RolledBackToGen0;
    ColdLaunchDecision {
        next_head,
        outcome: ColdLaunchOutcome::RolledBackToGen0 {
            previous_gen,
            observed_crash_count,
            corrupt_state,
        },
        needs_gc: true,
    }
}

fn previous_gen_rollback_decision(
    head: &HeadState,
    min_next: u64,
    observed_crash_count: u32,
    corrupt_current: bool,
) -> ColdLaunchDecision {
    let target_gen = head.last_healthy_gen;
    let next_head = HeadState {
        current_gen: target_gen,
        launch_crash_count: 0,
        rollback_stage: RollbackStage::RolledBackToPreviousGen,
        boot_in_progress: true,
        next_gen_id: head.allocated_next_gen(min_next),
        ..head.clone()
    };
    ColdLaunchDecision {
        next_head,
        outcome: ColdLaunchOutcome::RolledBackToPreviousGen {
            previous_gen: head.current_gen,
            target_gen,
            observed_crash_count,
            corrupt_current,
        },
        needs_gc: true,
    }
}

/// Pure total reducer for cold launch and the 3-rung rollback ladder.
///
/// Invariants:
/// - `bundle_build_id` mismatch resets `HEAD` to Gen-0 and schedules GC.
/// - Corrupt/unverified `HEAD` or current manifest fails closed to `last_healthy_gen` (if valid)
///   or Gen-0.
/// - When `observed_crashes >= max_crashes_before_rollback`:
///   - Rung 1 (`None` + non-empty `patch_shas` + (`has_base_overlay()` OR `!healthy_fallback_ok`)):
///     - If `has_base_overlay()`: allocate patch-free generation retaining code/resource objects;
///       clear `last_healthy_gen` if `last_healthy_gen == current_gen`; record `PatchesTruncated`.
///     - If `!has_base_overlay()` and `!healthy_fallback_ok`: drop cleanly to Gen-0 with
///       `PatchesTruncated`.
///     - If `!has_base_overlay()` and `healthy_fallback_ok`: fall through to Rung 2 so a verified
///       distinct `last_healthy_gen` is tried before dropping to Gen-0.
///   - Rung 2 (`None | PatchesTruncated` + distinct verified `last_healthy_gen > 0`): roll back to
///     `last_healthy_gen` and record `RolledBackToPreviousGen`.
///   - Rung 3 (otherwise): roll back unconditionally to Gen-0 (`current_gen = 0`,
///     `last_healthy_gen = 0`, `RolledBackToGen0`).
pub fn plan_cold_launch(input: ColdLaunchInput) -> ColdLaunchDecision {
    let default_max = input.default_max_crashes.max(1);
    let min_next = input.min_next_gen_id.max(1);

    let head = match input.head {
        HeadLoadState::Missing => {
            return ColdLaunchDecision {
                next_head: HeadState::new_gen0(input.bundle_build_id, default_max, min_next),
                outcome: ColdLaunchOutcome::BootGen0,
                needs_gc: false,
            };
        }
        HeadLoadState::Corrupt(_) => {
            return gen0_rollback_decision(
                input.bundle_build_id,
                GEN_ZERO,
                0,
                true,
                default_max,
                min_next,
            );
        }
        HeadLoadState::Loaded(h) => {
            if h.validate().is_err() {
                return gen0_rollback_decision(
                    input.bundle_build_id,
                    GEN_ZERO,
                    0,
                    true,
                    default_max,
                    min_next,
                );
            }
            h
        }
    };

    if head.bundle_build_id != input.bundle_build_id {
        let next_gen_id = head.allocated_next_gen(min_next);
        return ColdLaunchDecision {
            next_head: HeadState::new_gen0(
                input.bundle_build_id,
                head.max_crashes_before_rollback,
                next_gen_id,
            ),
            outcome: ColdLaunchOutcome::BundleBuildIdReset {
                previous_bundle_build_id: head.bundle_build_id,
            },
            needs_gc: true,
        };
    }

    if head.current_gen == GEN_ZERO {
        let next_head = HeadState {
            launch_crash_count: 0,
            boot_in_progress: false,
            next_gen_id: head.allocated_next_gen(min_next),
            ..head
        };
        return ColdLaunchDecision {
            next_head,
            outcome: ColdLaunchOutcome::BootGen0,
            needs_gc: false,
        };
    }

    let healthy_fallback_ok = head.last_healthy_gen > GEN_ZERO
        && head.last_healthy_gen != head.current_gen
        && input.last_healthy_manifest.as_ref().is_some_and(|m| {
            m.gen_id == head.last_healthy_gen
                && m.bundle_build_id == head.bundle_build_id
                && m.validate().is_ok()
        });

    let current_manifest = match input.current_gen_manifest {
        Some(m)
            if m.gen_id == head.current_gen
                && m.bundle_build_id == head.bundle_build_id
                && m.validate().is_ok() =>
        {
            m
        }
        _ => {
            if healthy_fallback_ok {
                return previous_gen_rollback_decision(
                    &head,
                    min_next,
                    head.launch_crash_count,
                    true,
                );
            }
            return gen0_rollback_decision(
                head.bundle_build_id.clone(),
                head.current_gen,
                head.launch_crash_count,
                true,
                head.max_crashes_before_rollback,
                head.allocated_next_gen(min_next),
            );
        }
    };

    let observed_crashes = if head.boot_in_progress {
        head.launch_crash_count.saturating_add(1)
    } else {
        head.launch_crash_count
    };
    let threshold = head.max_crashes_before_rollback.max(1);

    if observed_crashes < threshold {
        let next_head = HeadState {
            launch_crash_count: observed_crashes,
            boot_in_progress: true,
            next_gen_id: head.allocated_next_gen(min_next),
            ..head
        };
        return ColdLaunchDecision {
            next_head,
            outcome: ColdLaunchOutcome::BootGeneration {
                gen_id: head.current_gen,
                observed_crash_count: observed_crashes,
            },
            needs_gc: false,
        };
    }

    // Rung 1: truncate hot patches on `current_gen` when `rollback_stage == None`.
    // When a patch-only generation has a verified distinct `last_healthy_gen`, fall through to
    // Rung 2 instead of wiping `last_healthy_gen` straight to Gen-0.
    if head.rollback_stage == RollbackStage::None
        && !current_manifest.patch_shas.is_empty()
        && (current_manifest.has_base_overlay() || !healthy_fallback_ok)
    {
        if current_manifest.has_base_overlay() {
            let new_gen_id = head.allocated_next_gen(min_next);
            let new_manifest = GenerationManifest {
                schema_version: GENERATION_STORE_SCHEMA_VERSION,
                gen_id: new_gen_id,
                parent_gen_id: Some(head.current_gen),
                bundle_build_id: head.bundle_build_id.clone(),
                code_object_sha: current_manifest.code_object_sha.clone(),
                code_uuid: current_manifest.code_uuid.clone(),
                resource_object_sha: current_manifest.resource_object_sha.clone(),
                patch_shas: Vec::new(),
                patch_links: Vec::new(),
            };
            let next_last_healthy = if head.last_healthy_gen == head.current_gen {
                GEN_ZERO
            } else {
                head.last_healthy_gen
            };
            let next_head = HeadState {
                current_gen: new_gen_id,
                last_healthy_gen: next_last_healthy,
                launch_crash_count: 0,
                rollback_stage: RollbackStage::PatchesTruncated,
                boot_in_progress: true,
                next_gen_id: new_gen_id.saturating_add(1),
                ..head
            };
            return ColdLaunchDecision {
                next_head,
                outcome: ColdLaunchOutcome::TruncatedPatches {
                    previous_gen: head.current_gen,
                    target_gen: new_gen_id,
                    observed_crash_count: observed_crashes,
                    new_manifest: Some(new_manifest),
                },
                needs_gc: true,
            };
        }

        let next_head = HeadState {
            current_gen: GEN_ZERO,
            last_healthy_gen: GEN_ZERO,
            launch_crash_count: 0,
            rollback_stage: RollbackStage::PatchesTruncated,
            boot_in_progress: false,
            next_gen_id: head.allocated_next_gen(min_next),
            ..head
        };
        return ColdLaunchDecision {
            next_head,
            outcome: ColdLaunchOutcome::TruncatedPatches {
                previous_gen: head.current_gen,
                target_gen: GEN_ZERO,
                observed_crash_count: observed_crashes,
                new_manifest: None,
            },
            needs_gc: true,
        };
    }

    // Rung 2: roll back to verified distinct `last_healthy_gen`.
    if matches!(
        head.rollback_stage,
        RollbackStage::None | RollbackStage::PatchesTruncated
    ) && healthy_fallback_ok
    {
        return previous_gen_rollback_decision(&head, min_next, observed_crashes, false);
    }

    // Rung 3: unconditional safe rollback to Gen-0.
    gen0_rollback_decision(
        head.bundle_build_id.clone(),
        head.current_gen,
        observed_crashes,
        false,
        head.max_crashes_before_rollback,
        head.allocated_next_gen(min_next),
    )
}

/// Pure transition for truncating a hot-patch chain mid-replay when link `> through_patch_gen`
/// fails verification, `dlopen`, or branch rebind.
///
/// Preserves `boot_in_progress`, preserves `launch_crash_count`, preserves monotonic
/// `rollback_stage` (never regressing `RolledBackToPreviousGen` back to `None`), and clears
/// `last_healthy_gen` when truncating `current_gen == last_healthy_gen` so no rollback cycle back
/// to the broken generation can form.
pub fn plan_replay_truncate(input: ReplayTruncateInput) -> Option<ReplayTruncateDecision> {
    if input.head.validate().is_err()
        || input.head.bundle_build_id != input.bundle_build_id
        || input.head.current_gen == GEN_ZERO
    {
        return None;
    }
    let cur = input.current_manifest?;
    if cur.gen_id != input.head.current_gen
        || cur.bundle_build_id != input.bundle_build_id
        || cur.validate().is_err()
    {
        return None;
    }

    let kept_links: Vec<_> = cur
        .effective_patch_links()
        .into_iter()
        .filter(|link| link.patch_gen <= input.through_patch_gen)
        .collect();
    let kept_shas: Vec<String> = kept_links.iter().map(|l| l.sha256.clone()).collect();
    if kept_shas.len() == cur.patch_shas.len() {
        return None;
    }

    let min_next = input.min_next_gen_id.max(1);
    let next_last_healthy = if input.head.last_healthy_gen == input.head.current_gen {
        GEN_ZERO
    } else {
        input.head.last_healthy_gen
    };

    if !cur.has_base_overlay() && kept_shas.is_empty() {
        let next_stage = match input.head.rollback_stage {
            RollbackStage::None | RollbackStage::PatchesTruncated => {
                RollbackStage::PatchesTruncated
            }
            RollbackStage::RolledBackToPreviousGen | RollbackStage::RolledBackToGen0 => {
                RollbackStage::RolledBackToGen0
            }
        };
        let final_healthy = if next_stage == RollbackStage::RolledBackToGen0 {
            GEN_ZERO
        } else {
            next_last_healthy
        };
        let next_head = HeadState {
            current_gen: GEN_ZERO,
            last_healthy_gen: final_healthy,
            launch_crash_count: 0,
            rollback_stage: next_stage,
            boot_in_progress: false,
            next_gen_id: input.head.allocated_next_gen(min_next),
            ..input.head
        };
        return Some(ReplayTruncateDecision {
            next_head,
            outcome: ReplayTruncateOutcome::DroppedToGen0 {
                previous_gen: cur.gen_id,
            },
            needs_gc: true,
        });
    }

    let new_gen_id = input.head.allocated_next_gen(min_next);
    let new_manifest = GenerationManifest {
        schema_version: GENERATION_STORE_SCHEMA_VERSION,
        gen_id: new_gen_id,
        parent_gen_id: Some(cur.gen_id),
        bundle_build_id: input.bundle_build_id,
        code_object_sha: cur.code_object_sha,
        code_uuid: cur.code_uuid,
        resource_object_sha: cur.resource_object_sha,
        patch_shas: kept_shas.clone(),
        patch_links: kept_links,
    };
    let next_stage = if kept_shas.is_empty() && input.head.rollback_stage == RollbackStage::None {
        RollbackStage::PatchesTruncated
    } else {
        input.head.rollback_stage
    };
    let next_head = HeadState {
        current_gen: new_gen_id,
        last_healthy_gen: next_last_healthy,
        launch_crash_count: input.head.launch_crash_count,
        rollback_stage: next_stage,
        boot_in_progress: input.head.boot_in_progress,
        next_gen_id: new_gen_id.saturating_add(1),
        ..input.head
    };
    Some(ReplayTruncateDecision {
        next_head,
        outcome: ReplayTruncateOutcome::TruncatedToGeneration {
            previous_gen: cur.gen_id,
            target_gen: new_gen_id,
            new_manifest,
        },
        needs_gc: true,
    })
}

/// Pure transition for `mark_healthy(gen_id)`.
///
/// Strictly requires `gen_id == head.current_gen` and, when `gen_id > 0`, a verified manifest and
/// object set (`manifest_verified == true`).
pub fn plan_mark_healthy(
    head: &HeadState,
    gen_id: u64,
    manifest_verified: bool,
) -> Option<HeadState> {
    if head.validate().is_err() || gen_id != head.current_gen {
        return None;
    }
    if gen_id > GEN_ZERO && !manifest_verified {
        return None;
    }
    Some(HeadState {
        last_healthy_gen: head.current_gen,
        launch_crash_count: 0,
        rollback_stage: RollbackStage::None,
        boot_in_progress: false,
        ..head.clone()
    })
}

/// Pure quota-bounded GC planner.
///
/// Guarantees:
/// 1. `head.current_gen` and `head.last_healthy_gen` (whenever `> 0`, valid, and matching
///    `head.bundle_build_id`) are ALWAYS pinned regardless of quota.
/// 2. Every object referenced by any kept generation is ALWAYS kept in `kept_objects`.
/// 3. Non-pinned valid generations matching `head.bundle_build_id` are retained newest-first while
///    keeping `kept_generations.len() <= quota.max_retained_generations` and
///    `used_bytes <= quota.max_store_bytes`.
pub fn plan_gc(head: &HeadState, inventory: &StoreInventory, quota: GcQuota) -> GcPlan {
    let manifest_map: BTreeMap<u64, Option<&GenerationManifest>> = inventory
        .generations
        .iter()
        .map(|entry| (entry.gen_id, entry.manifest.as_ref()))
        .collect();

    let mut pinned = BTreeSet::new();
    for g in [head.current_gen, head.last_healthy_gen] {
        if g > GEN_ZERO
            && let Some(Some(m)) = manifest_map.get(&g)
            && m.gen_id == g
            && m.bundle_build_id == head.bundle_build_id
            && m.validate().is_ok()
        {
            pinned.insert(g);
        }
    }

    let mut kept_generations = pinned.clone();
    let mut kept_objects = BTreeSet::new();
    for g in &kept_generations {
        if let Some(Some(m)) = manifest_map.get(g) {
            kept_objects.extend(m.referenced_object_shas());
        }
    }
    let mut used_bytes: u64 = kept_objects
        .iter()
        .filter_map(|sha| inventory.objects.get(sha))
        .fold(0u64, |acc, &sz| acc.saturating_add(sz));

    let mut candidates: Vec<(u64, &GenerationManifest)> = inventory
        .generations
        .iter()
        .filter_map(|entry| {
            if pinned.contains(&entry.gen_id) {
                return None;
            }
            let m = entry.manifest.as_ref()?;
            if m.gen_id != entry.gen_id
                || m.bundle_build_id != head.bundle_build_id
                || m.validate().is_err()
            {
                return None;
            }
            Some((entry.gen_id, m))
        })
        .collect();
    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));

    for (gen_id, manifest) in candidates {
        if kept_generations.len() >= quota.max_retained_generations {
            break;
        }
        let refs = manifest.referenced_object_shas();
        let added_bytes: u64 = refs
            .iter()
            .filter(|sha| !kept_objects.contains(*sha))
            .filter_map(|sha| inventory.objects.get(sha))
            .fold(0u64, |acc, &sz| acc.saturating_add(sz));
        if used_bytes.saturating_add(added_bytes) <= quota.max_store_bytes {
            kept_generations.insert(gen_id);
            kept_objects.extend(refs);
            used_bytes = used_bytes.saturating_add(added_bytes);
        } else {
            break;
        }
    }

    let mut evict_generations: Vec<u64> = inventory
        .generations
        .iter()
        .map(|e| e.gen_id)
        .filter(|g| !kept_generations.contains(g))
        .collect();
    evict_generations.sort_unstable();
    evict_generations.dedup();

    let evict_objects: Vec<String> = inventory
        .objects
        .keys()
        .filter(|sha| !kept_objects.contains(*sha))
        .cloned()
        .collect();

    GcPlan {
        kept_generations,
        evict_generations,
        kept_objects,
        evict_objects,
    }
}
