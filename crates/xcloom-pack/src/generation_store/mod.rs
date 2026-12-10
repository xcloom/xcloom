//! Canonical wire schema and pure zero-I/O state machine for the unified Application Support
//! Generation Store (`Application Support/XCLoomHotKernel/store/`).
//!
//! The concrete on-device store lives in Swift (`XCLoomHotPatchChainStore` in
//! `crates/xcloom-sim/runtime/hot_agent_kernel_state.swift`). This module is the single Rust
//! owner of the wire JSON contract (`HEAD.json`, `generations/<gen_id>/manifest.json`), the pure
//! transition reducers (`plan_cold_launch`, `plan_replay_truncate`, `plan_mark_healthy`,
//! `plan_gc`), and the deterministic golden transition vectors executed by both Rust tests and the
//! compiled Swift 6 runtime oracle.

pub mod golden;
pub mod reducer;
pub mod types;

#[cfg(test)]
mod tests;

pub use golden::{
    build_golden_vector_suite, golden_vector_suite_json, GoldenStoreConstants, GoldenVectorSuite,
};
pub use reducer::{plan_cold_launch, plan_gc, plan_mark_healthy, plan_replay_truncate};
pub use types::{
    validate_bundle_build_id, validate_canonical_uuid, validate_sha256_hex, ColdLaunchDecision,
    ColdLaunchInput, ColdLaunchOutcome, GcPlan, GcQuota, GenerationManifest, GenerationPatchLink,
    GenerationStoreError, HeadLoadState, HeadState, ManifestInventoryEntry, ReplayTruncateDecision,
    ReplayTruncateInput, ReplayTruncateOutcome, RollbackStage, StoreInventory,
    DEFAULT_MAX_CRASHES_BEFORE_ROLLBACK, DEFAULT_MAX_RETAINED_GENERATIONS, DEFAULT_MAX_STORE_BYTES,
    GENERATION_STORE_SCHEMA_VERSION, GEN_ZERO, MAX_HEAD_JSON_BYTES, MAX_MANIFEST_JSON_BYTES,
    MAX_OBJECT_BYTES, MAX_PATCH_SHAS_PER_GENERATION,
};
