//! Opt-in `zstd -9 --patch-from` host binary delta codec, pure transfer planner, and
//! single-shot `mmap` reconstruction decoder.
//!
//! Delivery remains default-off ([`DeltaDeliveryPolicy::Disabled`]) and unwired until `C-4`
//! delivery integration and device-side Jetsam/5G soak verification complete on physical iPhone
//! hardware.
//!
//! Encode fallbacks (`PolicyDisabled`, `MissingBase`, `BaseTooLarge`, `TargetTooLarge`,
//! `IdenticalToBase`, and `PatchNotSmaller`) return [`DeltaTransferPlan::WholeFile`] without
//! creating the patch output or missing parent directories. Post-header decode failures clean up
//! temporary files on drop and never leave a partial output file behind; successful commits sync
//! the temporary file, restore target POSIX permissions, and atomically rename into place (without
//! parent-directory `fsync`).

mod codec;
mod plan;

#[cfg(test)]
mod tests;

pub use codec::{
    apply_patch_file, encode_patch_file_with_policy, DeltaApplyError, DeltaApplyReport,
    DeltaEncodeError,
};
pub use plan::{
    plan_delta_transfer, ArtifactFileMeta, CandidatePatchMeta, DeltaConfig, DeltaDeliveryPolicy,
    DeltaPatchManifest, DeltaPlanError, DeltaTransferPlan, WholeFileFallbackReason,
    DEFAULT_COMPRESSION_LEVEL, DEFAULT_WINDOW_LOG, DELTA_PATCH_SCHEMA_VERSION,
    MAX_DELTA_INPUT_BYTES,
};
