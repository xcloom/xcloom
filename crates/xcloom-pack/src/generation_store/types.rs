//! Wire schema types, validation rules, and state-machine data structures for the unified
//! Application Support generation store.

use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Current wire schema version for `HEAD.json` and `generations/<gen_id>/manifest.json`.
pub const GENERATION_STORE_SCHEMA_VERSION: u32 = 1;

/// Implicit bundle Gen-0 (clean IPA baseline with zero overlaid code, resources, or patches).
pub const GEN_ZERO: u64 = 0;

/// Default consecutive launch crashes before advancing one rung of the rollback ladder.
pub const DEFAULT_MAX_CRASHES_BEFORE_ROLLBACK: u32 = 3;

/// Default maximum number of retained non-zero generation manifests during GC.
pub const DEFAULT_MAX_RETAINED_GENERATIONS: usize = 8;

/// Default maximum total object pool size retained by quota-bounded GC (`512 MiB`).
pub const DEFAULT_MAX_STORE_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum byte size accepted when reading or writing `HEAD.json` (`64 KiB`).
pub const MAX_HEAD_JSON_BYTES: usize = 64 * 1024;

/// Maximum byte size accepted when reading or writing `manifest.json` (`1 MiB`).
pub const MAX_MANIFEST_JSON_BYTES: usize = 1024 * 1024;

/// Maximum single object byte size accepted in `objects/<sha256>` (`256 MiB`).
pub const MAX_OBJECT_BYTES: usize = 256 * 1024 * 1024;

/// Maximum number of ordered hot patch links permitted in a single generation manifest.
/// Sized comfortably above `DEFAULT_MAX_PATCH_CHAIN_LEN` (`30`) and custom host `max_chain_len`
/// configurations so normal chains never hit silent persistence failure.
pub const MAX_PATCH_SHAS_PER_GENERATION: usize = 256;

/// Pure validation errors for generation store wire types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenerationStoreError {
    /// A SHA-256 digest was not 64 lowercase hexadecimal ASCII characters.
    InvalidSha256(String),
    /// A `bundle_build_id` was empty, overlong, or contained unsafe path/control characters.
    InvalidBundleBuildId(String),
    /// A canonical `code_uuid` did not match the 36-byte `8-4-4-4-12` ASCII UUID grammar.
    InvalidCodeUuid(String),
    /// A manifest or `HEAD.json` violated a structural invariant.
    InvalidSchema(String),
}

impl fmt::Display for GenerationStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSha256(s) => write!(f, "invalid sha256 digest: '{s}'"),
            Self::InvalidBundleBuildId(s) => write!(f, "invalid bundle_build_id: '{s}'"),
            Self::InvalidCodeUuid(s) => write!(f, "invalid code_uuid: '{s}'"),
            Self::InvalidSchema(msg) => write!(f, "invalid generation store schema: {msg}"),
        }
    }
}

impl std::error::Error for GenerationStoreError {}

/// Validate that `raw` is strictly 64 lowercase hexadecimal ASCII characters.
pub fn validate_sha256_hex(raw: &str) -> Result<(), GenerationStoreError> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(GenerationStoreError::InvalidSha256(raw.to_string()));
    }
    Ok(())
}

/// Validate that `raw` is a non-empty printable ASCII identifier (1..=128 bytes) free of path
/// separators, `..`, whitespace, or control bytes.
pub fn validate_bundle_build_id(raw: &str) -> Result<(), GenerationStoreError> {
    if raw.is_empty()
        || raw.len() > 128
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'/' && b != b'\\')
    {
        return Err(GenerationStoreError::InvalidBundleBuildId(raw.to_string()));
    }
    Ok(())
}

/// Validate a canonical 36-byte uppercase ASCII UUID (`8-4-4-4-12` uppercase hex digits with
/// hyphens), matching Swift `XCLoomPatchChainMeta.isValidCanonicalUUID` byte-for-byte.
pub fn validate_canonical_uuid(raw: &str) -> Result<(), GenerationStoreError> {
    let bytes = raw.as_bytes();
    if bytes.len() != 36 {
        return Err(GenerationStoreError::InvalidCodeUuid(raw.to_string()));
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let expect_dash = matches!(idx, 8 | 13 | 18 | 23);
        if expect_dash {
            if b != b'-' {
                return Err(GenerationStoreError::InvalidCodeUuid(raw.to_string()));
            }
        } else if !matches!(b, b'0'..=b'9' | b'A'..=b'F') {
            return Err(GenerationStoreError::InvalidCodeUuid(raw.to_string()));
        }
    }
    Ok(())
}

/// Explicit stage of the 3-rung cold-launch rollback ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackStage {
    /// Normal operation (no rollback active on `current_gen`).
    None,
    /// Rung 1: hot `patch_shas` were truncated off `current_gen` after hitting the crash limit.
    PatchesTruncated,
    /// Rung 2: `current_gen` rolled back to the verified `last_healthy_gen`.
    RolledBackToPreviousGen,
    /// Rung 3: unconditional rollback to bundle Gen-0 (`current_gen == 0`, `last_healthy_gen == 0`).
    RolledBackToGen0,
}

/// Per-patch chain link metadata carried alongside `patch_shas` for ordered hot-patch replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationPatchLink {
    /// Monotonic hot-patch link generation (`>= 1`).
    #[serde(rename = "gen")]
    pub patch_gen: u64,
    /// Parent hot-patch link generation (`0` for the first link in a chain).
    pub parent_gen: u64,
    /// Lowercase hex SHA-256 of the patch object in `objects/<sha256>`.
    pub sha256: String,
}

/// Immutable append-only generation manifest stored at `generations/<gen_id>/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationManifest {
    pub schema_version: u32,
    pub gen_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_gen_id: Option<u64>,
    pub bundle_build_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_object_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_object_sha: Option<String>,
    #[serde(default)]
    pub patch_shas: Vec<String>,
    /// Optional ordered chain-link coordinates (`gen`, `parent_gen`, `sha256`) matching `patch_shas`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patch_links: Vec<GenerationPatchLink>,
}

impl GenerationManifest {
    /// Returns `true` if this generation carries a C-3 code or C-1 resource overlay beyond Gen-0.
    pub fn has_base_overlay(&self) -> bool {
        self.code_object_sha.is_some() || self.resource_object_sha.is_some()
    }

    /// Return the exact set of `objects/<sha256>` digests referenced by this manifest.
    pub fn referenced_object_shas(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let Some(sha) = &self.code_object_sha {
            out.insert(sha.clone());
        }
        if let Some(sha) = &self.resource_object_sha {
            out.insert(sha.clone());
        }
        for sha in &self.patch_shas {
            out.insert(sha.clone());
        }
        out
    }

    /// Effective ordered patch links (synthesizing `1..=n` when `patch_links` is omitted).
    pub fn effective_patch_links(&self) -> Vec<GenerationPatchLink> {
        if !self.patch_links.is_empty() {
            return self.patch_links.clone();
        }
        self.patch_shas
            .iter()
            .enumerate()
            .map(|(idx, sha)| GenerationPatchLink {
                patch_gen: (idx as u64).saturating_add(1),
                parent_gen: idx as u64,
                sha256: sha.clone(),
            })
            .collect()
    }

    /// Validate schema version, IDs, digests, and patch link monotonicity.
    pub fn validate(&self) -> Result<(), GenerationStoreError> {
        if self.schema_version != GENERATION_STORE_SCHEMA_VERSION {
            return Err(GenerationStoreError::InvalidSchema(format!(
                "unsupported manifest schema_version {}",
                self.schema_version
            )));
        }
        if self.gen_id == GEN_ZERO {
            return Err(GenerationStoreError::InvalidSchema(
                "manifest gen_id must be >= 1 (Gen-0 is implicit)".to_string(),
            ));
        }
        if let Some(parent) = self.parent_gen_id
            && parent >= self.gen_id
        {
            return Err(GenerationStoreError::InvalidSchema(format!(
                "parent_gen_id {parent} must be < gen_id {}",
                self.gen_id
            )));
        }
        validate_bundle_build_id(&self.bundle_build_id)?;
        if let Some(sha) = &self.code_object_sha {
            validate_sha256_hex(sha)?;
        }
        if let Some(uuid) = &self.code_uuid {
            validate_canonical_uuid(uuid)?;
        }
        if let Some(sha) = &self.resource_object_sha {
            validate_sha256_hex(sha)?;
        }
        if self.patch_shas.len() > MAX_PATCH_SHAS_PER_GENERATION {
            return Err(GenerationStoreError::InvalidSchema(format!(
                "patch_shas count {} exceeds cap {MAX_PATCH_SHAS_PER_GENERATION}",
                self.patch_shas.len()
            )));
        }
        for sha in &self.patch_shas {
            validate_sha256_hex(sha)?;
        }
        if !self.patch_links.is_empty() {
            if self.patch_links.len() != self.patch_shas.len() {
                return Err(GenerationStoreError::InvalidSchema(format!(
                    "patch_links length {} does not match patch_shas length {}",
                    self.patch_links.len(),
                    self.patch_shas.len()
                )));
            }
            let mut expected_parent = 0u64;
            for (link, sha) in self.patch_links.iter().zip(&self.patch_shas) {
                validate_sha256_hex(&link.sha256)?;
                if &link.sha256 != sha {
                    return Err(GenerationStoreError::InvalidSchema(format!(
                        "patch_link gen {} sha '{}' does not match patch_shas entry '{sha}'",
                        link.patch_gen, link.sha256
                    )));
                }
                if link.patch_gen <= expected_parent || link.parent_gen != expected_parent {
                    return Err(GenerationStoreError::InvalidSchema(format!(
                        "patch_link gen {} parent_gen {} breaks strict chain (expected parent {expected_parent})",
                        link.patch_gen, link.parent_gen
                    )));
                }
                expected_parent = link.patch_gen;
            }
        }
        Ok(())
    }
}

/// Atomically persisted store head at `HEAD.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeadState {
    pub schema_version: u32,
    pub bundle_build_id: String,
    pub current_gen: u64,
    pub last_healthy_gen: u64,
    pub launch_crash_count: u32,
    pub rollback_stage: RollbackStage,
    pub max_crashes_before_rollback: u32,
    /// `true` while a cold launch of `current_gen > 0` has begun and not yet called `mark_healthy`.
    pub boot_in_progress: bool,
    /// Monotonic allocator watermark for the next immutable generation directory ID (`>= 1`).
    pub next_gen_id: u64,
}

#[derive(Deserialize)]
struct RawHeadState {
    schema_version: u32,
    bundle_build_id: String,
    current_gen: u64,
    last_healthy_gen: u64,
    launch_crash_count: u32,
    rollback_stage: RollbackStage,
    max_crashes_before_rollback: u32,
    #[serde(default)]
    boot_in_progress: bool,
    #[serde(default)]
    next_gen_id: Option<u64>,
}

impl<'de> Deserialize<'de> for HeadState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawHeadState::deserialize(deserializer)?;
        let next_gen_id = raw.next_gen_id.unwrap_or_else(|| {
            raw.current_gen
                .max(raw.last_healthy_gen)
                .saturating_add(1)
                .max(1)
        });
        Ok(Self {
            schema_version: raw.schema_version,
            bundle_build_id: raw.bundle_build_id,
            current_gen: raw.current_gen,
            last_healthy_gen: raw.last_healthy_gen,
            launch_crash_count: raw.launch_crash_count,
            rollback_stage: raw.rollback_stage,
            max_crashes_before_rollback: raw.max_crashes_before_rollback,
            boot_in_progress: raw.boot_in_progress,
            next_gen_id,
        })
    }
}

impl HeadState {
    /// Construct a fresh Gen-0 head for `bundle_build_id`.
    pub fn new_gen0(
        bundle_build_id: impl Into<String>,
        max_crashes_before_rollback: u32,
        next_gen_id: u64,
    ) -> Self {
        Self {
            schema_version: GENERATION_STORE_SCHEMA_VERSION,
            bundle_build_id: bundle_build_id.into(),
            current_gen: GEN_ZERO,
            last_healthy_gen: GEN_ZERO,
            launch_crash_count: 0,
            rollback_stage: RollbackStage::None,
            max_crashes_before_rollback: max_crashes_before_rollback.max(1),
            boot_in_progress: false,
            next_gen_id: next_gen_id.max(1),
        }
    }

    /// Validate schema version, `bundle_build_id`, threshold, and `next_gen_id` bounds.
    pub fn validate(&self) -> Result<(), GenerationStoreError> {
        if self.schema_version != GENERATION_STORE_SCHEMA_VERSION {
            return Err(GenerationStoreError::InvalidSchema(format!(
                "unsupported HEAD.json schema_version {}",
                self.schema_version
            )));
        }
        validate_bundle_build_id(&self.bundle_build_id)?;
        if self.max_crashes_before_rollback == 0 {
            return Err(GenerationStoreError::InvalidSchema(
                "max_crashes_before_rollback must be >= 1".to_string(),
            ));
        }
        if self.next_gen_id == 0
            || self.next_gen_id <= self.current_gen
            || self.next_gen_id <= self.last_healthy_gen
        {
            return Err(GenerationStoreError::InvalidSchema(format!(
                "next_gen_id {} must exceed current_gen {} and last_healthy_gen {}",
                self.next_gen_id, self.current_gen, self.last_healthy_gen
            )));
        }
        Ok(())
    }

    /// Next strictly monotonic generation ID above `self` and `min_next`.
    pub fn allocated_next_gen(&self, min_next: u64) -> u64 {
        self.next_gen_id
            .max(min_next)
            .max(self.current_gen.saturating_add(1))
            .max(self.last_healthy_gen.saturating_add(1))
            .max(1)
    }
}

/// Three-state load result for `HEAD.json` (distinguishes absent vs corrupt vs loaded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum HeadLoadState {
    Missing,
    Corrupt(String),
    Loaded(HeadState),
}

/// Pure inputs to [`crate::generation_store::plan_cold_launch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdLaunchInput {
    pub head: HeadLoadState,
    pub bundle_build_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_gen_manifest: Option<GenerationManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_healthy_manifest: Option<GenerationManifest>,
    pub min_next_gen_id: u64,
    pub default_max_crashes: u32,
}

/// Pure outcome of [`crate::generation_store::plan_cold_launch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ColdLaunchOutcome {
    /// Clean boot of implicit Gen-0 bundle baseline.
    BootGen0,
    /// `bundle_build_id` changed (fresh IPA reinstall); head reset to Gen-0 and stale data GC'd.
    BundleBuildIdReset { previous_bundle_build_id: String },
    /// Normal cold launch of verified `gen_id` (`observed_crash_count < threshold`).
    BootGeneration {
        gen_id: u64,
        observed_crash_count: u32,
    },
    /// Rung 1: truncated hot patches off `previous_gen` (`new_manifest` is `Some` when a code/res
    /// base overlay survives, or `None` when dropping a patch-only generation to Gen-0).
    TruncatedPatches {
        previous_gen: u64,
        target_gen: u64,
        observed_crash_count: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_manifest: Option<GenerationManifest>,
    },
    /// Rung 2: rolled back from `previous_gen` to verified `last_healthy_gen` (`target_gen`).
    RolledBackToPreviousGen {
        previous_gen: u64,
        target_gen: u64,
        observed_crash_count: u32,
        corrupt_current: bool,
    },
    /// Rung 3: unconditional rollback to Gen-0 safe baseline.
    RolledBackToGen0 {
        previous_gen: u64,
        observed_crash_count: u32,
        corrupt_state: bool,
    },
}

/// Complete pure decision returned by [`crate::generation_store::plan_cold_launch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdLaunchDecision {
    pub next_head: HeadState,
    pub outcome: ColdLaunchOutcome,
    pub needs_gc: bool,
}

/// Pure inputs to [`crate::generation_store::plan_replay_truncate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayTruncateInput {
    pub head: HeadState,
    pub bundle_build_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_manifest: Option<GenerationManifest>,
    pub through_patch_gen: u64,
    pub min_next_gen_id: u64,
}

/// Pure outcome of [`crate::generation_store::plan_replay_truncate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReplayTruncateOutcome {
    /// Truncated all patches on a patch-only generation, dropping cleanly to Gen-0.
    DroppedToGen0 { previous_gen: u64 },
    /// Created a new immutable generation preserving surviving base overlay and/or prefix patches.
    TruncatedToGeneration {
        previous_gen: u64,
        target_gen: u64,
        new_manifest: GenerationManifest,
    },
}

/// Pure decision returned by [`crate::generation_store::plan_replay_truncate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayTruncateDecision {
    pub next_head: HeadState,
    pub outcome: ReplayTruncateOutcome,
    pub needs_gc: bool,
}

/// Quota bounds for [`crate::generation_store::plan_gc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcQuota {
    pub max_retained_generations: usize,
    pub max_store_bytes: u64,
}

impl Default for GcQuota {
    fn default() -> Self {
        Self {
            max_retained_generations: DEFAULT_MAX_RETAINED_GENERATIONS,
            max_store_bytes: DEFAULT_MAX_STORE_BYTES,
        }
    }
}

/// Inventory entry for one generation directory on disk during GC planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestInventoryEntry {
    pub gen_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<GenerationManifest>,
}

/// Pure inventory snapshot supplied to [`crate::generation_store::plan_gc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreInventory {
    pub generations: Vec<ManifestInventoryEntry>,
    pub objects: BTreeMap<String, u64>,
}

/// Deterministic GC eviction plan computed by [`crate::generation_store::plan_gc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcPlan {
    pub kept_generations: BTreeSet<u64>,
    pub evict_generations: Vec<u64>,
    pub kept_objects: BTreeSet<String>,
    pub evict_objects: Vec<String>,
}
