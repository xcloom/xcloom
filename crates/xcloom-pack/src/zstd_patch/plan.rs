//! Pure zero-I/O decision logic and wire contract for `zstd -9 --patch-from` binary delta
//! transfers.
//!
//! All policy checks, window-log sizing, savings thresholds, and manifest validation live here
//! without touching the filesystem so callers and tests can evaluate transfer plans
//! deterministically.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::generation_store::validate_sha256_hex;

/// Wire schema version for [`DeltaPatchManifest`].
pub const DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// Default zstd compression level (`zstd -9 --patch-from`), chosen from the C-3 probe matrix.
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 9;

/// Minimum accepted zstd compression level for host delta encoding.
pub(crate) const MIN_COMPRESSION_LEVEL: i32 = 1;

/// Maximum accepted zstd compression level for host delta encoding.
pub(crate) const MAX_COMPRESSION_LEVEL: i32 = 22;

/// Minimum zstd window log (`2^10 = 1 KiB`, matching `ZSTD_WINDOWLOG_ABSOLUTEMIN`).
pub(crate) const MIN_WINDOW_LOG: u32 = 10;

/// Default zstd window log (`2^28 = 256 MiB`) covering binaries up to `256 MiB`.
pub const DEFAULT_WINDOW_LOG: u32 = 28;

/// Hard upper bound on zstd window log (`2^28 = 256 MiB`) to prevent OOM window bombs.
pub(crate) const MAX_WINDOW_LOG: u32 = 28;

/// Maximum single base or target binary size eligible for delta transfer (`256 MiB`).
///
/// Any base or target strictly larger than this cap falls back automatically to whole-file
/// transfer.
pub const MAX_DELTA_INPUT_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum serialized byte size accepted for a JSON [`DeltaPatchManifest`] (`16 KiB`).
pub(crate) const MAX_MANIFEST_JSON_BYTES: usize = 16 * 1024;

/// Basis-point denominator (`10_000` bps = `100.00%`) used for exact integer savings thresholds.
pub(crate) const BASIS_POINTS_DENOM: u32 = 10_000;

/// Pure validation errors for delta configuration and [`DeltaPatchManifest`] wire payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaPlanError {
    /// Unsupported manifest `schema_version`.
    InvalidSchemaVersion(u32),
    /// A SHA-256 digest field was not 64 lowercase hexadecimal ASCII characters.
    InvalidSha256 { field: &'static str, value: String },
    /// Encode compression level fell outside `1..=22`.
    InvalidCompressionLevel(i32),
    /// Window log fell outside `10..=28`.
    InvalidWindowLog(u32),
    /// Declared base, target, or patch size exceeded [`MAX_DELTA_INPUT_BYTES`].
    InputExceedsMaxBytes {
        field: &'static str,
        size_bytes: u64,
        limit_bytes: u64,
    },
    /// `max_input_bytes` was zero or exceeded [`MAX_DELTA_INPUT_BYTES`].
    InvalidMaxInputBytes(u64),
    /// `min_savings_bps` exceeded `10_000` (`100.00%`).
    InvalidMinSavingsBps(u32),
    /// Patch payload size was zero (a valid zstd frame is always non-empty).
    EmptyPatchPayload,
    /// Serialized manifest JSON exceeded the `16 KiB` cap.
    ManifestJsonTooLarge {
        size_bytes: usize,
        limit_bytes: usize,
    },
    /// Manifest JSON could not be parsed.
    InvalidManifestJson(String),
}

impl fmt::Display for DeltaPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSchemaVersion(v) => write!(
                f,
                "unsupported delta patch manifest schema_version {v} (expected {DELTA_PATCH_SCHEMA_VERSION})"
            ),
            Self::InvalidSha256 { field, value } => {
                write!(f, "invalid lowercase 64-hex sha256 in {field}: '{value}'")
            }
            Self::InvalidCompressionLevel(level) => write!(
                f,
                "compression_level {level} out of bounds ({MIN_COMPRESSION_LEVEL}..={MAX_COMPRESSION_LEVEL})"
            ),
            Self::InvalidWindowLog(wlog) => write!(
                f,
                "window_log {wlog} out of bounds ({MIN_WINDOW_LOG}..={MAX_WINDOW_LOG})"
            ),
            Self::InputExceedsMaxBytes {
                field,
                size_bytes,
                limit_bytes,
            } => write!(
                f,
                "{field} ({size_bytes} bytes) exceeds maximum delta cap ({limit_bytes} bytes)"
            ),
            Self::InvalidMaxInputBytes(bytes) => write!(
                f,
                "max_input_bytes ({bytes}) must be in 1..={MAX_DELTA_INPUT_BYTES}"
            ),
            Self::InvalidMinSavingsBps(bps) => write!(
                f,
                "min_savings_bps ({bps}) exceeds maximum {BASIS_POINTS_DENOM}"
            ),
            Self::EmptyPatchPayload => {
                write!(f, "patch_size_bytes must be >= 1 for a valid zstd frame")
            }
            Self::ManifestJsonTooLarge {
                size_bytes,
                limit_bytes,
            } => write!(
                f,
                "delta manifest JSON ({size_bytes} bytes) exceeds cap ({limit_bytes} bytes)"
            ),
            Self::InvalidManifestJson(msg) => write!(f, "invalid delta manifest JSON: {msg}"),
        }
    }
}

impl std::error::Error for DeltaPlanError {}

/// Validated host codec and transfer-threshold configuration for opt-in delta delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaConfig {
    /// Zstd compression level (`1..=22`; default `9`).
    pub compression_level: i32,
    /// Maximum zstd window log (`10..=28`; default `28` = `256 MiB`).
    pub window_log: u32,
    /// Maximum base or target byte size eligible for delta transfer (`1..=256 MiB`).
    pub max_input_bytes: u64,
    /// Minimum required byte savings in basis points (`0..=10_000`).
    ///
    /// `0` accepts any patch strictly smaller than the target file (`patch_bytes < target_bytes`);
    /// `1_000` requires at least `10.00%` savings (`patch_bytes <= 90%` of `target_bytes`).
    #[serde(default)]
    pub min_savings_bps: u32,
}

impl Default for DeltaConfig {
    fn default() -> Self {
        Self {
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            window_log: DEFAULT_WINDOW_LOG,
            max_input_bytes: MAX_DELTA_INPUT_BYTES,
            min_savings_bps: 0,
        }
    }
}

impl DeltaConfig {
    /// Validate that all host encode parameters and safety caps lie within hard bounds.
    pub fn validate(&self) -> Result<(), DeltaPlanError> {
        if !(MIN_COMPRESSION_LEVEL..=MAX_COMPRESSION_LEVEL).contains(&self.compression_level) {
            return Err(DeltaPlanError::InvalidCompressionLevel(
                self.compression_level,
            ));
        }
        if !(MIN_WINDOW_LOG..=MAX_WINDOW_LOG).contains(&self.window_log) {
            return Err(DeltaPlanError::InvalidWindowLog(self.window_log));
        }
        if self.max_input_bytes == 0 || self.max_input_bytes > MAX_DELTA_INPUT_BYTES {
            return Err(DeltaPlanError::InvalidMaxInputBytes(self.max_input_bytes));
        }
        if self.min_savings_bps > BASIS_POINTS_DENOM {
            return Err(DeltaPlanError::InvalidMinSavingsBps(self.min_savings_bps));
        }
        Ok(())
    }
}

/// Top-level delivery policy controlling whether `zstd --patch-from` deltas are attempted.
///
/// Defaults to [`Self::Disabled`] (opt-in only until `C-4` delivery wiring and device-side
/// Jetsam/5G soak verification complete).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DeltaDeliveryPolicy {
    /// Delta delivery disabled; always transfer the whole file.
    #[default]
    Disabled,
    /// Delta delivery enabled with the supplied validated configuration.
    Enabled(DeltaConfig),
}

/// Pure content identity and size for a base or target artifact file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactFileMeta {
    pub sha256: String,
    pub size_bytes: u64,
}

/// Pure metadata for a candidate compressed patch payload evaluated by [`plan_delta_transfer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidatePatchMeta {
    pub patch_sha256: String,
    pub patch_size_bytes: u64,
    pub window_log: u32,
    pub compression_level: i32,
}

/// Canonical wire manifest accompanying a `zstd --patch-from` delta payload.
///
/// `compression_level` is carried as informational encode provenance and is intentionally ignored
/// during decode validation because zstd decompression depends only on `window_log`, byte bounds,
/// and SHA-256 digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaPatchManifest {
    pub schema_version: u32,
    pub base_sha256: String,
    pub target_sha256: String,
    pub patch_sha256: String,
    pub base_size_bytes: u64,
    pub target_size_bytes: u64,
    pub patch_size_bytes: u64,
    pub window_log: u32,
    #[serde(default)]
    pub compression_level: i32,
}

impl DeltaPatchManifest {
    /// Validate decode-relevant wire invariants (schema version, lowercase 64-hex SHA-256 digests,
    /// `<= 256 MiB` size bounds, non-empty patch size, and `window_log` in `10..=28`) before
    /// allocating buffers or opening files.
    pub fn validate(&self) -> Result<(), DeltaPlanError> {
        if self.schema_version != DELTA_PATCH_SCHEMA_VERSION {
            return Err(DeltaPlanError::InvalidSchemaVersion(self.schema_version));
        }
        validate_sha256_field("base_sha256", &self.base_sha256)?;
        validate_sha256_field("target_sha256", &self.target_sha256)?;
        validate_sha256_field("patch_sha256", &self.patch_sha256)?;
        if self.base_size_bytes > MAX_DELTA_INPUT_BYTES {
            return Err(DeltaPlanError::InputExceedsMaxBytes {
                field: "base_size_bytes",
                size_bytes: self.base_size_bytes,
                limit_bytes: MAX_DELTA_INPUT_BYTES,
            });
        }
        if self.target_size_bytes > MAX_DELTA_INPUT_BYTES {
            return Err(DeltaPlanError::InputExceedsMaxBytes {
                field: "target_size_bytes",
                size_bytes: self.target_size_bytes,
                limit_bytes: MAX_DELTA_INPUT_BYTES,
            });
        }
        if self.patch_size_bytes == 0 {
            return Err(DeltaPlanError::EmptyPatchPayload);
        }
        if self.patch_size_bytes > MAX_DELTA_INPUT_BYTES {
            return Err(DeltaPlanError::InputExceedsMaxBytes {
                field: "patch_size_bytes",
                size_bytes: self.patch_size_bytes,
                limit_bytes: MAX_DELTA_INPUT_BYTES,
            });
        }
        if !(MIN_WINDOW_LOG..=MAX_WINDOW_LOG).contains(&self.window_log) {
            return Err(DeltaPlanError::InvalidWindowLog(self.window_log));
        }
        Ok(())
    }

    /// Parse and validate a manifest from bounded UTF-8 JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, DeltaPlanError> {
        if bytes.len() > MAX_MANIFEST_JSON_BYTES {
            return Err(DeltaPlanError::ManifestJsonTooLarge {
                size_bytes: bytes.len(),
                limit_bytes: MAX_MANIFEST_JSON_BYTES,
            });
        }
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|err| DeltaPlanError::InvalidManifestJson(err.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate and serialize this manifest to compact JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, DeltaPlanError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)
            .map_err(|err| DeltaPlanError::InvalidManifestJson(err.to_string()))?;
        if bytes.len() > MAX_MANIFEST_JSON_BYTES {
            return Err(DeltaPlanError::ManifestJsonTooLarge {
                size_bytes: bytes.len(),
                limit_bytes: MAX_MANIFEST_JSON_BYTES,
            });
        }
        Ok(bytes)
    }
}

/// Discriminated reason why [`plan_delta_transfer`] selected whole-file delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WholeFileFallbackReason {
    /// Policy is [`DeltaDeliveryPolicy::Disabled`].
    PolicyDisabled,
    /// No matching base artifact is available on the receiver.
    MissingBase,
    /// Base binary exceeds the configured / `256 MiB` delta input cap.
    BaseTooLarge,
    /// Target binary exceeds the configured / `256 MiB` delta input cap.
    TargetTooLarge,
    /// Base and target have identical size and SHA-256 (no binary delta needed).
    IdenticalToBase,
    /// Patch payload is not strictly smaller than target (or falls short of `min_savings_bps`).
    PatchNotSmaller,
    /// Config, input metadata, or candidate patch metadata is invalid or unsupported.
    CorruptOrUnsupported,
}

/// Total transfer decision returned by [`plan_delta_transfer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeltaTransferPlan {
    /// Fall back cleanly to whole-file delivery with an explicit reason.
    WholeFile { reason: WholeFileFallbackReason },
    /// Deliver the validated compressed delta patch described by `manifest`.
    DeltaPatch { manifest: DeltaPatchManifest },
}

/// Compute the smallest zstd `window_log` in `[MIN_WINDOW_LOG, clamped_max]` whose window size
/// (`1 << wlog`) covers `base_size_bytes + target_size_bytes`.
pub(crate) fn effective_window_log(
    base_size_bytes: u64,
    target_size_bytes: u64,
    max_window_log: u32,
) -> u32 {
    let upper = max_window_log.clamp(MIN_WINDOW_LOG, MAX_WINDOW_LOG);
    let combined = base_size_bytes.saturating_add(target_size_bytes);
    let needed = if combined <= 1 {
        MIN_WINDOW_LOG
    } else {
        64 - (combined - 1).leading_zeros()
    };
    needed.clamp(MIN_WINDOW_LOG, upper)
}

/// Return `true` iff `patch_bytes` is non-zero, strictly smaller than `target_bytes`, and
/// achieves at least `min_savings_bps` basis points of byte savings relative to `target_bytes`.
pub(crate) fn patch_meets_savings_threshold(
    patch_bytes: u64,
    target_bytes: u64,
    min_savings_bps: u32,
) -> bool {
    if patch_bytes == 0 || patch_bytes >= target_bytes || min_savings_bps >= BASIS_POINTS_DENOM {
        return false;
    }
    if min_savings_bps == 0 {
        return true;
    }
    let saved = target_bytes - patch_bytes;
    u128::from(saved) * u128::from(BASIS_POINTS_DENOM)
        >= u128::from(target_bytes) * u128::from(min_savings_bps)
}

/// Return the largest non-zero `patch_bytes` that still satisfies
/// [`patch_meets_savings_threshold`], or `0` if no non-empty patch can satisfy it.
pub(crate) fn max_acceptable_patch_bytes(target_bytes: u64, min_savings_bps: u32) -> u64 {
    if target_bytes <= 1 || min_savings_bps >= BASIS_POINTS_DENOM {
        return 0;
    }
    if min_savings_bps == 0 {
        return target_bytes - 1;
    }
    let keep_bps = u128::from(BASIS_POINTS_DENOM - min_savings_bps);
    let bound = (u128::from(target_bytes) * keep_bps / u128::from(BASIS_POINTS_DENOM)) as u64;
    bound.min(target_bytes - 1)
}

/// Pure pre-encoding eligibility check shared by [`plan_delta_transfer`] and the encoder.
///
/// Rejects disabled policy, invalid configs, missing base, invalid SHA-256 digests, inputs
/// exceeding `max_input_bytes`, and identical base/target artifacts before any compression work
/// starts.
pub(crate) fn check_delta_eligibility<'a>(
    policy: &'a DeltaDeliveryPolicy,
    base_meta: Option<&'a ArtifactFileMeta>,
    target_meta: &ArtifactFileMeta,
) -> Result<(&'a DeltaConfig, &'a ArtifactFileMeta), WholeFileFallbackReason> {
    let config = match policy {
        DeltaDeliveryPolicy::Disabled => return Err(WholeFileFallbackReason::PolicyDisabled),
        DeltaDeliveryPolicy::Enabled(cfg) => cfg,
    };
    if config.validate().is_err() {
        return Err(WholeFileFallbackReason::CorruptOrUnsupported);
    }
    let Some(base) = base_meta else {
        return Err(WholeFileFallbackReason::MissingBase);
    };
    if validate_sha256_hex(&base.sha256).is_err()
        || validate_sha256_hex(&target_meta.sha256).is_err()
    {
        return Err(WholeFileFallbackReason::CorruptOrUnsupported);
    }
    if base.size_bytes > config.max_input_bytes {
        return Err(WholeFileFallbackReason::BaseTooLarge);
    }
    if target_meta.size_bytes > config.max_input_bytes {
        return Err(WholeFileFallbackReason::TargetTooLarge);
    }
    if base.sha256 == target_meta.sha256 {
        if base.size_bytes == target_meta.size_bytes {
            return Err(WholeFileFallbackReason::IdenticalToBase);
        }
        return Err(WholeFileFallbackReason::CorruptOrUnsupported);
    }
    Ok((config, base))
}

/// Pure total decision table selecting either a validated [`DeltaPatchManifest`] or an explicit
/// whole-file fallback reason.
pub fn plan_delta_transfer(
    policy: &DeltaDeliveryPolicy,
    base_meta: Option<&ArtifactFileMeta>,
    target_meta: &ArtifactFileMeta,
    candidate_patch: Option<&CandidatePatchMeta>,
) -> DeltaTransferPlan {
    let (config, base) = match check_delta_eligibility(policy, base_meta, target_meta) {
        Ok(pair) => pair,
        Err(reason) => return DeltaTransferPlan::WholeFile { reason },
    };
    let Some(candidate) = candidate_patch else {
        return DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::CorruptOrUnsupported,
        };
    };
    let manifest = DeltaPatchManifest {
        schema_version: DELTA_PATCH_SCHEMA_VERSION,
        base_sha256: base.sha256.clone(),
        target_sha256: target_meta.sha256.clone(),
        patch_sha256: candidate.patch_sha256.clone(),
        base_size_bytes: base.size_bytes,
        target_size_bytes: target_meta.size_bytes,
        patch_size_bytes: candidate.patch_size_bytes,
        window_log: candidate.window_log,
        compression_level: candidate.compression_level,
    };
    if manifest.validate().is_err() || manifest.window_log > config.window_log {
        return DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::CorruptOrUnsupported,
        };
    }
    if !patch_meets_savings_threshold(
        manifest.patch_size_bytes,
        manifest.target_size_bytes,
        config.min_savings_bps,
    ) {
        return DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::PatchNotSmaller,
        };
    }
    DeltaTransferPlan::DeltaPatch { manifest }
}

fn validate_sha256_field(field: &'static str, value: &str) -> Result<(), DeltaPlanError> {
    validate_sha256_hex(value).map_err(|_| DeltaPlanError::InvalidSha256 {
        field,
        value: value.to_string(),
    })
}
