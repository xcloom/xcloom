//! Single-shot `zstd -9 --patch-from` host encoder and preallocated `mmap` reconstruction decoder.
//!
//! Encoder reads `target_path` sequentially into a bounded `Vec<u8>` (eliminating SHA-256/codec
//! TOCTOU), maps immutable `base_path` read-only via `memmap2::Mmap` when non-empty, and runs
//! single-shot `ZSTD_compress2` with `ZSTD_CCtx_refPrefix` and long-distance matching into a
//! buffer capped at the maximum acceptable patch size.
//!
//! Decoder reads `patch_path` sequentially into a bounded `Vec<u8>`, validates the single-frame
//! zstd header (`magic`, non-skippable, exact frame length, declared content size, and RFC 8878
//! `windowSize <= 1 << window_log`), maps immutable `base_path` read-only via `memmap2::Mmap`
//! (`ZSTD_DCtx_refPrefix`), preallocates backing disk blocks on a private `O_EXCL` temporary file
//! (so `ENOSPC` fails synchronously rather than raising `SIGBUS`), and runs single-shot
//! `ZSTD_decompressDCtx` directly into `memmap2::MmapMut`. After verifying exact byte length and
//! SHA-256, commits sync the temp file, restore target POSIX permissions (preserving an existing
//! destination's mode or copying `base_path`'s mode), and atomically rename into place (without
//! parent-directory `fsync`).

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use memmap2::{Mmap, MmapMut, MmapOptions};
use sha2::{Digest, Sha256};
use tempfile::{Builder as TempFileBuilder, NamedTempFile};
#[cfg(target_vendor = "apple")]
use xcloom_core::fs_safe::apfs_clone_or_copy;
use xcloom_core::fs_safe::{
    open_bounded_regular_file, reject_symlink_components, sync_to_disk, BoundedReadError,
};
use zstd::zstd_safe::{
    compress_bound, find_frame_compressed_size, get_error_name, get_frame_content_size, zstd_sys,
    CCtx, CParameter, DCtx,
};

use super::plan::{
    check_delta_eligibility, effective_window_log, max_acceptable_patch_bytes, plan_delta_transfer,
    ArtifactFileMeta, CandidatePatchMeta, DeltaConfig, DeltaDeliveryPolicy, DeltaPatchManifest,
    DeltaPlanError, DeltaTransferPlan, WholeFileFallbackReason, MAX_DELTA_INPUT_BYTES,
    MIN_WINDOW_LOG,
};

/// Standard zstd compressed frame magic (`0xFD2FB528` little-endian).
const ZSTD_MAGIC_NUMBER: u32 = 0xFD2F_B528;

/// Zstd skippable frame magic range (`0x184D2A50..=0x184D2A5F`).
const ZSTD_MAGIC_SKIPPABLE_START: u32 = 0x184D_2A50;
const ZSTD_MAGIC_SKIPPABLE_MASK: u32 = 0xFFFF_FFF0;

/// Libzstd encoded error value for `ZSTD_error_dstSize_tooSmall`.
const ZSTD_ERR_DST_SIZE_TOO_SMALL: usize =
    (zstd_sys::ZSTD_ErrorCode::ZSTD_error_dstSize_tooSmall as usize).wrapping_neg();

/// Prefix for exclusive temporary files staged alongside delta outputs.
const DELTA_TEMP_PREFIX: &str = ".xcloom-delta-";

/// Typed errors returned by [`encode_patch_file_with_policy`].
#[derive(Debug)]
pub enum DeltaEncodeError {
    /// Caller supplied an out-of-bounds [`DeltaConfig`].
    InvalidConfig(DeltaPlanError),
    /// A base, target, or output path was a symlink, directory, or non-regular file.
    UnsafePath { path: PathBuf, detail: String },
    /// Libzstd failed during parameter setup or compression.
    Codec(String),
    /// Underlying filesystem I/O error.
    Io { context: String, source: io::Error },
}

impl fmt::Display for DeltaEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(err) => write!(f, "invalid delta encode config: {err}"),
            Self::UnsafePath { path, detail } => {
                write!(f, "unsafe delta path '{}': {detail}", path.display())
            }
            Self::Codec(msg) => write!(f, "zstd delta encode error: {msg}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for DeltaEncodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidConfig(err) => Some(err),
            Self::Io { source, .. } => Some(source),
            Self::UnsafePath { .. } | Self::Codec(_) => None,
        }
    }
}

/// Typed errors returned by [`apply_patch_file`].
///
/// Call [`DeltaApplyError::should_fallback_to_whole_file`] to decide whether the delivery layer
/// should recover automatically by requesting the whole target file instead of surfacing a hard
/// local filesystem or security failure.
#[derive(Debug)]
pub enum DeltaApplyError {
    /// Wire manifest failed schema, SHA-256, window-log, or size-cap validation.
    InvalidManifest(DeltaPlanError),
    /// Local base file was missing, had the wrong size, or failed SHA-256 verification.
    BaseMismatch { detail: String },
    /// Patch file was missing, truncated, skippable, multi-frame, had trailing bytes, exceeded
    /// `manifest.window_log`, failed SHA-256 verification, or failed libzstd decoding.
    PatchCorrupt { detail: String },
    /// Decompressed output size did not match `manifest.target_size_bytes` (including frames
    /// attempting to expand past the declared size).
    DecompressedSizeMismatch { expected: u64, observed: u64 },
    /// Reconstructed output had the right length but failed `manifest.target_sha256` verification.
    TargetHashMismatch { expected: String, observed: String },
    /// A base, patch, or output path violated symlink or regular-file invariants.
    UnsafePath { path: PathBuf, detail: String },
    /// Local filesystem, preallocation, or `mmap` I/O error unrelated to patch or base integrity.
    Io { context: String, source: io::Error },
}

impl DeltaApplyError {
    /// Returns `true` when the caller should fall back cleanly to whole-file transfer.
    ///
    /// Local path-safety refusals (`UnsafePath`) and local OS I/O errors (`Io`) return `false` so
    /// host security violations and disk errors are never masked as corrupt patches. Exhaustive
    /// matching forces any future error variant to declare its fallback behavior explicitly.
    pub fn should_fallback_to_whole_file(&self) -> bool {
        match self {
            Self::InvalidManifest(_)
            | Self::BaseMismatch { .. }
            | Self::PatchCorrupt { .. }
            | Self::DecompressedSizeMismatch { .. }
            | Self::TargetHashMismatch { .. } => true,
            Self::UnsafePath { .. } | Self::Io { .. } => false,
        }
    }
}

impl fmt::Display for DeltaApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidManifest(err) => write!(f, "invalid delta patch manifest: {err}"),
            Self::BaseMismatch { detail } => write!(f, "delta base mismatch: {detail}"),
            Self::PatchCorrupt { detail } => write!(f, "corrupt delta patch: {detail}"),
            Self::DecompressedSizeMismatch { expected, observed } => write!(
                f,
                "decompressed delta output size mismatch (expected {expected} bytes, observed {observed} bytes)"
            ),
            Self::TargetHashMismatch { expected, observed } => write!(
                f,
                "reconstructed delta target SHA-256 mismatch (expected {expected}, observed {observed})"
            ),
            Self::UnsafePath { path, detail } => {
                write!(f, "unsafe delta path '{}': {detail}", path.display())
            }
            Self::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for DeltaApplyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidManifest(err) => Some(err),
            Self::Io { source, .. } => Some(source),
            Self::BaseMismatch { .. }
            | Self::PatchCorrupt { .. }
            | Self::DecompressedSizeMismatch { .. }
            | Self::TargetHashMismatch { .. }
            | Self::UnsafePath { .. } => None,
        }
    }
}

/// Verified reconstruction summary returned on [`apply_patch_file`] success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaApplyReport {
    pub base_size_bytes: u64,
    pub patch_size_bytes: u64,
    pub target_size_bytes: u64,
    pub target_sha256: String,
    pub window_log: u32,
}

/// Compute a lowercase 64-hex SHA-256 digest over `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Policy-gated entrypoint for host `zstd --patch-from` delta encoding.
///
/// Immediately returns [`DeltaTransferPlan::WholeFile`] with
/// [`WholeFileFallbackReason::PolicyDisabled`] when `policy` is disabled (default) or
/// [`WholeFileFallbackReason::MissingBase`] when no base file is supplied, without performing any
/// compression or filesystem writes.
///
/// # Base File Immutability Contract
///
/// When `base_path` is non-empty, it is memory-mapped read-only (`memmap2::Mmap`) for
/// `ZSTD_CCtx_refPrefix` lookups. Callers must ensure `base_path` remains unmodified and
/// untruncated for the duration of this call (for example, an immutable generation-store or
/// build-cache artifact).
pub fn encode_patch_file_with_policy(
    base_path: Option<&Path>,
    target_path: &Path,
    out_patch_path: &Path,
    policy: &DeltaDeliveryPolicy,
) -> Result<DeltaTransferPlan, DeltaEncodeError> {
    let config = match policy {
        DeltaDeliveryPolicy::Disabled => {
            return Ok(DeltaTransferPlan::WholeFile {
                reason: WholeFileFallbackReason::PolicyDisabled,
            });
        }
        DeltaDeliveryPolicy::Enabled(cfg) => cfg,
    };
    config.validate().map_err(DeltaEncodeError::InvalidConfig)?;
    let Some(base) = base_path else {
        return Ok(DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::MissingBase,
        });
    };
    encode_patch_file(base, target_path, out_patch_path, config)
}

/// Crate-internal host encoder invoked through [`encode_patch_file_with_policy`].
///
/// Automatically returns [`DeltaTransferPlan::WholeFile`] without creating `out_patch_path` or its
/// parent directories when `base_path` or `target_path` exceeds `config.max_input_bytes`
/// (`<= 256 MiB`), when base and target are byte-identical, or when the compressed patch does not
/// satisfy `config.min_savings_bps` (including whenever `patch_bytes >= target_bytes`).
pub(crate) fn encode_patch_file(
    base_path: &Path,
    target_path: &Path,
    out_patch_path: &Path,
    config: &DeltaConfig,
) -> Result<DeltaTransferPlan, DeltaEncodeError> {
    config.validate().map_err(DeltaEncodeError::InvalidConfig)?;

    validate_path_no_symlinks(base_path, "delta base")?;
    validate_path_no_symlinks(target_path, "delta target")?;
    validate_output_target_path(out_patch_path, "delta patch output")?;

    let (base_file, base_stat) = open_bounded_regular_file(base_path, None, None)
        .map_err(|err| map_encode_read_err(base_path, "delta base", err))?;
    let (target_file, target_stat) = open_bounded_regular_file(target_path, None, None)
        .map_err(|err| map_encode_read_err(target_path, "delta target", err))?;

    let base_len = base_stat.len();
    if base_len > config.max_input_bytes {
        return Ok(DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::BaseTooLarge,
        });
    }
    let target_len = target_stat.len();
    if target_len > config.max_input_bytes {
        return Ok(DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::TargetTooLarge,
        });
    }

    // Read target sequentially into an owned Vec so SHA-256 and zstd inspect identical bytes.
    let target_bytes =
        read_file_bounded(target_file, target_len, config.max_input_bytes).map_err(|err| {
            DeltaEncodeError::Io {
                context: format!("reading delta target '{}'", target_path.display()),
                source: err,
            }
        })?;
    if target_bytes.len() as u64 > config.max_input_bytes {
        return Ok(DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::TargetTooLarge,
        });
    }

    let base_mmap =
        map_base_readonly(&base_file, base_len, config.max_input_bytes).map_err(|source| {
            DeltaEncodeError::Io {
                context: format!("mapping delta base '{}'", base_path.display()),
                source,
            }
        })?;
    let base_slice = base_mmap.as_deref().unwrap_or(&[]);

    let base_meta = ArtifactFileMeta {
        sha256: sha256_hex(base_slice),
        size_bytes: base_slice.len() as u64,
    };
    let target_meta = ArtifactFileMeta {
        sha256: sha256_hex(&target_bytes),
        size_bytes: target_bytes.len() as u64,
    };
    let policy = DeltaDeliveryPolicy::Enabled(config.clone());
    if let Err(reason) = check_delta_eligibility(&policy, Some(&base_meta), &target_meta) {
        return Ok(DeltaTransferPlan::WholeFile { reason });
    }

    let max_patch_bytes =
        max_acceptable_patch_bytes(target_meta.size_bytes, config.min_savings_bps);
    if max_patch_bytes == 0 {
        return Ok(DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::PatchNotSmaller,
        });
    }

    let wlog = effective_window_log(
        base_meta.size_bytes,
        target_meta.size_bytes,
        config.window_log,
    );
    let Some(patch_bytes) = compress_prefix_single_shot(
        base_slice,
        &target_bytes,
        config,
        wlog,
        Some(max_patch_bytes),
    )?
    else {
        return Ok(DeltaTransferPlan::WholeFile {
            reason: WholeFileFallbackReason::PatchNotSmaller,
        });
    };

    let candidate = CandidatePatchMeta {
        patch_sha256: sha256_hex(&patch_bytes),
        patch_size_bytes: patch_bytes.len() as u64,
        window_log: wlog,
        compression_level: config.compression_level,
    };
    let plan = plan_delta_transfer(&policy, Some(&base_meta), &target_meta, Some(&candidate));
    if !matches!(plan, DeltaTransferPlan::DeltaPatch { .. }) {
        return Ok(plan);
    }

    // Only create output parent directories and stage temp files once delta compression wins.
    let parent = prepare_output_parent(out_patch_path, "delta patch parent directory")?;
    let mut tmp = TempFileBuilder::new()
        .prefix(DELTA_TEMP_PREFIX)
        .tempfile_in(&parent)
        .map_err(|source| DeltaEncodeError::Io {
            context: format!(
                "creating temp patch file next to '{}'",
                out_patch_path.display()
            ),
            source,
        })?;
    tmp.as_file_mut()
        .write_all(&patch_bytes)
        .map_err(|source| DeltaEncodeError::Io {
            context: format!("writing temp patch file '{}'", tmp.path().display()),
            source,
        })?;
    sync_to_disk(tmp.as_file()).map_err(|source| DeltaEncodeError::Io {
        context: format!("syncing temp patch file '{}'", tmp.path().display()),
        source,
    })?;
    validate_output_target_path(out_patch_path, "delta patch output")?;
    tmp.persist(out_patch_path)
        .map_err(|err| DeltaEncodeError::Io {
            context: format!(
                "atomically committing delta patch '{}'",
                out_patch_path.display()
            ),
            source: err.error,
        })?;

    Ok(plan)
}

/// Core single-shot `ZSTD_compress2` `--patch-from` compressor shared by [`encode_patch_file`] and
/// edge-case unit tests.
///
/// Returns `Ok(None)` when `max_output_bytes` is `Some(cap)` and libzstd reports
/// `ZSTD_error_dstSize_tooSmall` (or emitted bytes exceed `cap`).
pub(crate) fn compress_prefix_single_shot(
    base: &[u8],
    target: &[u8],
    config: &DeltaConfig,
    window_log: u32,
    max_output_bytes: Option<u64>,
) -> Result<Option<Vec<u8>>, DeltaEncodeError> {
    let mut cctx = CCtx::try_create().ok_or_else(|| {
        DeltaEncodeError::Codec("failed to allocate zstd compression context".to_string())
    })?;
    cctx.set_parameter(CParameter::CompressionLevel(config.compression_level))
        .map_err(map_encode_zstd_err)?;
    cctx.set_parameter(CParameter::EnableLongDistanceMatching(true))
        .map_err(map_encode_zstd_err)?;
    cctx.set_parameter(CParameter::WindowLog(window_log))
        .map_err(map_encode_zstd_err)?;
    cctx.set_parameter(CParameter::ContentSizeFlag(true))
        .map_err(map_encode_zstd_err)?;
    cctx.set_parameter(CParameter::ChecksumFlag(true))
        .map_err(map_encode_zstd_err)?;
    if !base.is_empty() {
        cctx.ref_prefix(base).map_err(map_encode_zstd_err)?;
    }

    let capacity = match max_output_bytes {
        Some(cap) => usize::try_from(cap).unwrap_or(usize::MAX),
        None => compress_bound(target.len()),
    };
    let mut dst = Vec::with_capacity(capacity);
    match cctx.compress2(&mut dst, target) {
        Ok(_) => {
            if max_output_bytes.is_some_and(|cap| dst.len() as u64 > cap) {
                return Ok(None);
            }
            Ok(Some(dst))
        }
        Err(code) if max_output_bytes.is_some() && code == ZSTD_ERR_DST_SIZE_TOO_SMALL => Ok(None),
        Err(code) => Err(map_encode_zstd_err(code)),
    }
}

/// Reconstruct `out_target_path` by applying `patch_path` against `base_path` under `manifest`.
///
/// Validates `manifest` before allocating or opening files, verifies base and patch regular-file
/// sizes and SHA-256 digests, checks the single-frame zstd header (`magic`, non-skippable,
/// compressed length, content size, and RFC 8878 `windowSize`), maps `base_path` read-only
/// (`ZSTD_DCtx_refPrefix`), preallocates disk blocks on a private `O_EXCL` temporary file so
/// `ENOSPC` fails synchronously, and runs single-shot `ZSTD_decompressDCtx` directly into
/// `memmap2::MmapMut`. Commits atomically to `out_target_path` (preserving existing regular-file
/// permissions or copying `base_path`'s permissions before rename; no parent-directory `fsync`)
/// only after verifying exact byte length and `manifest.target_sha256`.
///
/// # Base File Immutability Contract
///
/// When `base_path` is non-empty, it is memory-mapped read-only (`memmap2::Mmap`) for
/// `ZSTD_DCtx_refPrefix` lookups. Callers must ensure `base_path` remains unmodified and
/// untruncated for the duration of this call.
pub fn apply_patch_file(
    base_path: &Path,
    patch_path: &Path,
    manifest: &DeltaPatchManifest,
    out_target_path: &Path,
) -> Result<DeltaApplyReport, DeltaApplyError> {
    manifest
        .validate()
        .map_err(DeltaApplyError::InvalidManifest)?;

    validate_path_no_symlinks(base_path, "delta base")?;
    validate_path_no_symlinks(patch_path, "delta patch")?;
    validate_output_target_path(out_target_path, "delta output")?;

    // Verify base binary size and SHA-256 through a bounded regular non-symlink descriptor.
    let (base_file, base_stat) =
        open_bounded_regular_file(base_path, Some(MAX_DELTA_INPUT_BYTES), None)
            .map_err(|err| map_apply_base_read_err(base_path, err))?;
    if base_stat.len() != manifest.base_size_bytes {
        return Err(DeltaApplyError::BaseMismatch {
            detail: format!(
                "base file size {} does not match manifest base_size_bytes {}",
                base_stat.len(),
                manifest.base_size_bytes
            ),
        });
    }
    let base_mmap = map_base_readonly(&base_file, manifest.base_size_bytes, MAX_DELTA_INPUT_BYTES)
        .map_err(|source| DeltaApplyError::Io {
            context: format!("mapping delta base '{}'", base_path.display()),
            source,
        })?;
    let base_slice = base_mmap.as_deref().unwrap_or(&[]);
    if base_slice.len() as u64 != manifest.base_size_bytes {
        return Err(DeltaApplyError::BaseMismatch {
            detail: format!(
                "mapped base size {} does not match manifest base_size_bytes {}",
                base_slice.len(),
                manifest.base_size_bytes
            ),
        });
    }
    let observed_base_sha = sha256_hex(base_slice);
    if observed_base_sha != manifest.base_sha256 {
        return Err(DeltaApplyError::BaseMismatch {
            detail: format!(
                "base SHA-256 mismatch (expected {}, observed {observed_base_sha})",
                manifest.base_sha256
            ),
        });
    }

    // Read patch sequentially into an owned Vec so SHA-256 and libzstd inspect identical bytes.
    let (patch_file, patch_stat) =
        open_bounded_regular_file(patch_path, Some(MAX_DELTA_INPUT_BYTES), None)
            .map_err(|err| map_apply_patch_read_err(patch_path, err))?;
    if patch_stat.len() != manifest.patch_size_bytes {
        return Err(DeltaApplyError::PatchCorrupt {
            detail: format!(
                "patch file size {} does not match manifest patch_size_bytes {}",
                patch_stat.len(),
                manifest.patch_size_bytes
            ),
        });
    }
    let patch_bytes = read_file_bounded(
        patch_file,
        manifest.patch_size_bytes,
        manifest.patch_size_bytes,
    )
    .map_err(|source| DeltaApplyError::Io {
        context: format!("reading delta patch '{}'", patch_path.display()),
        source,
    })?;
    if patch_bytes.len() as u64 != manifest.patch_size_bytes {
        return Err(DeltaApplyError::PatchCorrupt {
            detail: format!(
                "read patch length {} does not match manifest patch_size_bytes {}",
                patch_bytes.len(),
                manifest.patch_size_bytes
            ),
        });
    }
    let observed_patch_sha = sha256_hex(&patch_bytes);
    if observed_patch_sha != manifest.patch_sha256 {
        return Err(DeltaApplyError::PatchCorrupt {
            detail: format!(
                "patch SHA-256 mismatch (expected {}, observed {observed_patch_sha})",
                manifest.patch_sha256
            ),
        });
    }

    validate_single_zstd_frame(&patch_bytes, manifest)?;

    let (tmp, parent, used_writable_mmap, observed_target_sha) = if manifest.target_size_bytes == 0
    {
        // 0-byte targets skip writable mmap entirely and validate before creating parent dirs or
        // staging a temp file, while still running libzstd against `&mut []` so unknown-size bombs
        // fail with `DecompressedSizeMismatch`.
        let mut empty_out = [0u8; 0];
        let decoded = decompress_single_shot(base_slice, &patch_bytes, 0, &mut empty_out)?;
        if decoded != 0 {
            return Err(DeltaApplyError::DecompressedSizeMismatch {
                expected: 0,
                observed: decoded,
            });
        }
        let sha = sha256_hex(&[]);
        if sha != manifest.target_sha256 {
            return Err(DeltaApplyError::TargetHashMismatch {
                expected: manifest.target_sha256.clone(),
                observed: sha,
            });
        }
        let parent = prepare_output_parent(out_target_path, "delta output parent directory")?;
        let tmp = TempFileBuilder::new()
            .prefix(DELTA_TEMP_PREFIX)
            .tempfile_in(&parent)
            .map_err(|source| DeltaApplyError::Io {
                context: format!(
                    "creating temp target file next to '{}'",
                    out_target_path.display()
                ),
                source,
            })?;
        (tmp, parent, false, sha)
    } else {
        let parent = prepare_output_parent(out_target_path, "delta output parent directory")?;
        let tmp = TempFileBuilder::new()
            .prefix(DELTA_TEMP_PREFIX)
            .tempfile_in(&parent)
            .map_err(|source| DeltaApplyError::Io {
                context: format!(
                    "creating temp target file next to '{}'",
                    out_target_path.display()
                ),
                source,
            })?;
        preallocate_file(tmp.as_file(), manifest.target_size_bytes).map_err(|source| {
            DeltaApplyError::Io {
                context: format!(
                    "preallocating temp target file '{}' ({} bytes)",
                    tmp.path().display(),
                    manifest.target_size_bytes
                ),
                source,
            }
        })?;
        // SAFETY: `tmp` is a freshly created private `O_EXCL` file preallocated to
        // `manifest.target_size_bytes > 0`; no other process holds a handle or mapping to it.
        let mut out_mmap =
            unsafe { MmapMut::map_mut(tmp.as_file()) }.map_err(|source| DeltaApplyError::Io {
                context: format!("mapping writable temp target '{}'", tmp.path().display()),
                source,
            })?;
        if out_mmap.len() as u64 != manifest.target_size_bytes {
            return Err(DeltaApplyError::Io {
                context: format!(
                    "writable temp mapping length {} does not match {} bytes",
                    out_mmap.len(),
                    manifest.target_size_bytes
                ),
                source: io::Error::other("unexpected writable mmap length"),
            });
        }

        let decoded = decompress_single_shot(
            base_slice,
            &patch_bytes,
            manifest.target_size_bytes,
            &mut out_mmap[..],
        )?;
        if decoded != manifest.target_size_bytes {
            return Err(DeltaApplyError::DecompressedSizeMismatch {
                expected: manifest.target_size_bytes,
                observed: decoded,
            });
        }

        let sha = sha256_hex(&out_mmap[..]);
        if sha != manifest.target_sha256 {
            return Err(DeltaApplyError::TargetHashMismatch {
                expected: manifest.target_sha256.clone(),
                observed: sha,
            });
        }
        out_mmap.flush().map_err(|source| DeltaApplyError::Io {
            context: format!("flushing writable temp mapping '{}'", tmp.path().display()),
            source,
        })?;
        drop(out_mmap);
        (tmp, parent, true, sha)
    };

    validate_output_target_path(out_target_path, "delta output")?;
    let target_perms = resolve_reconstructed_permissions(out_target_path, &base_stat)?;
    commit_reconstructed_temp(
        tmp,
        used_writable_mmap,
        &parent,
        out_target_path,
        target_perms,
    )?;

    Ok(DeltaApplyReport {
        base_size_bytes: manifest.base_size_bytes,
        patch_size_bytes: manifest.patch_size_bytes,
        target_size_bytes: manifest.target_size_bytes,
        target_sha256: observed_target_sha,
        window_log: manifest.window_log,
    })
}

fn validate_single_zstd_frame(
    patch_bytes: &[u8],
    manifest: &DeltaPatchManifest,
) -> Result<(), DeltaApplyError> {
    if patch_bytes.len() < 4 {
        return Err(DeltaApplyError::PatchCorrupt {
            detail: "patch payload shorter than 4-byte zstd magic".to_string(),
        });
    }
    let magic = u32::from_le_bytes([
        patch_bytes[0],
        patch_bytes[1],
        patch_bytes[2],
        patch_bytes[3],
    ]);
    if (magic & ZSTD_MAGIC_SKIPPABLE_MASK) == ZSTD_MAGIC_SKIPPABLE_START {
        return Err(DeltaApplyError::PatchCorrupt {
            detail: "skippable zstd frames are not permitted in delta patches".to_string(),
        });
    }
    if magic != ZSTD_MAGIC_NUMBER {
        return Err(DeltaApplyError::PatchCorrupt {
            detail: "patch payload does not begin with a standard zstd frame magic".to_string(),
        });
    }

    // Guarantees a structurally complete single zstd frame with zero trailing or concatenated frames.
    let frame_compressed_size =
        find_frame_compressed_size(patch_bytes).map_err(|code| DeltaApplyError::PatchCorrupt {
            detail: format!("invalid or truncated zstd frame: {}", get_error_name(code)),
        })?;
    if frame_compressed_size != patch_bytes.len() {
        return Err(DeltaApplyError::PatchCorrupt {
            detail: format!(
                "patch payload contains {} trailing or concatenated byte(s) after first zstd frame",
                patch_bytes.len().saturating_sub(frame_compressed_size)
            ),
        });
    }

    let content_size =
        get_frame_content_size(patch_bytes).map_err(|_| DeltaApplyError::PatchCorrupt {
            detail: "corrupt zstd frame content size header".to_string(),
        })?;
    if let Some(declared) = content_size
        && (declared > MAX_DELTA_INPUT_BYTES || declared != manifest.target_size_bytes)
    {
        return Err(DeltaApplyError::DecompressedSizeMismatch {
            expected: manifest.target_size_bytes,
            observed: declared,
        });
    }

    // RFC 8878 §3.1.1.1.2 window-size check: `ZSTD_decompressDCtx` writes directly to the caller's
    // buffer without consulting `ZSTD_d_windowLogMax`, so enforce `windowSize <= 1 << window_log`
    // explicitly here before decoding.
    let frame_window_bytes = parse_zstd_frame_window_size(patch_bytes, content_size)?;
    let max_window_bytes = 1u64 << manifest.window_log;
    if frame_window_bytes > max_window_bytes {
        return Err(DeltaApplyError::PatchCorrupt {
            detail: format!(
                "zstd frame windowSize ({frame_window_bytes} bytes) exceeds manifest window_log {} ({max_window_bytes} bytes)",
                manifest.window_log
            ),
        });
    }
    Ok(())
}

/// Parse the RFC 8878 §3.1.1.1.2 frame `windowSize` from a magic-verified standard zstd frame.
pub(crate) fn parse_zstd_frame_window_size(
    patch_bytes: &[u8],
    frame_content_size: Option<u64>,
) -> Result<u64, DeltaApplyError> {
    if patch_bytes.len() < 5 {
        return Err(DeltaApplyError::PatchCorrupt {
            detail: "truncated zstd frame header (< 5 bytes)".to_string(),
        });
    }
    let fhd = patch_bytes[4];
    if (fhd & 0x08) != 0 {
        return Err(DeltaApplyError::PatchCorrupt {
            detail: "zstd frame header reserved bit is set".to_string(),
        });
    }
    let single_segment = (fhd & 0x20) != 0;
    if single_segment {
        return frame_content_size.ok_or_else(|| DeltaApplyError::PatchCorrupt {
            detail: "single-segment zstd frame missing content size".to_string(),
        });
    }
    if patch_bytes.len() < 6 {
        return Err(DeltaApplyError::PatchCorrupt {
            detail: "truncated zstd frame header (missing window descriptor)".to_string(),
        });
    }
    let wd = patch_bytes[5];
    let window_log = u32::from(wd >> 3) + MIN_WINDOW_LOG;
    if window_log > 41 {
        return Err(DeltaApplyError::PatchCorrupt {
            detail: format!("zstd frame windowLog {window_log} exceeds RFC 8878 limit"),
        });
    }
    let base = 1u64 << window_log;
    let mantissa = u64::from(wd & 7);
    Ok(base + (base >> 3) * mantissa)
}

/// Single-shot `ZSTD_decompressDCtx` into the caller's exact-sized buffer.
///
/// `ZSTD_decompressDCtx` does not allocate an internal window ring buffer and does not consult
/// `ZSTD_d_windowLogMax`; window-size bounds (`<= 1 << manifest.window_log`) are enforced up front
/// by [`validate_single_zstd_frame`] via [`parse_zstd_frame_window_size`].
fn decompress_single_shot(
    base_slice: &[u8],
    patch_bytes: &[u8],
    expected_target_bytes: u64,
    out_slice: &mut [u8],
) -> Result<u64, DeltaApplyError> {
    let mut dctx = DCtx::try_create().ok_or_else(|| DeltaApplyError::Io {
        context: "allocating zstd decompression context".to_string(),
        source: io::Error::new(io::ErrorKind::OutOfMemory, "ZSTD_createDCtx returned null"),
    })?;
    if !base_slice.is_empty() {
        dctx.ref_prefix(base_slice)
            .map_err(|code| map_decode_zstd_err(code, expected_target_bytes))?;
    }
    let written = dctx
        .decompress(out_slice, patch_bytes)
        .map_err(|code| map_decode_zstd_err(code, expected_target_bytes))?;
    Ok(written as u64)
}

fn resolve_reconstructed_permissions(
    out_target_path: &Path,
    base_stat: &fs::Metadata,
) -> Result<fs::Permissions, DeltaApplyError> {
    match fs::symlink_metadata(out_target_path) {
        Ok(existing) if existing.file_type().is_file() => Ok(existing.permissions()),
        Ok(_) => Err(DeltaApplyError::UnsafePath {
            path: out_target_path.to_path_buf(),
            detail: "refusing non-regular delta output destination".to_string(),
        }),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(base_stat.permissions()),
        Err(source) => Err(DeltaApplyError::Io {
            context: format!(
                "reading permissions on delta output '{}'",
                out_target_path.display()
            ),
            source,
        }),
    }
}

fn finalize_and_persist_temp(
    tmp: NamedTempFile,
    out_target_path: &Path,
    target_perms: fs::Permissions,
) -> Result<(), DeltaApplyError> {
    tmp.as_file()
        .set_permissions(target_perms)
        .map_err(|source| DeltaApplyError::Io {
            context: format!(
                "applying target permissions on temp file '{}'",
                tmp.path().display()
            ),
            source,
        })?;
    sync_to_disk(tmp.as_file()).map_err(|source| DeltaApplyError::Io {
        context: format!("syncing reconstructed target '{}'", tmp.path().display()),
        source,
    })?;
    validate_output_target_path(out_target_path, "delta output")?;
    tmp.persist(out_target_path)
        .map(|_| ())
        .map_err(|err| DeltaApplyError::Io {
            context: format!(
                "atomically committing reconstructed target '{}'",
                out_target_path.display()
            ),
            source: err.error,
        })
}

#[cfg(target_vendor = "apple")]
fn commit_reconstructed_temp(
    tmp: NamedTempFile,
    used_writable_mmap: bool,
    parent: &Path,
    out_target_path: &Path,
    target_perms: fs::Permissions,
) -> Result<(), DeltaApplyError> {
    use std::os::unix::fs::OpenOptionsExt;

    if !used_writable_mmap {
        return finalize_and_persist_temp(tmp, out_target_path, target_perms);
    }

    // On Apple Silicon / XNU (macOS & iOS), writing a signed Mach-O binary via a `MAP_SHARED`
    // writable mapping permanently marks that vnode `wpmapped`, causing subsequent `execve()` or
    // `dlopen()` to terminate with `SIGKILL` (`CS_KILL`) even though `codesign --verify --strict`
    // passes. Cloning via APFS `clonefile(2)` (with `write(2)` copy fallback on non-APFS volumes)
    // yields a fresh untainted vnode in O(1) without allocating a 128–256 MiB heap copy. Opening
    // the clean clone read-only lets us `fchmod` and `sync_to_disk` the actually committed inode
    // before atomic rename without re-tainting `wpmapped`.
    let tainted_path = tmp.into_temp_path();
    let clean_tmp = TempFileBuilder::new()
        .prefix(DELTA_TEMP_PREFIX)
        .make_in(parent, |clean_path| {
            apfs_clone_or_copy(&tainted_path, clean_path).map_err(|err| {
                if let Some(io_err) = err.downcast_ref::<io::Error>() {
                    io::Error::new(io_err.kind(), format!("{err:#}"))
                } else {
                    io::Error::other(format!("{err:#}"))
                }
            })?;
            match fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(clean_path)
            {
                Ok(file) => Ok(file),
                Err(err) => {
                    let _ = fs::remove_file(clean_path);
                    Err(err)
                }
            }
        })
        .map_err(|source| DeltaApplyError::Io {
            context: format!(
                "cloning untainted Apple vnode for '{}'",
                out_target_path.display()
            ),
            source,
        })?;
    drop(tainted_path);

    finalize_and_persist_temp(clean_tmp, out_target_path, target_perms)
}

#[cfg(not(target_vendor = "apple"))]
fn commit_reconstructed_temp(
    tmp: NamedTempFile,
    _used_writable_mmap: bool,
    _parent: &Path,
    out_target_path: &Path,
    target_perms: fs::Permissions,
) -> Result<(), DeltaApplyError> {
    finalize_and_persist_temp(tmp, out_target_path, target_perms)
}

fn map_base_readonly(file: &File, len: u64, max_bytes: u64) -> io::Result<Option<Mmap>> {
    if len == 0 {
        return Ok(None);
    }
    if len > max_bytes || len > MAX_DELTA_INPUT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing read-only mmap of {len} bytes (> {max_bytes})"),
        ));
    }
    let map_len = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mmap length overflow"))?;
    // SAFETY: `file` is a verified regular base artifact (`<= max_bytes <= 256 MiB`) whose caller
    // contract guarantees `base_path` stays unmodified and untruncated for the duration of the
    // call. `MmapOptions::len(map_len)` binds the mapped extent to the validated size; callers
    // verify SHA-256 over the mapped slice before use and re-verify reconstructed target SHA-256
    // before committing outputs. Do not apply `MADV_SEQUENTIAL` because `ref_prefix` match
    // lookups are random-access.
    let mmap = unsafe { MmapOptions::new().len(map_len).map(file) }?;
    Ok(Some(mmap))
}

fn read_file_bounded(file: File, size_hint: u64, max_bytes: u64) -> io::Result<Vec<u8>> {
    let cap = usize::try_from(size_hint.min(max_bytes)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(not(target_os = "linux"))]
fn write_zero_blocks(mut file: &File, len: u64) -> io::Result<()> {
    use std::io::Seek;

    static ZERO_BUF: [u8; 64 * 1024] = [0u8; 64 * 1024];
    let mut remaining = len;
    while remaining > 0 {
        let step = usize::try_from(remaining.min(ZERO_BUF.len() as u64)).unwrap_or(ZERO_BUF.len());
        file.write_all(&ZERO_BUF[..step])?;
        remaining -= step as u64;
    }
    file.rewind()?;
    file.set_len(len)
}

#[cfg(target_vendor = "apple")]
fn preallocate_file(file: &File, len: u64) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    if len == 0 {
        return file.set_len(0);
    }
    let off_len = libc::off_t::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "preallocate length overflow"))?;
    let mut store = libc::fstore_t {
        fst_flags: libc::F_ALLOCATECONTIG | libc::F_ALLOCATEALL,
        fst_posmode: libc::F_PEOFPOSMODE,
        fst_offset: 0,
        fst_length: off_len,
        fst_bytesalloc: 0,
    };
    // SAFETY: `file` is a valid open descriptor and `store` is a properly initialized `fstore_t`.
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) };
    if rc == -1 {
        store.fst_flags = libc::F_ALLOCATEALL;
        store.fst_bytesalloc = 0;
        // SAFETY: Same descriptor and valid `fstore_t` retrying non-contiguous allocation so
        // `ENOSPC` fails synchronously instead of raising `SIGBUS` on `MAP_SHARED` writes.
        let rc2 = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) };
        if rc2 == -1 {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::EINVAL)
            ) {
                // Non-APFS volumes (exFAT/SMB/VirtioFS) that reject F_PREALLOCATE still get
                // synchronous ENOSPC allocation via explicit zeroed writes before MAP_SHARED.
                return write_zero_blocks(file, len);
            }
            return Err(err);
        }
    }
    file.set_len(len)
}

#[cfg(target_os = "linux")]
fn preallocate_file(file: &File, len: u64) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    if len == 0 {
        return file.set_len(0);
    }
    let off_len = libc::off_t::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "preallocate length overflow"))?;
    loop {
        // SAFETY: `file` is a valid open descriptor and `off_len > 0`.
        let rc = unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, off_len) };
        if rc == 0 {
            return Ok(());
        }
        if rc == libc::EINTR {
            continue;
        }
        return Err(io::Error::from_raw_os_error(rc));
    }
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
fn preallocate_file(file: &File, len: u64) -> io::Result<()> {
    if len == 0 {
        return file.set_len(0);
    }
    write_zero_blocks(file, len)
}

enum OutputPathError {
    UnsafePath { path: PathBuf, detail: String },
    Io { context: String, source: io::Error },
}

impl From<OutputPathError> for DeltaEncodeError {
    fn from(err: OutputPathError) -> Self {
        match err {
            OutputPathError::UnsafePath { path, detail } => Self::UnsafePath { path, detail },
            OutputPathError::Io { context, source } => Self::Io { context, source },
        }
    }
}

impl From<OutputPathError> for DeltaApplyError {
    fn from(err: OutputPathError) -> Self {
        match err {
            OutputPathError::UnsafePath { path, detail } => Self::UnsafePath { path, detail },
            OutputPathError::Io { context, source } => Self::Io { context, source },
        }
    }
}

fn validate_path_no_symlinks(path: &Path, label: &str) -> Result<(), OutputPathError> {
    reject_symlink_components(path, label).map_err(|err| OutputPathError::UnsafePath {
        path: path.to_path_buf(),
        detail: err.to_string(),
    })
}

fn validate_output_target_path(path: &Path, label: &str) -> Result<(), OutputPathError> {
    validate_path_no_symlinks(path, label)?;
    if path.file_name().is_none() {
        return Err(OutputPathError::UnsafePath {
            path: path.to_path_buf(),
            detail: format!("{label} path has no filename"),
        });
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(OutputPathError::UnsafePath {
            path: path.to_path_buf(),
            detail: format!("refusing symlink {label} destination"),
        }),
        Ok(meta) if !meta.file_type().is_file() => Err(OutputPathError::UnsafePath {
            path: path.to_path_buf(),
            detail: format!("refusing non-regular {label} destination"),
        }),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(OutputPathError::Io {
            context: format!("inspecting {label} '{}'", path.display()),
            source,
        }),
    }
}

fn prepare_output_parent(out_path: &Path, label: &str) -> Result<PathBuf, OutputPathError> {
    validate_path_no_symlinks(out_path, label)?;
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        fs::create_dir_all(parent).map_err(|source| OutputPathError::Io {
            context: format!("creating output directory '{}'", parent.display()),
            source,
        })?;
    }
    validate_path_no_symlinks(parent, label)?;
    Ok(parent.to_path_buf())
}

fn map_encode_read_err(path: &Path, label: &str, err: BoundedReadError) -> DeltaEncodeError {
    match err {
        BoundedReadError::Symlink
        | BoundedReadError::Directory
        | BoundedReadError::NotRegularFile
        | BoundedReadError::OutsideRoot
        | BoundedReadError::ChangedDuringRead => DeltaEncodeError::UnsafePath {
            path: path.to_path_buf(),
            detail: err.short_reason(),
        },
        BoundedReadError::TooLarge { observed, limit } => DeltaEncodeError::UnsafePath {
            path: path.to_path_buf(),
            detail: format!("{label} exceeded read bound ({observed:?} > {limit})"),
        },
        BoundedReadError::Io(source) => DeltaEncodeError::Io {
            context: format!("opening {label} '{}'", path.display()),
            source,
        },
    }
}

fn map_apply_base_read_err(path: &Path, err: BoundedReadError) -> DeltaApplyError {
    match err {
        BoundedReadError::Symlink
        | BoundedReadError::Directory
        | BoundedReadError::NotRegularFile
        | BoundedReadError::OutsideRoot
        | BoundedReadError::ChangedDuringRead => DeltaApplyError::UnsafePath {
            path: path.to_path_buf(),
            detail: err.short_reason(),
        },
        BoundedReadError::TooLarge { observed, limit } => DeltaApplyError::BaseMismatch {
            detail: format!("base file exceeds {limit}-byte cap ({observed:?})"),
        },
        BoundedReadError::Io(source) if source.kind() == io::ErrorKind::NotFound => {
            DeltaApplyError::BaseMismatch {
                detail: format!("base file '{}' not found", path.display()),
            }
        }
        BoundedReadError::Io(source) => DeltaApplyError::Io {
            context: format!("opening delta base '{}'", path.display()),
            source,
        },
    }
}

fn map_apply_patch_read_err(path: &Path, err: BoundedReadError) -> DeltaApplyError {
    match err {
        BoundedReadError::Symlink
        | BoundedReadError::Directory
        | BoundedReadError::NotRegularFile
        | BoundedReadError::OutsideRoot
        | BoundedReadError::ChangedDuringRead => DeltaApplyError::UnsafePath {
            path: path.to_path_buf(),
            detail: err.short_reason(),
        },
        BoundedReadError::TooLarge { observed, limit } => DeltaApplyError::PatchCorrupt {
            detail: format!("patch file exceeds {limit}-byte cap ({observed:?})"),
        },
        BoundedReadError::Io(source) if source.kind() == io::ErrorKind::NotFound => {
            DeltaApplyError::PatchCorrupt {
                detail: format!("patch file '{}' not found", path.display()),
            }
        }
        BoundedReadError::Io(source) => DeltaApplyError::Io {
            context: format!("opening delta patch '{}'", path.display()),
            source,
        },
    }
}

fn map_encode_zstd_err(code: usize) -> DeltaEncodeError {
    DeltaEncodeError::Codec(format!("zstd error: {}", get_error_name(code)))
}

fn map_decode_zstd_err(code: usize, expected: u64) -> DeltaApplyError {
    if code == ZSTD_ERR_DST_SIZE_TOO_SMALL {
        return DeltaApplyError::DecompressedSizeMismatch {
            expected,
            observed: expected.saturating_add(1),
        };
    }
    DeltaApplyError::PatchCorrupt {
        detail: format!("zstd decode error: {}", get_error_name(code)),
    }
}
