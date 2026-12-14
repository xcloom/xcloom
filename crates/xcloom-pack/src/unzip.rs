//! Confined streaming ZIP / `.ipa` unpacker shared by install/OTA, preflight, and archive diffing.
//!
//! Enforces entry-count caps, per-entry and total actual inflated byte budgets, DEFLATE expansion
//! ratio bounds, overlap detection, CRC-32 verification, path traversal rejection, and per-caller
//! symlink and Finder-metadata policies.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use xcloom_core::zip_read::ZipArchiveReader;

/// Entry-count cap for confined `.ipa` unpacking. Every ZIP central-directory record takes at
/// least 46 bytes, so this bound costs no more memory than the archive's own directory; large
/// real-world games and media apps ship well over 100k files.
pub const DEFAULT_MAX_IPA_ENTRIES: usize = 1_048_576;
pub const MAX_IPA_TOTAL_UNPACK_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB safety bound
pub const MAX_IPA_SINGLE_ENTRY_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB per member
/// `verify diff-ipa` bounds: the oracle must open the biggest real App Store packages
/// (4 GiB uncompressed app limit, larger with on-demand resources), so its caps are wider.
pub const DIFF_MAX_IPA_TOTAL_UNPACK_BYTES: u64 = 32 * 1024 * 1024 * 1024;
pub const DIFF_MAX_IPA_SINGLE_ENTRY_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Physical maximum DEFLATE expansion ratio (258-byte match per 2-bit symbol). A member whose
/// declared uncompressed size exceeds `compressed_size * 1032 + 1024` has a forged header.
pub const MAX_DEFLATE_EXPANSION_RATIO: u64 = 1032;

/// AppleDouble header magic (`._name` resource-fork sidecars written by macOS on non-HFS media).
pub(crate) const APPLE_DOUBLE_MAGIC: [u8; 4] = [0x00, 0x05, 0x16, 0x07];

/// Caller-specific symlink, Finder-metadata, and budget-error policy for confined `.ipa` unpacking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZipUnpackMode {
    /// Install, OTA, and artifact-download paths: reject all symlinks and strip `.DS_Store`
    /// plus verified AppleDouble (`0x00051607`) sidecars.
    Install,
    /// App Store preflight: reject all symlinks, keep `.DS_Store` so preflight can audit it,
    /// strip verified AppleDouble (`0x00051607`) sidecars, and include Apple's 4 GB limit hint
    /// when extraction exceeds the total budget.
    Preflight,
    /// Archive diff oracle: materialize downward-only relative symlinks, record other link
    /// targets without materializing them, and keep Finder metadata on disk so the tree walk
    /// reports it as normalized.
    DiffOracle,
}

impl ZipUnpackMode {
    fn rejects_symlinks(self) -> bool {
        matches!(self, Self::Install | Self::Preflight)
    }
}

pub fn validate_confined_zip_rel_path(raw_name: &str) -> Result<PathBuf> {
    let trimmed = raw_name.trim_end_matches('/');
    if trimmed.is_empty()
        || raw_name.starts_with('/')
        || raw_name.contains('\0')
        || raw_name.contains('\\')
    {
        bail!("unsafe member path '{raw_name}' (absolute, empty, or backslash path forbidden)");
    }
    let mut rel = PathBuf::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("unsafe member path '{raw_name}' (ZIP path traversal forbidden)");
        }
        rel.push(seg);
    }
    for comp in rel.components() {
        if !matches!(comp, Component::Normal(_)) {
            bail!("unsafe member path '{raw_name}' (non-normal path component forbidden)");
        }
    }
    if rel.as_os_str().is_empty() {
        bail!("unsafe member path '{raw_name}'");
    }
    Ok(rel)
}

pub(crate) fn ensure_no_symlink_ancestors(root: &Path, dst: &Path) -> Result<()> {
    if let Ok(rm) = fs::symlink_metadata(root)
        && rm.file_type().is_symlink()
    {
        bail!(
            "staging root '{}' must not be a symbolic link",
            root.display()
        );
    }
    let rel = dst.strip_prefix(root)?;
    let mut cur = root.to_path_buf();
    for comp in rel.parent().into_iter().flat_map(|p| p.components()) {
        cur.push(comp);
        if let Ok(sm) = fs::symlink_metadata(&cur)
            && sm.file_type().is_symlink()
        {
            bail!(
                "ZIP entry traverses symlinked parent directory '{}'",
                cur.display()
            );
        }
    }
    Ok(())
}

fn is_downward_relative_link(target: &str) -> bool {
    !target.is_empty()
        && !target.starts_with('/')
        && !target.contains('\0')
        && !target.contains('\\')
        && target
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Unpack an `.ipa` / `.zip` archive into `stage_dir` with explicit safety bounds.
///
/// Every member is streamed to disk with bounded memory, entry counts and actual inflated byte
/// totals are capped, overlapping entries and DEFLATE expansion ratios above `1032:1` are
/// rejected, CRC-32 and declared sizes are verified, and symlink or traversal paths are refused.
/// `.DS_Store` entries and `._*` members carrying the AppleDouble header (`0x00051607`) are
/// stripped; a real resource whose name starts with `._` is extracted.
pub fn unpack_ipa_confined_with_limits(
    ipa_path: &Path,
    stage_dir: &Path,
    max_entries: usize,
    max_single_entry_bytes: u64,
    max_total_bytes: u64,
) -> Result<()> {
    unpack_zip_confined_impl(
        ipa_path,
        stage_dir,
        max_entries,
        max_single_entry_bytes,
        max_total_bytes,
        ZipUnpackMode::Install,
    )
    .map(|_| ())
}

/// Unpack an `.ipa` / `.zip` archive into `stage_dir` with default safety bounds
/// (`1,048,576` entries, `512 MiB` per entry, `2 GiB` total actual inflated bytes).
pub fn unpack_ipa_confined(ipa_path: &Path, stage_dir: &Path) -> Result<()> {
    unpack_ipa_confined_with_limits(
        ipa_path,
        stage_dir,
        DEFAULT_MAX_IPA_ENTRIES,
        MAX_IPA_SINGLE_ENTRY_BYTES,
        MAX_IPA_TOTAL_UNPACK_BYTES,
    )
}

/// Canonical streaming, overlap-checked, CRC-32-verified ZIP unpacker shared by OTA, cloud
/// artifact download, preflight, and the IPA diff oracle.
///
/// Returns symlink members that were recorded but not materialized (`rel path -> target`).
pub(crate) fn unpack_zip_confined_impl(
    ipa_path: &Path,
    stage_dir: &Path,
    max_entries: usize,
    max_single_entry_bytes: u64,
    max_total_bytes: u64,
    mode: ZipUnpackMode,
) -> Result<BTreeMap<String, String>> {
    let mut zr = ZipArchiveReader::open(ipa_path)?;
    let entries = zr.entries().to_vec();
    if entries.len() > max_entries {
        bail!(
            "IPA archive '{}' has {} entries (exceeds safety limit {})",
            ipa_path.display(),
            entries.len(),
            max_entries
        );
    }
    if let Ok(rm) = fs::symlink_metadata(stage_dir)
        && rm.file_type().is_symlink()
    {
        bail!(
            "refusing symlinked IPA staging directory '{}'",
            stage_dir.display()
        );
    }
    fs::create_dir_all(stage_dir)?;

    // Members may not share bytes (overlapped-file zip bomb) or run into the central directory.
    if zr.has_overlapping_entries()? {
        bail!(
            "IPA archive '{}' has overlapping members (overlapped-file zip bomb)",
            ipa_path.display()
        );
    }

    let mut total_unpacked = 0u64;
    let mut recorded_links: BTreeMap<String, String> = BTreeMap::new();

    for meta in entries {
        let rel = validate_confined_zip_rel_path(&meta.name)?;
        let rel_key = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if meta.is_symlink() {
            if mode.rejects_symlinks() {
                bail!(
                    "unsafe symlink entry '{}' rejected in IPA archive '{}'",
                    meta.name,
                    ipa_path.display()
                );
            }
            let raw = zr
                .read_member_bytes_bounded(&meta, 4096)
                .with_context(|| format!("reading symlink member '{}'", meta.name))?;
            let target = String::from_utf8_lossy(&raw).into_owned();
            let dst = stage_dir.join(&rel);
            if is_downward_relative_link(&target) {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                ensure_no_symlink_ancestors(stage_dir, &dst)?;
                if fs::symlink_metadata(&dst).is_ok() {
                    bail!(
                        "IPA symlink entry '{}' collides with an existing entry",
                        meta.name
                    );
                }
                #[cfg(unix)]
                std::os::unix::fs::symlink(&target, &dst)?;
                #[cfg(not(unix))]
                recorded_links.insert(rel_key, target);
            } else {
                recorded_links.insert(rel_key, target);
            }
            continue;
        }
        let dst = stage_dir.join(&rel);

        if meta.is_dir() {
            ensure_no_symlink_ancestors(stage_dir, &dst)?;
            if let Ok(existing) = fs::symlink_metadata(&dst) {
                if existing.file_type().is_symlink() || !existing.is_dir() {
                    bail!(
                        "IPA directory entry '{}' collides with non-directory at '{}'",
                        meta.name,
                        dst.display()
                    );
                }
            } else {
                fs::create_dir_all(&dst)?;
            }
            continue;
        }

        let remaining_total = max_total_bytes.saturating_sub(total_unpacked);
        let entry_cap = remaining_total.min(max_single_entry_bytes);
        if meta.uncompressed_size > entry_cap {
            if mode == ZipUnpackMode::Preflight {
                bail!(
                    "IPA archive '{}' entry '{}' exceeds extraction budget ({} > {entry_cap} bytes; Apple's maximum uncompressed build size is 4 GB)",
                    ipa_path.display(),
                    meta.name,
                    meta.uncompressed_size
                );
            }
            bail!(
                "IPA archive '{}' entry '{}' exceeds extraction budget ({} > {} bytes)",
                ipa_path.display(),
                meta.name,
                meta.uncompressed_size,
                entry_cap
            );
        }
        match meta.method {
            0 if meta.compressed_size != meta.uncompressed_size => bail!(
                "stored ZIP member '{}' declares compressed size {} != uncompressed size {}",
                meta.name,
                meta.compressed_size,
                meta.uncompressed_size
            ),
            8 if meta.uncompressed_size
                > meta
                    .compressed_size
                    .saturating_mul(MAX_DEFLATE_EXPANSION_RATIO)
                    .saturating_add(1024) =>
            {
                bail!(
                    "ZIP member '{}' declares an expansion ratio above DEFLATE's {}:1 maximum ({} -> {} bytes)",
                    meta.name,
                    MAX_DEFLATE_EXPANSION_RATIO,
                    meta.compressed_size,
                    meta.uncompressed_size
                )
            }
            0 | 8 => {}
            other => bail!(
                "unsupported ZIP compression method {other} on '{}'",
                meta.name
            ),
        }

        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        ensure_no_symlink_ancestors(stage_dir, &dst)?;
        if let Ok(existing) = fs::symlink_metadata(&dst)
            && (existing.file_type().is_symlink() || existing.is_dir())
        {
            bail!(
                "IPA file entry '{}' collides with symlink or directory at '{}'",
                meta.name,
                dst.display()
            );
        }

        let mut out = std::io::BufWriter::with_capacity(256 * 1024, fs::File::create(&dst)?);
        let copy_res = zr.copy_member_verified(&meta, &mut out);
        let flush_res = copy_res.and_then(|written| {
            out.flush()?;
            Ok(written)
        });
        drop(out);
        let actual_len = match flush_res {
            Ok(n) => n,
            Err(err) => {
                let _ = fs::remove_file(&dst);
                return Err(err);
            }
        };
        if actual_len > max_single_entry_bytes {
            let _ = fs::remove_file(&dst);
            bail!(
                "IPA entry '{}' inflated size ({actual_len} bytes) exceeds {max_single_entry_bytes} byte per-entry cap",
                meta.name
            );
        }
        total_unpacked = total_unpacked
            .checked_add(actual_len)
            .ok_or_else(|| anyhow::anyhow!("IPA total unpacked byte counter overflow"))?;
        if total_unpacked > max_total_bytes {
            let _ = fs::remove_file(&dst);
            if mode == ZipUnpackMode::Preflight {
                bail!(
                    "IPA archive '{}' actual inflated size ({total_unpacked} bytes) exceeds {max_total_bytes} byte safety cap (Apple's maximum uncompressed build size is 4 GB)",
                    ipa_path.display()
                );
            }
            bail!(
                "IPA archive '{}' actual inflated size ({total_unpacked} bytes) exceeds {max_total_bytes} byte safety cap",
                ipa_path.display()
            );
        }

        let base_name = rel.file_name().and_then(|s| s.to_str()).unwrap_or("");
        match mode {
            ZipUnpackMode::Install => {
                if base_name == ".DS_Store" || is_apple_double_file(base_name, &dst) {
                    let _ = fs::remove_file(&dst);
                    continue;
                }
            }
            ZipUnpackMode::Preflight => {
                if is_apple_double_file(base_name, &dst) {
                    let _ = fs::remove_file(&dst);
                    continue;
                }
            }
            ZipUnpackMode::DiffOracle => {}
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unix_mode = (meta.external_attr >> 16) & 0o777;
            let mode = if unix_mode != 0 && (unix_mode & 0o111) != 0 {
                0o755
            } else {
                0o644
            };
            fs::set_permissions(&dst, fs::Permissions::from_mode(mode))?;
        }
    }

    Ok(recorded_links)
}

fn is_apple_double_file(base_name: &str, path: &Path) -> bool {
    if !base_name.starts_with("._") {
        return false;
    }
    let mut magic = [0u8; 4];
    fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .map(|_| magic == APPLE_DOUBLE_MAGIC)
        .unwrap_or(false)
}
