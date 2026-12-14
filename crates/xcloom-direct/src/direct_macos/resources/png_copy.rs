//! Loose PNG resource copying (`CopyPNGFile.xcspec` / `copypng` / `pngcrush`) and Xcode
//! `builtin-copy` directory copying with VCS metadata exclusions.
//!
//! Matches Xcode 27.2 `CopyPNGFile.xcspec` and `/Applications/Xcode.app/.../usr/bin/copypng`:
//! - `MacOSX.platform/Info.plist` defaults `COMPRESS_PNG_FILES = NO` and `STRIP_PNG_TEXT = NO`.
//! - Embedded platforms (`iPhoneOS`, `iPhoneSimulator`, `AppleTV*`, `Watch*`, `XR*`, `DriverKit`)
//!   default `COMPRESS_PNG_FILES = YES` and `STRIP_PNG_TEXT = YES`.
//! - In `copypng`, `-compress` sets `$compress = 1` and `-strip-PNG-text` sets both
//!   `$compress = 1` and `$stripPNGText = 1`, invoking
//!   `pngcrush -q -iphone -f 0 [-rem text] SRC DST`. Only when BOTH `COMPRESS_PNG_FILES = NO`
//!   and `STRIP_PNG_TEXT = NO` does `copypng` perform a raw file copy (`cp SRC DST`).
//! - Xcode `CpResource` (`builtin-copy`) excludes `.DS_Store`, `CVS`, `.svn`, `.git`, and `.hg`
//!   when copying folder references into the product bundle.

use super::super::toolchain::run_direct_tool_ctx;
use super::super::DirectBuildCtx;
use crate::pbxproj_build::setting_values;
use crate::pbxproj_build::support::is_xcode_builtin_copy_excluded_name;
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::{clone_or_copy_entry, normalize_entry_path_nofollow};

/// Effective loose-PNG copy settings resolved from `COMPRESS_PNG_FILES` and `STRIP_PNG_TEXT`
/// matching Xcode's `CopyPNGFile.xcspec` and platform `Info.plist` defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::direct_macos) struct CopyPngPolicy {
    pub(in crate::direct_macos) compress_png_files: bool,
    pub(in crate::direct_macos) strip_png_text: bool,
}

impl CopyPngPolicy {
    pub(in crate::direct_macos) fn resolve(
        settings: &BTreeMap<String, String>,
        platform: ApplePlatform,
    ) -> Self {
        let default = platform != ApplePlatform::MacOs;
        let compress_png_files =
            setting_values::boolean_opt(settings, "COMPRESS_PNG_FILES").unwrap_or(default);
        let strip_png_text =
            setting_values::boolean_opt(settings, "STRIP_PNG_TEXT").unwrap_or(default);
        Self {
            compress_png_files,
            strip_png_text,
        }
    }

    /// Whether Xcode's `copypng` runs `pngcrush -q -iphone -f 0` (emitting Apple `CgBI` PNG)
    /// rather than raw `cp`. Mirrors `copypng` lines 39-51 where either `-compress` or
    /// `-strip-PNG-text` enables `$compress = 1`.
    pub(in crate::direct_macos) fn runs_pngcrush(self) -> bool {
        self.compress_png_files || self.strip_png_text
    }

    /// Exact `pngcrush` flag prefix emitted by Xcode's `copypng` script when `runs_pngcrush()`.
    pub(in crate::direct_macos) fn pngcrush_args(self, src: &Path, dst: &Path) -> Vec<String> {
        let mut args = vec![
            "-q".to_string(),
            "-iphone".to_string(),
            "-f".to_string(),
            "0".to_string(),
        ];
        if self.strip_png_text {
            args.push("-rem".to_string());
            args.push("text".to_string());
        }
        args.push(src.display().to_string());
        args.push(dst.display().to_string());
        args
    }

    /// Exact `copypng` option flags emitted by Xcode's `CopyPNGFile.xcspec`.
    pub(in crate::direct_macos) fn copypng_args(self, src: &Path, dst: &Path) -> Vec<String> {
        let mut args = Vec::with_capacity(4);
        if self.compress_png_files {
            args.push("-compress".to_string());
        }
        if self.strip_png_text {
            args.push("-strip-PNG-text".to_string());
        }
        args.push(src.display().to_string());
        args.push(dst.display().to_string());
        args
    }
}

pub(in crate::direct_macos) fn is_png_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("png"))
}

fn is_excluded_copy_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(is_xcode_builtin_copy_excluded_name)
}

fn dir_contains_excluded_copy_entry(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for ent in rd.flatten() {
        if is_excluded_copy_name(&ent.file_name()) {
            return true;
        }
        let path = ent.path();
        if let Ok(meta) = fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.is_dir()
            && dir_contains_excluded_copy_entry(&path)
        {
            return true;
        }
    }
    false
}

/// Copy a folder resource into the bundle excluding Xcode's 5 `builtin-copy` VCS/Finder entries
/// (`.DS_Store`, `CVS`, `.svn`, `.git`, `.hg`). Subtrees with no excluded entries take the
/// single-syscall APFS CoW `clone_or_copy_entry` fast path.
pub(in crate::direct_macos) fn copy_dir_excluding_xcode_vcs(src: &Path, dst: &Path) -> Result<()> {
    if src == dst {
        return Ok(());
    }
    let src_norm = normalize_entry_path_nofollow(src)?;
    let dst_norm = normalize_entry_path_nofollow(dst)?;
    if src_norm == dst_norm {
        return Ok(());
    }
    if dst_norm.starts_with(&src_norm) {
        bail!(
            "refusing to copy resource directory {} into its own descendant {}",
            src.display(),
            dst.display()
        );
    }
    if !dir_contains_excluded_copy_entry(src) {
        return clone_or_copy_entry(src, dst);
    }
    if let Ok(meta) = fs::symlink_metadata(dst) {
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            if src_norm.starts_with(&dst_norm) {
                bail!(
                    "refusing to copy resource directory {} into ancestor directory {}",
                    src.display(),
                    dst.display()
                );
            }
            fs::remove_dir_all(dst)
                .with_context(|| format!("removing existing resource dir {}", dst.display()))?;
        } else {
            fs::remove_file(dst)
                .with_context(|| format!("removing existing resource file {}", dst.display()))?;
        }
    }
    fs::create_dir_all(dst)
        .with_context(|| format!("creating resource directory {}", dst.display()))?;
    let mut entries: Vec<_> = fs::read_dir(src)
        .with_context(|| format!("reading resource directory {}", src.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let name = ent.file_name();
        if is_excluded_copy_name(&name) {
            continue;
        }
        let child_src = ent.path();
        let child_dst = dst.join(&name);
        let meta = fs::symlink_metadata(&child_src)
            .with_context(|| format!("stat resource {}", child_src.display()))?;
        if !meta.file_type().is_symlink() && meta.is_dir() {
            copy_dir_excluding_xcode_vcs(&child_src, &child_dst)?;
        } else {
            clone_or_copy_entry(&child_src, &child_dst)?;
        }
    }
    Ok(())
}

/// Copy one `PbxResourceItem::BundleFile` or `LocalizedFile` into the staged bundle:
/// - Directories use `builtin-copy` VCS exclusion semantics (never running `copypng` on files
///   inside folder references, matching Xcode `CpResource`).
/// - Loose `.png` regular files honor [`CopyPngPolicy`] (`CopyPNGFile.xcspec`), invoking Xcode's
///   `pngcrush` (or `copypng`) when compression or text-stripping is active, and raw-copying when
///   both are disabled.
pub(in crate::direct_macos) fn copy_bundle_resource_entry(
    src: &Path,
    dst: &Path,
    policy: CopyPngPolicy,
    ctx: &DirectBuildCtx<'_>,
) -> Result<()> {
    let meta = fs::symlink_metadata(src)
        .with_context(|| format!("stat bundle resource {}", src.display()))?;
    if !meta.file_type().is_symlink() && meta.is_dir() {
        return copy_dir_excluding_xcode_vcs(src, dst);
    }
    if !meta.file_type().is_symlink()
        && meta.is_file()
        && is_png_path(src)
        && policy.runs_pngcrush()
    {
        let pngcrush = ctx.tc.developer_dir.join("usr/bin/pngcrush");
        let copypng = ctx.tc.developer_dir.join("usr/bin/copypng");
        if !pngcrush.is_file() && !copypng.is_file() {
            bail!(
                "CopyPNGFile requires pngcrush or copypng under {} to process {}, but neither tool was found",
                ctx.tc.developer_dir.join("usr/bin").display(),
                src.display()
            );
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        if fs::symlink_metadata(dst).is_ok() {
            let _ = fs::remove_file(dst);
        }
        let _permit = ctx.budget.map(|b| b.acquire_c_slot());
        if pngcrush.is_file() {
            let args = policy.pngcrush_args(src, dst);
            run_direct_tool_ctx(&pngcrush, &args, None, ctx, "pngcrush")?;
        } else {
            let args = policy.copypng_args(src, dst);
            run_direct_tool_ctx(&copypng, &args, None, ctx, "copypng")?;
        }
        if !dst.is_file() {
            bail!(
                "CopyPNGFile failed to emit {} from {}",
                dst.display(),
                src.display()
            );
        }
        return Ok(());
    }
    clone_or_copy_entry(src, dst)
}

#[cfg(test)]
#[path = "png_copy_tests.rs"]
mod tests;
