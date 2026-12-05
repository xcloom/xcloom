//! `HEADER_SEARCH_PATHS` token handling, recursive header roots, and local SwiftPM
//! discovery inside synchronized folders.

use super::*;
use crate::spm_macros::dir_has_any_spm_manifest;
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_RECURSIVE_HEADER_SEARCH_DEPTH: usize = 16;
const MAX_RECURSIVE_HEADER_SEARCH_DIRS: usize = 512;

fn is_skipped_recursive_header_dir_name(name: &str) -> bool {
    name.starts_with('.')
        || matches!(name, "Pods" | "node_modules" | "build" | "DerivedData")
        || name.ends_with(".xcassets")
        || name.ends_with(".xcodeproj")
        || name.ends_with(".xcworkspace")
        || name.ends_with(".lproj")
        || name.ends_with(".framework")
        || name.ends_with(".xcframework")
}

/// Resolve a single `HEADER_SEARCH_PATHS` token (including Xcode's recursive `/**` suffix),
/// enforce `confine_root`, and push deterministic deduplicated directories into `out`.
///
/// For recursive `/**` entries, performs ONE single bounded walk skipping symlinks and excluded
/// directories (`.git`, `.build`, `Pods`, `node_modules`, `build`, `DerivedData`, etc.), checking
/// confinement per visited directory without failing on unrelated skipped folders, and appends a
/// diagnostic to `diagnostics` if the 512-directory cap is reached.
pub(super) fn discover_local_spm_packages_in_sync_root(
    dir: &Path,
    confine_root: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) {
    if depth > 2 || !dir.is_dir() {
        return;
    }
    if ensure_path_confined_to_source_root(dir, confine_root, "synchronized SwiftPM root").is_err()
    {
        return;
    }
    if dir_has_any_spm_manifest(dir) {
        if !out.contains(&dir.to_path_buf()) {
            out.push(dir.to_path_buf());
        }
        return;
    }
    if depth == 2 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut subs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    subs.sort();
    for sub in subs {
        let Ok(meta) = fs::symlink_metadata(&sub) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Some(name) = sub.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with('.')
            || name == "Pods"
            || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(name)
            || name.ends_with(".xcodeproj")
            || name.ends_with(".xcworkspace")
            || name.ends_with(".xcassets")
            || name.ends_with(".framework")
            || name.ends_with(".xcframework")
            || name.ends_with(".bundle")
        {
            continue;
        }
        discover_local_spm_packages_in_sync_root(&sub, confine_root, depth + 1, out);
    }
}

pub fn push_header_search_path_token(
    raw_tok: &str,
    source_root: &Path,
    confine_root: &Path,
    out: &mut Vec<PathBuf>,
    diagnostics: Option<&mut Vec<String>>,
) -> Result<()> {
    let _pushed = push_header_search_path_token_tracked(
        raw_tok,
        source_root,
        confine_root,
        out,
        diagnostics,
    )?;
    Ok(())
}

/// Returns true for canonical Apple SDK system include subdirectories such as
/// `/usr/include/libxml2` (which Xcode resolves inside `$(SDKROOT)/usr/include/...`).
/// Rejects bare `/usr/include`, any `..` / `.` component, and every other host directory.
pub fn is_safe_sdk_usr_include_path(p: &Path) -> bool {
    let mut comps = p.components();
    if !matches!(comps.next(), Some(std::path::Component::RootDir)) {
        return false;
    }
    if !matches!(comps.next(), Some(std::path::Component::Normal(s)) if s == "usr") {
        return false;
    }
    if !matches!(comps.next(), Some(std::path::Component::Normal(s)) if s == "include") {
        return false;
    }
    let mut sub_count = 0usize;
    for c in comps {
        if matches!(c, std::path::Component::Normal(_)) {
            sub_count += 1;
        } else {
            return false;
        }
    }
    sub_count > 0
}

pub(super) fn push_header_search_path_token_tracked(
    raw_tok: &str,
    source_root: &Path,
    confine_root: &Path,
    out: &mut Vec<PathBuf>,
    diagnostics: Option<&mut Vec<String>>,
) -> Result<Option<PathBuf>> {
    let trimmed = raw_tok.trim();
    if trimmed.is_empty() || trimmed == "$(inherited)" {
        return Ok(None);
    }
    let no_trailing = trimmed.trim_end_matches('/');
    let recursive_base = if no_trailing == "**" {
        Some(".")
    } else if let Some(prefix) = no_trailing.strip_suffix("/**") {
        if prefix.is_empty() {
            // `/**` would mean filesystem root; let confinement reject it cleanly.
            Some("/")
        } else {
            Some(prefix)
        }
    } else {
        None
    };

    if let Some(base_str) = recursive_base {
        let base_dir = resolve_relative_to_root(source_root, base_str);
        let canon_root = ensure_single_path_confined_to_source_root(
            &base_dir,
            confine_root,
            "HEADER_SEARCH_PATHS",
        )?;
        if !out.contains(&base_dir) {
            out.push(base_dir.clone());
        }
        if base_dir.is_dir() {
            let mut added = 0usize;
            let mut truncated = false;
            expand_recursive_header_dirs_inner(
                &base_dir,
                canon_root.as_deref(),
                0,
                &mut added,
                &mut truncated,
                out,
            );
            if truncated && let Some(diags) = diagnostics {
                diags.push(format!(
                        "HEADER_SEARCH_PATHS recursive entry '{trimmed}' reached the {MAX_RECURSIVE_HEADER_SEARCH_DIRS}-directory cap; remaining subdirectories were omitted"
                    ));
            }
        }
        return Ok(Some(base_dir));
    }

    let hdr_p = resolve_relative_to_root(source_root, trimmed);
    if !is_safe_sdk_usr_include_path(&hdr_p) {
        ensure_single_path_confined_to_source_root(&hdr_p, confine_root, "HEADER_SEARCH_PATHS")?;
    }
    if !out.contains(&hdr_p) {
        out.push(hdr_p);
    }
    Ok(None)
}

fn expand_recursive_header_dirs_inner(
    dir: &Path,
    canon_root: Option<&Path>,
    depth: usize,
    added: &mut usize,
    truncated: &mut bool,
    out: &mut Vec<PathBuf>,
) {
    if depth >= MAX_RECURSIVE_HEADER_SEARCH_DEPTH || *truncated {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if is_skipped_recursive_header_dir_name(name) {
            continue;
        }
        let Ok(sm) = fs::symlink_metadata(&child) else {
            continue;
        };
        if sm.file_type().is_symlink() || !sm.file_type().is_dir() {
            continue;
        }
        if let Some(cr) = canon_root {
            let Ok(canon_child) = fs::canonicalize(&child) else {
                continue;
            };
            if !canon_child.starts_with(cr) {
                continue;
            }
        }
        if *added >= MAX_RECURSIVE_HEADER_SEARCH_DIRS {
            *truncated = true;
            return;
        }
        if !out.contains(&child) {
            out.push(child.clone());
            *added += 1;
        }
        expand_recursive_header_dirs_inner(&child, canon_root, depth + 1, added, truncated, out);
        if *truncated {
            return;
        }
    }
}
