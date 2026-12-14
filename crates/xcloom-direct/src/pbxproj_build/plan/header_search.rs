//! `HEADER_SEARCH_PATHS` token handling, recursive header roots, and local SwiftPM
//! discovery inside synchronized folders.

use super::{
    ensure_path_confined_to_source_root, ensure_single_path_confined_to_source_root,
    resolve_relative_to_root, split_shell_words, substitute_build_variables, ResolvedPbxTarget,
};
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

/// Virtual canonical path prefix representing a `HEADER_SEARCH_PATHS` entry of the form
/// `$(BUILD_DIR)/../../SourcePackages/(checkouts|artifacts)/<rel>`. Remapped at compile time to
/// XCLoom's confined SwiftPM `SourcePackages` root via [`remap_header_search_dir`].
pub const VIRTUAL_SOURCE_PACKAGES_PREFIX: &str = "/__xcloom_source_packages__";

/// Parse an Xcode DerivedData-relative SwiftPM checkout/artifact header search path token such as
/// `$(BUILD_DIR)/../../SourcePackages/checkouts/realm-swift/include` or
/// `${BUILD_DIR}/../../../../../SourcePackages/checkouts/GRDB.swift/Sources/GRDBSQLite`.
///
/// Only accepts `$(BUILD_DIR)` / `${BUILD_DIR}` / `$(SYMROOT)` / `${SYMROOT}` /
/// `$(BUILT_PRODUCTS_DIR)` / `${BUILT_PRODUCTS_DIR}` / `$(CONFIGURATION_BUILD_DIR)` /
/// `${CONFIGURATION_BUILD_DIR}` followed by one or more `..` hops into
/// `SourcePackages/(checkouts|artifacts)/<confined normal subpath>`. Any `..`, `.`, empty segment,
/// or variable token after `SourcePackages/` returns `None` so confinement rejects it fail-closed.
pub fn parse_derived_source_packages_header_token(raw_tok: &str) -> Option<PathBuf> {
    let trimmed = raw_tok.trim();
    const PREFIXES: &[&str] = &[
        "$(BUILD_DIR)/",
        "${BUILD_DIR}/",
        "$(SYMROOT)/",
        "${SYMROOT}/",
        "$(BUILT_PRODUCTS_DIR)/",
        "${BUILT_PRODUCTS_DIR}/",
        "$(CONFIGURATION_BUILD_DIR)/",
        "${CONFIGURATION_BUILD_DIR}/",
    ];
    let rest = PREFIXES
        .iter()
        .find_map(|prefix| trimmed.strip_prefix(prefix))?;
    let mut segs = rest.split('/').peekable();
    let mut parent_hops = 0usize;
    while let Some(&seg) = segs.peek() {
        if seg == ".." {
            parent_hops += 1;
            segs.next();
        } else if seg == "." || seg.is_empty() {
            segs.next();
        } else {
            break;
        }
    }
    if parent_hops == 0 {
        return None;
    }
    if segs.next() != Some("SourcePackages") {
        return None;
    }
    let kind = segs.next()?;
    if kind != "checkouts" && kind != "artifacts" {
        return None;
    }
    let mut out = PathBuf::from(VIRTUAL_SOURCE_PACKAGES_PREFIX).join(kind);
    let mut sub_count = 0usize;
    for seg in segs {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.contains("$(") || seg.contains("${") {
            return None;
        }
        out.push(seg);
        sub_count += 1;
    }
    (sub_count > 0).then_some(out)
}

/// Returns `true` when `p` is a canonical virtual `SourcePackages` header search path produced by
/// [`parse_derived_source_packages_header_token`].
pub fn is_safe_derived_source_packages_path(p: &Path) -> bool {
    let mut comps = p.components();
    if !matches!(comps.next(), Some(std::path::Component::RootDir)) {
        return false;
    }
    if !matches!(comps.next(), Some(std::path::Component::Normal(s)) if s == "__xcloom_source_packages__")
    {
        return false;
    }
    if !matches!(comps.next(), Some(std::path::Component::Normal(s)) if s == "checkouts" || s == "artifacts")
    {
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

/// Remap a `HEADER_SEARCH_PATHS` directory for compilation:
/// - Safe Apple SDK `/usr/include/...` paths map into `<sdk_path>/usr/include/...`.
/// - Safe virtual `/__xcloom_source_packages__/(checkouts|artifacts)/...` paths resolve inside
///   XCLoom's confined `source_packages_dirs` (plus `<source_root>/.build` /
///   `<source_root>/SourcePackages`), verifying confinement and omitting missing directories so
///   the virtual sentinel is never passed to compilers.
/// - All other paths are returned unchanged.
pub fn remap_header_search_dir(
    hd: &Path,
    sdk_path: &Path,
    source_root: &Path,
    source_packages_dirs: &[PathBuf],
) -> Option<PathBuf> {
    if is_safe_sdk_usr_include_path(hd) {
        return Some(remap_sdk_usr_include(hd, sdk_path));
    }
    if is_safe_derived_source_packages_path(hd) {
        let rel = hd.strip_prefix(VIRTUAL_SOURCE_PACKAGES_PREFIX).ok()?;
        let mut candidates: Vec<PathBuf> = source_packages_dirs.to_vec();
        for fallback in [
            source_root.join(".build"),
            source_root.join("SourcePackages"),
        ] {
            let is_real_dir = fs::symlink_metadata(&fallback)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir());
            if is_real_dir
                && ensure_single_path_confined_to_source_root(
                    &fallback,
                    source_root,
                    "SourcePackages HEADER_SEARCH_PATHS fallback",
                )
                .is_ok()
                && !candidates.contains(&fallback)
            {
                candidates.push(fallback);
            }
        }
        for sp_dir in &candidates {
            if !sp_dir.is_dir() {
                continue;
            }
            let cand = sp_dir.join(rel);
            if cand.is_dir()
                && ensure_single_path_confined_to_source_root(
                    &cand,
                    sp_dir,
                    "SourcePackages HEADER_SEARCH_PATHS",
                )
                .is_ok()
            {
                return Some(cand);
            }
        }
        return None;
    }
    Some(hd.to_path_buf())
}

/// Remap a safe Apple SDK system include path such as `/usr/include/libxml2` into
/// `<sdk_path>/usr/include/...` so host `/usr/include` is never leaked into iOS/Simulator compiles;
/// returns `hd` unchanged for all other paths.
pub fn remap_sdk_usr_include(hd: &Path, sdk_path: &Path) -> PathBuf {
    if is_safe_sdk_usr_include_path(hd) {
        hd.strip_prefix("/")
            .map(|rel| sdk_path.join(rel))
            .unwrap_or_else(|_| hd.to_path_buf())
    } else {
        hd.to_path_buf()
    }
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

    let hdr_p = if let Some(sp_virtual) = parse_derived_source_packages_header_token(trimmed) {
        sp_virtual
    } else {
        let p = resolve_relative_to_root(source_root, trimmed);
        if !is_safe_sdk_usr_include_path(&p) {
            ensure_single_path_confined_to_source_root(&p, confine_root, "HEADER_SEARCH_PATHS")?;
        }
        p
    };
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

/// Partition `effective_header_dirs` into `(angle_include_dirs, quote_only_dirs)` matching
/// Xcode's `HEADER_SEARCH_PATHS`, `USER_HEADER_SEARCH_PATHS`, `ALWAYS_SEARCH_USER_PATHS`, and
/// project-headermap semantics:
///
/// - When `ALWAYS_SEARCH_USER_PATHS = YES`, all directories remain angle/system (`-I`).
/// - Otherwise (`ALWAYS_SEARCH_USER_PATHS = NO` or unset, Xcode's default):
///   - Directories not originating in `target.header_search_dirs` (SPM public include dirs,
///     dependency target exported headers, generated `-Swift.h`/`momc`/`coremlc`/`intentbuilderc`
///     dirs) and directories outside `source_root` (SDK-remapped `/usr/include/...`, monorepo
///     siblings, `SourcePackages/checkouts/...`) stay `-I`.
///   - Explicit `HEADER_SEARCH_PATHS` directories (including `/**` recursive expansions),
///     `public_headers` / `private_headers` / `modulemap_file` parent directories, and any
///     directory containing `module.modulemap` / `module.map` stay `-I`.
///   - Implicit project/phase/sync header directories and `USER_HEADER_SEARCH_PATHS` entries
///     move to `quote_only_dirs` (`-iquote` for Clang, `-Xcc -iquote -Xcc` for Swift),
///     preventing vendored shims (`stdint.h`, `stdbool.h`, etc.) from shadowing Darwin SDK
///     `<...>` headers while keeping `#include "..."` working.
pub fn partition_header_search_dirs(
    target: &ResolvedPbxTarget,
    source_root: &Path,
    effective_header_dirs: &[PathBuf],
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    if crate::pbxproj_build::setting_values::boolean_opt(
        &target.build_settings,
        "ALWAYS_SEARCH_USER_PATHS",
    ) == Some(true)
    {
        return (effective_header_dirs.to_vec(), Vec::new());
    }

    let target_own_dirs: std::collections::BTreeSet<&Path> = target
        .header_search_dirs
        .iter()
        .map(PathBuf::as_path)
        .collect();

    let target_src_root = target
        .build_settings
        .get("SRCROOT")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| source_root.to_path_buf());

    let mut explicit_angle_dirs: std::collections::BTreeSet<PathBuf> =
        std::collections::BTreeSet::new();
    if let Some(raw_hdr_paths) = target.build_settings.get("HEADER_SEARCH_PATHS") {
        let expanded = substitute_build_variables(raw_hdr_paths, &target.build_settings);
        let mut expanded_dirs: Vec<PathBuf> = Vec::new();
        for tok in split_shell_words(&expanded) {
            let trimmed = tok.trim();
            if trimmed.is_empty() || trimmed == "$(inherited)" {
                continue;
            }
            let no_trailing = trimmed.trim_end_matches('/');
            let recursive_base = if no_trailing == "**" {
                Some(".")
            } else {
                no_trailing
                    .strip_suffix("/**")
                    .filter(|prefix| !prefix.is_empty())
            };
            if let Some(base_str) = recursive_base {
                let base_dir = resolve_relative_to_root(&target_src_root, base_str);
                expanded_dirs.push(base_dir.clone());
                if base_dir.is_dir() {
                    let mut added = 0usize;
                    let mut truncated = false;
                    expand_recursive_header_dirs_inner(
                        &base_dir,
                        None,
                        0,
                        &mut added,
                        &mut truncated,
                        &mut expanded_dirs,
                    );
                }
            } else {
                expanded_dirs.push(resolve_relative_to_root(&target_src_root, trimmed));
            }
        }
        explicit_angle_dirs.extend(expanded_dirs);
    }
    for hdr in target
        .public_headers
        .iter()
        .chain(target.private_headers.iter())
        .chain(target.modulemap_file.iter())
    {
        if let Some(parent) = hdr.parent() {
            explicit_angle_dirs.insert(parent.to_path_buf());
        }
    }

    let mut angle_dirs: Vec<PathBuf> = Vec::new();
    let mut quote_dirs: Vec<PathBuf> = Vec::new();
    for hd in effective_header_dirs {
        let is_angle = !target_own_dirs.contains(hd.as_path())
            || !hd.starts_with(source_root)
            || explicit_angle_dirs.contains(hd)
            || hd.join("module.modulemap").is_file()
            || hd.join("module.map").is_file();
        if is_angle {
            angle_dirs.push(hd.clone());
        } else {
            quote_dirs.push(hd.clone());
        }
    }
    (angle_dirs, quote_dirs)
}
