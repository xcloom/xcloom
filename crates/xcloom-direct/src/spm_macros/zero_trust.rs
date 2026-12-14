//! Zero-trust SwiftPM manifest and source-tree security auditing.

use super::manifest::{
    is_spm_manifest_filename, lex_swift_manifest_surface_and_strings,
    list_confined_spm_manifests_in_dir, SwiftSurfaceTok,
};
use super::resolved::{
    discover_and_parse_package_resolved, parse_package_swift_dependencies,
    resolve_remote_spm_checkout_dir,
};
use super::MAX_PACKAGE_SCAN_DEPTH;
use crate::pbxproj_build::{
    contains_compiler_plugin_or_macro_flag, ensure_path_confined_to_source_root,
};
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn is_safe_macho_rpath_token(tok: &str) -> bool {
    let prefix_ok = tok == "@rpath"
        || tok.starts_with("@rpath/")
        || tok == "@executable_path"
        || tok.starts_with("@executable_path/")
        || tok == "@loader_path"
        || tok.starts_with("@loader_path/");
    if !prefix_ok {
        return false;
    }
    let rel = &tok[1..];
    !rel.contains('\\')
        && !rel.contains('@')
        && !rel
            .split('/')
            .any(|seg| seg.to_ascii_lowercase().ends_with(".rsp"))
}

/// Return `true` if `s` contains any `@<file>` response-file argument (direct `@...` or wrapped
/// in `-Wl,@...` / `-Wa,@...` / `-Wp,@...` or chained `-Xfrontend=` / `-Xcc=` / `-Xclang=` /
/// `-Xswiftc=` / `-Xlinker=` prefixes).
pub fn contains_response_file_arg(s: &str) -> bool {
    let tokens: Vec<&str> = s
        .split_whitespace()
        .map(|t| t.trim_matches(|c| c == '"' || c == '\''))
        .collect();
    for (idx, raw_tok) in tokens.iter().enumerate() {
        let mut tok = *raw_tok;
        loop {
            let low = tok.to_ascii_lowercase();
            let strip = if low.starts_with("-xfrontend=") {
                Some("-xfrontend=".len())
            } else if low.starts_with("-xcc=") {
                Some("-xcc=".len())
            } else if low.starts_with("-xclang=") {
                Some("-xclang=".len())
            } else if low.starts_with("-xswiftc=") {
                Some("-xswiftc=".len())
            } else if low.starts_with("-xlinker=") {
                Some("-xlinker=".len())
            } else {
                None
            };
            if let Some(n) = strip {
                tok = tok[n..].trim().trim_matches(|c| c == '"' || c == '\'');
            } else {
                break;
            }
        }
        let lower = tok.to_ascii_lowercase();
        let prev_is_rpath = idx > 0 && {
            let mut pl = tokens[idx - 1].to_ascii_lowercase();
            while let Some(r) = pl
                .strip_prefix("-xfrontend=")
                .or_else(|| pl.strip_prefix("-xlinker="))
                .or_else(|| pl.strip_prefix("-xswiftc="))
            {
                pl = r.trim().to_string();
            }
            matches!(
                pl.as_str(),
                "-rpath" | "-install_name" | "-dylib_install_name"
            )
        };
        if tok.starts_with('@') && !(prev_is_rpath && is_safe_macho_rpath_token(tok)) {
            return true;
        }
        let driver_comma = if lower.starts_with("-wl,") {
            Some((true, &tok[4..]))
        } else if lower.starts_with("-wa,") || lower.starts_with("-wp,") {
            Some((false, &tok[4..]))
        } else {
            None
        };
        if let Some((is_wl, rest)) = driver_comma {
            let parts: Vec<&str> = rest.split(',').collect();
            for (p_idx, part) in parts.iter().enumerate() {
                let pt = part.trim().trim_matches(|c| c == '"' || c == '\'');
                if pt.starts_with('@') {
                    let part_after_rpath = is_wl
                        && p_idx > 0
                        && matches!(
                            parts[p_idx - 1].trim(),
                            "-rpath" | "-install_name" | "-dylib_install_name"
                        );
                    if !(part_after_rpath && is_safe_macho_rpath_token(pt)) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Pure-Rust lexical scanner that detects `.macro(...)`, `.plugin(...)`, `.unsafeFlags(...)`, or
/// compiler plugin / `@response` flags inside string literals in a `Package.swift` /
/// `Package@swift-*.swift` string, resilient to comments (`//`, nested `/* ... */`), strings
/// (`"..."`, `"""..."""`, `#"..."#`), string interpolations (`"\(...)"`, `#"\#(...)"#`), and
/// arbitrary whitespace/newlines — failing CLOSED on unterminated comments/strings/interpolations.
pub fn scan_manifest_for_untrusted_targets(manifest: &str) -> Option<&'static str> {
    let (tokens, string_literals, unterminated) = lex_swift_manifest_surface_and_strings(manifest);
    if unterminated {
        return Some("unterminated Swift comment, string literal, or interpolation");
    }
    for win in tokens.windows(3) {
        if let [SwiftSurfaceTok::Dot, SwiftSurfaceTok::Ident(id), SwiftSurfaceTok::LParen] = win {
            if *id == "macro" {
                return Some(".macro(...)");
            }
            if *id == "plugin" {
                return Some(".plugin(...)");
            }
            if *id == "unsafeFlags" {
                return Some(".unsafeFlags(...)");
            }
        }
        if let [SwiftSurfaceTok::Ident("Foundation"), SwiftSurfaceTok::Dot, SwiftSurfaceTok::Ident("Process")] =
            win
        {
            return Some("Foundation.Process");
        }
    }
    for win in tokens.windows(2) {
        if let [SwiftSurfaceTok::Ident("Process"), SwiftSurfaceTok::LParen] = win {
            return Some("Process(...)");
        }
    }
    for tok in &tokens {
        if let SwiftSurfaceTok::Ident(id) = tok {
            if *id == "NSTask" {
                return Some("NSTask");
            }
            if *id == "posix_spawn" || *id == "posix_spawnp" {
                return Some("posix_spawn");
            }
        }
    }
    for lit in &string_literals {
        if contains_compiler_plugin_or_macro_flag(lit) || contains_response_file_arg(lit) {
            return Some("compiler plugin or @response flag in string literal");
        }
    }
    None
}

/// Pure-Rust static zero-trust inspector for SwiftPM trees when `allow_untrusted_plugins == false`.
///
/// Runs BEFORE any `swift package dump-package` or `swift build` subprocess can be spawned:
/// - Walks `root_pkg_dir`, all nested subdirectories (`Packages/**/Package*.swift` up to
///   `MAX_PACKAGE_SCAN_DEPTH = 24`, failing CLOSED on deeper trees or `read_dir` errors), all
///   `.package(path: ...)` references, and any pre-fetched remote checkouts (`Package.resolved`).
/// - Inspects BOTH `Package.swift` AND all version-specific `Package@swift-*.swift` manifests.
/// - Fails CLOSED if any manifest is a symlink or exceeds `MAX_PACKAGE_SWIFT_BYTES` (2 MiB).
/// - Fails CLOSED if any manifest declares `.macro(...)`, `.plugin(...)`, `.unsafeFlags(...)`, or
///   contains compiler plugin / `@response` flags in string literals.
/// - Fails CLOSED if any nested `.xcodeproj` or `.xcworkspace` container is present inside the
///   scanned SwiftPM package tree (when `reject_xcode_containers` is true).
pub fn enforce_zero_trust_spm_tree(
    root_pkg_dir: &Path,
    confine_root: &Path,
    work_root: Option<&Path>,
    reject_xcode_containers: bool,
) -> Result<()> {
    ensure_path_confined_to_source_root(root_pkg_dir, confine_root, "SwiftPM root")?;

    let mut visited_pkg_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut visited_scan_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut queue: Vec<(PathBuf, PathBuf)> =
        vec![(root_pkg_dir.to_path_buf(), confine_root.to_path_buf())];

    // Discover all nested `Package.swift` / `Package@swift-*.swift` manifests & reject `.xcodeproj`/`.xcworkspace`
    discover_nested_spm_dirs_and_containers(
        root_pkg_dir,
        confine_root,
        reject_xcode_containers,
        0,
        &mut visited_scan_dirs,
        &mut queue,
    )?;

    if let Some(w) = work_root
        && let Ok(pins) = discover_and_parse_package_resolved(root_pkg_dir, None, Some(w))
    {
        for pin in &pins {
            let key = if !pin.location.is_empty() {
                pin.location.as_str()
            } else {
                pin.identity.as_str()
            };
            if let Some(found) = resolve_remote_spm_checkout_dir(key, root_pkg_dir, w)? {
                queue.push(found);
            }
        }
    }

    let mut head = 0usize;
    while head < queue.len() {
        let (pkg_dir, cur_confine) = queue[head].clone();
        head += 1;
        let canon = fs::canonicalize(&pkg_dir).unwrap_or_else(|_| pkg_dir.clone());
        if !visited_pkg_dirs.insert(canon) {
            continue;
        }

        // Also inspect subdirectories of any newly queued `.package(path: ...)` or checkout dir.
        // The root was already scanned above with the caller's `reject_xcode_containers`
        // (an `.xcodeproj` build legitimately has its project next to the sources).
        let is_root = pkg_dir == root_pkg_dir;
        let mut sub_visited: BTreeSet<PathBuf> = BTreeSet::new();
        discover_nested_spm_dirs_and_containers(
            &pkg_dir,
            &cur_confine,
            if is_root {
                reject_xcode_containers
            } else {
                true
            },
            0,
            &mut sub_visited,
            &mut queue,
        )?;

        let manifests = list_confined_spm_manifests_in_dir(&pkg_dir, &cur_confine)?;
        if manifests.is_empty() {
            continue;
        }

        for (mpath, raw) in &manifests {
            if let Some(forbidden_kind) = scan_manifest_for_untrusted_targets(raw) {
                bail!(
                "refusing SwiftPM manifest '{}': untrusted {} is forbidden when allow_untrusted_plugins=false",
                mpath.display(),
                forbidden_kind
            );
            }

            let (local_deps, remote_urls) = parse_package_swift_dependencies(raw, &pkg_dir);
            for sub_local in local_deps {
                ensure_path_confined_to_source_root(
                    &sub_local,
                    &cur_confine,
                    "SwiftPM .package(path:) dependency",
                )?;
                let sub_manifests = list_confined_spm_manifests_in_dir(&sub_local, &cur_confine)?;
                if sub_manifests.is_empty() {
                    bail!(
                    "SwiftPM .package(path:) dependency '{}' contains no Package.swift or Package@swift-*.swift under allow_untrusted_plugins=false",
                    sub_local.display()
                );
                }
                queue.push((sub_local, cur_confine.clone()));
            }
            if let Some(w) = work_root {
                for url in remote_urls {
                    if let Some(found) = resolve_remote_spm_checkout_dir(&url, root_pkg_dir, w)? {
                        queue.push(found);
                    }
                }
            }
        }
    }

    Ok(())
}

fn discover_nested_spm_dirs_and_containers(
    dir: &Path,
    confine_root: &Path,
    reject_xcode_containers: bool,
    depth: usize,
    visited_scan_dirs: &mut BTreeSet<PathBuf>,
    queue: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<()> {
    if depth > MAX_PACKAGE_SCAN_DEPTH {
        bail!(
        "SwiftPM directory nesting exceeds MAX_PACKAGE_SCAN_DEPTH ({MAX_PACKAGE_SCAN_DEPTH}) at '{}' under allow_untrusted_plugins=false",
        dir.display()
    );
    }
    let canon_dir = fs::canonicalize(dir).with_context(|| {
        format!(
            "canonicalizing directory '{}' during zero-trust SwiftPM scan",
            dir.display()
        )
    })?;
    if !visited_scan_dirs.insert(canon_dir) {
        return Ok(());
    }
    let entries = fs::read_dir(dir).with_context(|| {
        format!(
            "reading directory '{}' during zero-trust SwiftPM scan",
            dir.display()
        )
    })?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry_res in entries {
        let entry = entry_res.with_context(|| {
            format!(
                "reading directory entry inside '{}' during zero-trust SwiftPM scan",
                dir.display()
            )
        })?;
        paths.push(entry.path());
    }
    paths.sort();

    for p in paths {
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.eq_ignore_ascii_case(".git") {
            continue;
        }
        let smeta = fs::symlink_metadata(&p)
            .with_context(|| format!("stat '{}' during zero-trust SwiftPM scan", p.display()))?;
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if reject_xcode_containers && (ext == "xcodeproj" || ext == "xcworkspace") {
            bail!(
            "nested Xcode container '{}' is forbidden inside SwiftPM package under allow_untrusted_plugins=false",
            p.display()
        );
        }
        if is_spm_manifest_filename(fname) {
            if smeta.file_type().is_symlink() {
                bail!(
                    "refusing symlinked SwiftPM manifest '{}' under allow_untrusted_plugins=false",
                    p.display()
                );
            }
            ensure_path_confined_to_source_root(&p, confine_root, "nested SwiftPM manifest")?;
            queue.push((dir.to_path_buf(), confine_root.to_path_buf()));
            continue;
        }
        if smeta.file_type().is_symlink() {
            let canon_root = fs::canonicalize(confine_root).with_context(|| {
                format!(
                    "canonicalizing confine_root '{}' during zero-trust SwiftPM scan",
                    confine_root.display()
                )
            })?;
            let canon_target = fs::canonicalize(&p).with_context(|| {
                format!(
                "broken or unresolvable symlink '{}' encountered during zero-trust SwiftPM scan",
                p.display()
            )
            })?;
            if !canon_target.starts_with(&canon_root) {
                bail!(
                "symlink '{}' resolves outside confine_root '{}' ('{}') under allow_untrusted_plugins=false",
                p.display(),
                canon_root.display(),
                canon_target.display()
            );
            }
            if let Ok(rel_in_root) = canon_target.strip_prefix(&canon_root)
                && rel_in_root.components().any(|c| {
                    c.as_os_str()
                        .to_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case(".git"))
                })
            {
                bail!(
                    "symlink '{}' resolves inside .git directory under allow_untrusted_plugins=false",
                    p.display()
                );
            }
            if canon_target.is_dir() {
                discover_nested_spm_dirs_and_containers(
                    &canon_target,
                    confine_root,
                    reject_xcode_containers,
                    depth + 1,
                    visited_scan_dirs,
                    queue,
                )?;
            }
            continue;
        }
        if smeta.is_dir() {
            discover_nested_spm_dirs_and_containers(
                &p,
                confine_root,
                reject_xcode_containers,
                depth + 1,
                visited_scan_dirs,
                queue,
            )?;
        }
    }
    Ok(())
}
