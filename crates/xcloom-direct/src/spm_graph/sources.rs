//! Canonical SwiftPM target source and resource enumeration.
//!
//! Single owner reused by both the full SwiftPM graph loader (`spm_graph/graph.rs`) and
//! confined local-manifest parsing (`pbxproj_build/spm_manifest.rs`) so root-manifest
//! exclusion (`Package.swift`, `Package@*.swift`), `exclude:` paths, explicit `sources:`
//! overrides, symlink-cycle / confinement enforcement, and implicit/processed resource
//! discovery stay identical everywhere.

use crate::pbxproj_build::{
    classify_build_file, ensure_path_confined_to_source_root, FileIssues, PbxResourceItem,
    PbxSourceFile, SourceLanguage,
};
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Remove redundant `.` (`Component::CurDir`) segments while preserving `..` so path
/// confinement checks remain untouched.
pub(crate) fn strip_curdir_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut had_curdir = false;
    for comp in path.components() {
        match comp {
            Component::CurDir => had_curdir = true,
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() && had_curdir {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Join `base` and `rel` and collapse redundant `.` segments (e.g. `path: "."` becomes `base`).
pub(crate) fn join_spm_rel(base: &Path, rel: &str) -> PathBuf {
    strip_curdir_components(&base.join(rel))
}

/// SwiftPM's predefined default source roots (`TargetSourcesBuilder.predefinedSourceDirectories`),
/// searched in SwiftPM's exact order when a target omits `path:`.
const PREDEFINED_SPM_SOURCE_ROOTS: &[&str] = &["Sources", "Source", "src", "srcs"];

/// Resolve the default directory for a SwiftPM target omitting an explicit `path:`, honoring
/// SwiftPM's predefined source roots (`Sources`, `Source`, `src`, `srcs`) for regular/executable/
/// macro/system targets, `Plugins` for plugin targets, and `Tests` for test targets.
pub(crate) fn resolve_default_spm_target_dir(
    pkg_dir: &Path,
    target_name: &str,
    is_plugin: bool,
    is_test: bool,
    single_target_in_kind: bool,
) -> PathBuf {
    if is_plugin {
        let named = pkg_dir.join("Plugins").join(target_name);
        return if named.is_dir() {
            named
        } else {
            pkg_dir.join("Plugins")
        };
    }
    if is_test {
        let named = pkg_dir.join("Tests").join(target_name);
        if named.is_dir() || !single_target_in_kind {
            return named;
        }
        let flat = pkg_dir.join("Tests");
        return if flat.is_dir() { flat } else { named };
    }
    for root in PREDEFINED_SPM_SOURCE_ROOTS {
        let named = pkg_dir.join(root).join(target_name);
        if named.is_dir() {
            return named;
        }
    }
    if single_target_in_kind {
        for root in PREDEFINED_SPM_SOURCE_ROOTS {
            let flat = pkg_dir.join(root);
            if flat.is_dir() {
                return flat;
            }
        }
    }
    pkg_dir.join("Sources").join(target_name)
}

/// Return `true` when `path` is a SwiftPM manifest file (`Package.swift` or `Package@*.swift`,
/// matching SwiftPM's `TargetSourcesBuilder` case-sensitive exclusion) sitting directly at
/// `package_root`.
///
/// When a target sets `path: "."`, package-root manifests are unconditionally excluded from
/// target sources (even if named in `sources:`), whereas nested files such as
/// `Sub/Package.swift` remain ordinary Swift sources.
pub(crate) fn is_package_root_manifest_file(path: &Path, package_root: &Path) -> bool {
    let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let is_manifest_name =
        fname == "Package.swift" || (fname.starts_with("Package@") && fname.ends_with(".swift"));
    if !is_manifest_name {
        return false;
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let norm_parent = strip_curdir_components(parent);
    let norm_root = strip_curdir_components(package_root);
    if norm_parent == norm_root {
        return true;
    }
    matches!(
        (fs::canonicalize(&norm_parent), fs::canonicalize(&norm_root)),
        (Ok(cp), Ok(cr)) if cp == cr
    )
}

fn is_excluded(path: &Path, excludes: &[PathBuf]) -> bool {
    excludes.iter().any(|ex| path == ex || path.starts_with(ex))
}

fn ensure_confined_canonical(
    path: &Path,
    canon_confine_root: &Path,
    label: &str,
) -> Result<PathBuf> {
    let canon = fs::canonicalize(path).with_context(|| {
        format!(
            "resolving {label} path '{}' within package root",
            path.display()
        )
    })?;
    if !canon.starts_with(canon_confine_root) {
        bail!(
            "{label} '{}' resolves outside package root '{}' (resolved: '{}')",
            path.display(),
            canon_confine_root.display(),
            canon.display()
        );
    }
    Ok(canon)
}

fn check_symlink_confined_if_symlink(
    path: &Path,
    canon_confine_root: &Path,
    label: &str,
) -> Result<()> {
    let Ok(smeta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if smeta.file_type().is_symlink() {
        let _ = ensure_confined_canonical(path, canon_confine_root, label)?;
    }
    Ok(())
}

struct SpmProcessedResourceCtx<'a> {
    canon_confine_root: &'a Path,
    exclude_paths: &'a [PathBuf],
}

/// Collect resources declared under a `.process(...)` SwiftPM resource rule, enforcing package
/// confinement, `exclude:` path filtering, cycle-safe directory traversal, and Linux
/// `unsupported_inputs` reporting.
pub(crate) fn collect_processed_spm_resources(
    path: &Path,
    confine_root: &Path,
    exclude_paths: &[PathBuf],
    out: &mut Vec<PbxResourceItem>,
    core_data_models: &mut Vec<PathBuf>,
    core_data_mapping_models: &mut Vec<PathBuf>,
    linux_issues: Option<&mut FileIssues<'_>>,
) -> Result<()> {
    let norm_path = strip_curdir_components(path);
    if !norm_path.exists() || is_excluded(&norm_path, exclude_paths) {
        return Ok(());
    }
    let canon_confine_root = fs::canonicalize(confine_root).with_context(|| {
        format!(
            "canonicalizing SwiftPM confine root '{}'",
            confine_root.display()
        )
    })?;
    let ctx = SpmProcessedResourceCtx {
        canon_confine_root: &canon_confine_root,
        exclude_paths,
    };
    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    collect_processed_spm_resources_inner(
        &norm_path,
        &ctx,
        &mut visited_dirs,
        out,
        core_data_models,
        core_data_mapping_models,
        linux_issues,
    )
}

fn collect_processed_spm_resources_inner(
    path: &Path,
    ctx: &SpmProcessedResourceCtx<'_>,
    visited_dirs: &mut BTreeSet<PathBuf>,
    out: &mut Vec<PbxResourceItem>,
    core_data_models: &mut Vec<PathBuf>,
    core_data_mapping_models: &mut Vec<PathBuf>,
    mut linux_issues: Option<&mut FileIssues<'_>>,
) -> Result<()> {
    if !path.exists() || is_excluded(path, ctx.exclude_paths) {
        return Ok(());
    }
    check_symlink_confined_if_symlink(path, ctx.canon_confine_root, "SwiftPM processed resource")?;
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "xcdatamodeld" || ext == "xcdatamodel" {
        if let Some(issues) = linux_issues.as_deref_mut()
            && let Some(cat) = classify_build_file(path, None).linux_category()
        {
            issues.push(cat, path);
        }
        let pb = path.to_path_buf();
        if !core_data_models.contains(&pb) {
            core_data_models.push(pb);
        }
        return Ok(());
    }
    if ext == "xcmappingmodel" {
        if let Some(issues) = linux_issues.as_deref_mut()
            && let Some(cat) = classify_build_file(path, None).linux_category()
        {
            issues.push(cat, path);
        }
        let pb = path.to_path_buf();
        if !core_data_mapping_models.contains(&pb) {
            core_data_mapping_models.push(pb);
        }
        return Ok(());
    }
    if path.is_dir() {
        let canon_dir = ensure_confined_canonical(
            path,
            ctx.canon_confine_root,
            "SwiftPM processed resource dir",
        )?;
        if !visited_dirs.insert(canon_dir) {
            return Ok(());
        }
        if let Some(issues) = linux_issues.as_deref_mut()
            && let Some(cat) = classify_build_file(path, None).linux_category()
        {
            issues.push(cat, path);
            return Ok(());
        }
        if ext == "xcassets" {
            if !out.contains(&PbxResourceItem::XcAssets(path.to_path_buf())) {
                out.push(PbxResourceItem::XcAssets(path.to_path_buf()));
            }
            return Ok(());
        }
        // Swift-DocC documentation catalogs (`.docc`) are processed only by DocC, never copied
        // into runtime `.bundle` resources by SwiftPM or Xcode.
        if ext == "docc" {
            return Ok(());
        }
        if let Some(fname) = path.file_name().and_then(|s| s.to_str())
            && let Some(lang) = fname.strip_suffix(".lproj")
        {
            let mut children: Vec<PathBuf> = fs::read_dir(path)?
                .flatten()
                .map(|e| strip_curdir_components(&e.path()))
                .collect();
            children.sort();
            for child in children {
                if is_excluded(&child, ctx.exclude_paths) {
                    continue;
                }
                check_symlink_confined_if_symlink(
                    &child,
                    ctx.canon_confine_root,
                    "SwiftPM localized resource",
                )?;
                if child.is_file() {
                    if let Some(issues) = linux_issues.as_deref_mut()
                        && let Some(cat) = classify_build_file(&child, None).linux_category()
                    {
                        issues.push(cat, &child);
                    }
                    let item = PbxResourceItem::LocalizedFile {
                        lang: lang.to_string(),
                        path: child,
                    };
                    if !out.contains(&item) {
                        out.push(item);
                    }
                }
            }
            return Ok(());
        }
        let mut children: Vec<PathBuf> = fs::read_dir(path)?
            .flatten()
            .map(|e| strip_curdir_components(&e.path()))
            .collect();
        children.sort();
        for child in children {
            let name = child.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.starts_with('.')
                || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(name)
                || is_excluded(&child, ctx.exclude_paths)
            {
                continue;
            }
            collect_processed_spm_resources_inner(
                &child,
                ctx,
                visited_dirs,
                out,
                core_data_models,
                core_data_mapping_models,
                linux_issues.as_deref_mut(),
            )?;
        }
        return Ok(());
    }
    if let Some(issues) = linux_issues
        && let Some(cat) = classify_build_file(path, None).linux_category()
    {
        issues.push(cat, path);
    }
    if ext == "xcstrings" {
        let item = PbxResourceItem::XcStrings(path.to_path_buf());
        if !out.contains(&item) {
            out.push(item);
        }
    } else if path.is_file() {
        let item = PbxResourceItem::BundleFile(path.to_path_buf());
        if !out.contains(&item) {
            out.push(item);
        }
    }
    Ok(())
}

fn parse_leading_u32(segment: &str) -> Option<u32> {
    let digits: String = segment.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u32>().ok()
}

/// Parse a strict `(major, minor, patch)` Swift version tuple from strings like
/// `"Apple Swift version 6.4.2 (swiftlang-...)"`, `"Swift version 6.1-dev"`, `"5.3-beta"`, or
/// `"5.9.1"`. Rejects malformed numeric segments such as `"5.abc"`, `"5..9"`, or >3 version parts.
pub(crate) fn parse_swift_version_tuple(raw: &str) -> Option<(u32, u32, u32)> {
    let s = raw
        .find("version ")
        .map(|i| &raw[i + "version ".len()..])
        .unwrap_or(raw)
        .trim();
    let tok = s.split_whitespace().next().unwrap_or("");
    let ver_tok = tok.split_once('-').map(|(v, _)| v).unwrap_or(tok);
    if ver_tok.is_empty() {
        return None;
    }
    let parts: Vec<&str> = ver_tok.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut nums = [0u32; 3];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        nums[i] = part.parse().ok()?;
    }
    Some((nums[0], nums[1], nums[2]))
}

/// Parsed result of a SwiftPM manifest's leading `// swift-tools-version:` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ManifestToolsVersion {
    /// Valid `// swift-tools-version:` header (with raw token + `(major, minor, patch)`).
    /// Leading `//` and nested `/* ... */` comments are permitted only for tools-version `>= 6.0`,
    /// matching SwiftPM 6.4.2.
    Parsed { raw: String, tuple: (u32, u32, u32) },
    /// No `// swift-tools-version:` header before the first non-comment token (or EOF); SwiftPM
    /// defaults this to `3.1.0`.
    Missing,
    /// Malformed version specifier, tools-version `< 6.0` placed after leading comments,
    /// inline comment before `// swift-tools-version:` on the same line, or unterminated leading
    /// block comment.
    Malformed,
}

enum SwiftToolsHeader {
    Found {
        raw: String,
        had_preceding_comment: bool,
        at_line_start: bool,
    },
    Missing,
    UnterminatedComment,
}

fn strip_ascii_ci_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

fn find_swift_tools_version_header(raw: &str) -> SwiftToolsHeader {
    let s = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut had_preceding_comment = false;
    let mut at_line_start = true;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' | b'\r' => {
                at_line_start = true;
                i += 1;
            }
            b' ' | b'\t' => {
                i += 1;
            }
            b'/' if bytes[i..].starts_with(b"//") => {
                let mut line_end = i + 2;
                while line_end < bytes.len() && bytes[line_end] != b'\n' && bytes[line_end] != b'\r'
                {
                    line_end += 1;
                }
                let after_slashes = s[i + 2..line_end].trim_start();
                if let Some(after_kw) = strip_ascii_ci_prefix(after_slashes, "swift-tools-version")
                    .and_then(|rest| rest.trim_start().strip_prefix(':'))
                {
                    let before_trailer = after_kw.split(';').next().unwrap_or(after_kw).trim();
                    let ver = before_trailer
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .trim();
                    return SwiftToolsHeader::Found {
                        raw: ver.to_string(),
                        had_preceding_comment,
                        at_line_start,
                    };
                }
                had_preceding_comment = true;
                at_line_start = false;
                i = line_end;
            }
            b'/' if bytes[i..].starts_with(b"/*") => {
                let mut depth = 1usize;
                i += 2;
                while i < bytes.len() && depth > 0 {
                    if bytes[i..].starts_with(b"/*") {
                        depth += 1;
                        i += 2;
                    } else if bytes[i..].starts_with(b"*/") {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if depth != 0 {
                    return SwiftToolsHeader::UnterminatedComment;
                }
                had_preceding_comment = true;
                at_line_start = false;
            }
            _ => return SwiftToolsHeader::Missing,
        }
    }
    SwiftToolsHeader::Missing
}

/// Parse the leading `// swift-tools-version:` declaration from a SwiftPM manifest following
/// SwiftPM 6.4.2 rules (allowing leading blank lines universally and leading `//` or nested
/// `/* ... */` comment blocks on prior lines for tools-version `>= 6.0`).
pub(crate) fn parse_manifest_tools_version(raw: &str) -> ManifestToolsVersion {
    match find_swift_tools_version_header(raw) {
        SwiftToolsHeader::Missing => ManifestToolsVersion::Missing,
        SwiftToolsHeader::UnterminatedComment => ManifestToolsVersion::Malformed,
        SwiftToolsHeader::Found {
            raw,
            had_preceding_comment,
            at_line_start,
        } => {
            if !at_line_start {
                return ManifestToolsVersion::Malformed;
            }
            let Some(tuple) = parse_swift_version_tuple(&raw) else {
                return ManifestToolsVersion::Malformed;
            };
            if had_preceding_comment && tuple < (6, 0, 0) {
                return ManifestToolsVersion::Malformed;
            }
            ManifestToolsVersion::Parsed { raw, tuple }
        }
    }
}

/// Extract the tools-version token from the leading `// swift-tools-version:` header of a
/// `Package.swift` manifest, stripping any UTF-8 BOM, leading blank lines/comments, and official
/// SwiftPM `;` trailer comment (e.g. `// swift-tools-version: 5.9; The swift-tools-version...`).
pub(crate) fn extract_swift_tools_version(raw: &str) -> Option<String> {
    match find_swift_tools_version_header(raw) {
        SwiftToolsHeader::Found { raw, .. } if !raw.is_empty() => Some(raw),
        _ => None,
    }
}

/// Parse `(major, minor)` from a SwiftPM tools-version string (supporting patch and prerelease
/// suffixes such as `5.3.0` or `5.3-beta`). Returns `None` when `major` or an explicit `minor`
/// segment has no leading ASCII digits so callers fail safe instead of coercing malformed
/// versions to `0`.
pub(crate) fn parse_swift_tools_major_minor(ver: &str) -> Option<(u32, u32)> {
    let trimmed = ver.trim().trim_start_matches('v').trim_start_matches('V');
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split('.');
    let major = parse_leading_u32(parts.next()?)?;
    let minor = match parts.next() {
        Some(raw_minor) => parse_leading_u32(raw_minor)?,
        None => 0,
    };
    Some((major, minor))
}

/// Whether a SwiftPM `// swift-tools-version:` string supports package resources (SE-0271,
/// introduced in Swift tools-version 5.3). Packages declaring tools-version `< 5.3` (such as
/// `5.0`, `5.1`, `5.2`) do NOT perform implicit resource discovery in SwiftPM or Xcode.
/// Malformed or unparseable version strings fail safe (`true`).
pub(crate) fn spm_tools_version_supports_resources(ver: &str) -> bool {
    parse_swift_tools_major_minor(ver)
        .map(|v| v >= (5, 3))
        .unwrap_or(true)
}

/// Extract `// swift-tools-version:` from raw `Package.swift` source and report whether SwiftPM
/// SE-0271 package resource discovery is enabled (`>= 5.3`, defaulting to `true` if absent or
/// unparseable).
pub(crate) fn spm_manifest_raw_supports_resources(raw: &str) -> bool {
    extract_swift_tools_version(raw)
        .as_deref()
        .map(spm_tools_version_supports_resources)
        .unwrap_or(true)
}

/// Whether a `swift package dump-package` JSON manifest supports SwiftPM SE-0271 package
/// resources (`toolsVersion._version >= 5.3`, defaulting to `true` when `toolsVersion` is omitted
/// or unparseable).
pub(crate) fn spm_dump_supports_resources(dump: &serde_json::Value) -> bool {
    dump.get("toolsVersion")
        .and_then(|t| t.get("_version"))
        .and_then(|v| v.as_str())
        .map(spm_tools_version_supports_resources)
        .unwrap_or(true)
}

/// Inputs for [`collect_spm_target_files`].
pub(crate) struct SpmTargetFilesRequest<'a> {
    pub(crate) package_root: &'a Path,
    pub(crate) confine_root: &'a Path,
    pub(crate) target_dir: &'a Path,
    pub(crate) target_name: &'a str,
    pub(crate) exclude_paths: &'a [PathBuf],
    pub(crate) explicit_sources: &'a [String],
    pub(crate) explicit_resources: &'a [PathBuf],
    pub(crate) collect_implicit_resources: bool,
}

/// Mutable output accumulators populated by [`collect_spm_target_files`].
pub(crate) struct SpmTargetFilesOut<'a> {
    pub(crate) sources: &'a mut Vec<PbxSourceFile>,
    pub(crate) resources: &'a mut Vec<PbxResourceItem>,
    pub(crate) core_data_models: &'a mut Vec<PathBuf>,
    pub(crate) core_data_mapping_models: &'a mut Vec<PathBuf>,
    pub(crate) header_dirs: &'a mut BTreeSet<PathBuf>,
    pub(crate) linux_issues: Option<&'a mut FileIssues<'a>>,
}

/// Canonical SwiftPM target file enumerator handling root manifest exclusion, `exclude:`,
/// explicit `sources:`, explicit resource skipping, symlink-cycle / confinement guards, and
/// implicit resource discovery.
pub(crate) fn collect_spm_target_files(
    req: &SpmTargetFilesRequest<'_>,
    out: &mut SpmTargetFilesOut<'_>,
) -> Result<()> {
    if !req.target_dir.is_dir() {
        return Ok(());
    }
    let canon_confine_root = fs::canonicalize(req.confine_root).with_context(|| {
        format!(
            "canonicalizing SwiftPM confine root '{}'",
            req.confine_root.display()
        )
    })?;
    let norm_excludes: Vec<PathBuf> = req
        .exclude_paths
        .iter()
        .map(|p| strip_curdir_components(p))
        .collect();
    let norm_explicit_res: Vec<PathBuf> = req
        .explicit_resources
        .iter()
        .map(|p| strip_curdir_components(p))
        .collect();
    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    if !req.explicit_sources.is_empty() {
        for srel in req.explicit_sources {
            let raw = req.target_dir.join(srel);
            ensure_path_confined_to_source_root(
                &raw,
                req.confine_root,
                &format!("SwiftPM target '{}' source", req.target_name),
            )?;
            let sp = strip_curdir_components(&raw);
            if is_excluded(&sp, &norm_excludes)
                || is_package_root_manifest_file(&sp, req.package_root)
            {
                continue;
            }
            check_symlink_confined_if_symlink(
                &sp,
                &canon_confine_root,
                &format!("SwiftPM target '{}' source", req.target_name),
            )?;
            if sp.is_file() {
                record_spm_leaf_file(&sp, req.package_root, true, false, out);
            } else if sp.is_dir() {
                let walk_ctx = SpmDirWalkCtx {
                    package_root: req.package_root,
                    canon_confine_root: &canon_confine_root,
                    excludes: &norm_excludes,
                    explicit_resources: &norm_explicit_res,
                    collect_sources: true,
                    collect_implicit_resources: false,
                };
                walk_spm_target_dir(&sp, &walk_ctx, &mut visited_dirs, out)?;
            }
        }
        // SwiftPM explicit `sources:` restricts compiled source files, not implicit resource
        // discovery (`.xib`, `.storyboard`, `.xcassets`, `.xcstrings`, `.lproj`, Core Data
        // models). Walk `target_dir` in resource-only mode so sibling implicit resources outside
        // `explicit_sources` are discovered identically to `xcodebuild` while still honoring
        // `exclude:`, explicit `.process`/`.copy`, root manifest exclusion, and confinement.
        if req.collect_implicit_resources {
            let norm_target_dir = strip_curdir_components(req.target_dir);
            let mut res_visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
            let res_walk_ctx = SpmDirWalkCtx {
                package_root: req.package_root,
                canon_confine_root: &canon_confine_root,
                excludes: &norm_excludes,
                explicit_resources: &norm_explicit_res,
                collect_sources: false,
                collect_implicit_resources: true,
            };
            walk_spm_target_dir(&norm_target_dir, &res_walk_ctx, &mut res_visited_dirs, out)?;
        }
    } else {
        let norm_target_dir = strip_curdir_components(req.target_dir);
        let walk_ctx = SpmDirWalkCtx {
            package_root: req.package_root,
            canon_confine_root: &canon_confine_root,
            excludes: &norm_excludes,
            explicit_resources: &norm_explicit_res,
            collect_sources: true,
            collect_implicit_resources: req.collect_implicit_resources,
        };
        walk_spm_target_dir(&norm_target_dir, &walk_ctx, &mut visited_dirs, out)?;
    }
    Ok(())
}

fn record_spm_leaf_file(
    path: &Path,
    package_root: &Path,
    collect_sources: bool,
    collect_implicit_resources: bool,
    out: &mut SpmTargetFilesOut<'_>,
) {
    if is_package_root_manifest_file(path, package_root) {
        return;
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if let Some(lang) = SourceLanguage::from_path_with_assembly(path) {
        if collect_sources {
            if let Some(issues) = out.linux_issues.as_deref_mut()
                && let Some(cat) = classify_build_file(path, None).linux_category()
            {
                issues.push(cat, path);
            }
            if !out.sources.iter().any(|s| s.path == path) {
                out.sources.push(PbxSourceFile {
                    path: path.to_path_buf(),
                    language: lang,
                    compiler_flags: Vec::new(),
                });
            }
        }
    } else if matches!(ext.as_str(), "h" | "hh" | "hpp" | "hxx") {
        if collect_sources && let Some(parent) = path.parent() {
            out.header_dirs.insert(parent.to_path_buf());
        }
    } else if collect_implicit_resources {
        if let Some(issues) = out.linux_issues.as_deref_mut()
            && let Some(cat) = classify_build_file(path, None).linux_category()
        {
            issues.push(cat, path);
        }
        if ext == "xcstrings" {
            let item = PbxResourceItem::XcStrings(path.to_path_buf());
            if !out.resources.contains(&item) {
                out.resources.push(item);
            }
        } else if matches!(ext.as_str(), "xib" | "storyboard" | "metal") {
            let item = PbxResourceItem::BundleFile(path.to_path_buf());
            if !out.resources.contains(&item) {
                out.resources.push(item);
            }
        }
    }
}

struct SpmDirWalkCtx<'a> {
    package_root: &'a Path,
    canon_confine_root: &'a Path,
    excludes: &'a [PathBuf],
    explicit_resources: &'a [PathBuf],
    collect_sources: bool,
    collect_implicit_resources: bool,
}

fn walk_spm_target_dir(
    dir: &Path,
    walk_ctx: &SpmDirWalkCtx<'_>,
    visited_dirs: &mut BTreeSet<PathBuf>,
    out: &mut SpmTargetFilesOut<'_>,
) -> Result<()> {
    if !dir.is_dir() || is_excluded(dir, walk_ctx.excludes) {
        return Ok(());
    }
    let canon_dir =
        ensure_confined_canonical(dir, walk_ctx.canon_confine_root, "SwiftPM target dir")?;
    if !visited_dirs.insert(canon_dir) {
        return Ok(());
    }
    let mut children: Vec<PathBuf> = fs::read_dir(dir)?
        .flatten()
        .map(|e| strip_curdir_components(&e.path()))
        .collect();
    children.sort();
    for child in children {
        let name = child.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name.starts_with('.')
            || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(name)
            || is_excluded(&child, walk_ctx.excludes)
            || is_package_root_manifest_file(&child, walk_ctx.package_root)
        {
            continue;
        }
        if walk_ctx
            .explicit_resources
            .iter()
            .any(|r| child == *r || child.starts_with(r))
        {
            continue;
        }
        check_symlink_confined_if_symlink(
            &child,
            walk_ctx.canon_confine_root,
            "SwiftPM target entry",
        )?;
        let ext = child
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "xcdatamodeld" || ext == "xcdatamodel" {
            if walk_ctx.collect_implicit_resources {
                if let Some(issues) = out.linux_issues.as_deref_mut()
                    && let Some(cat) = classify_build_file(&child, None).linux_category()
                {
                    issues.push(cat, &child);
                }
                if !out.core_data_models.contains(&child) {
                    out.core_data_models.push(child);
                }
            }
            continue;
        }
        if ext == "xcmappingmodel" {
            if walk_ctx.collect_implicit_resources {
                if let Some(issues) = out.linux_issues.as_deref_mut()
                    && let Some(cat) = classify_build_file(&child, None).linux_category()
                {
                    issues.push(cat, &child);
                }
                if !out.core_data_mapping_models.contains(&child) {
                    out.core_data_mapping_models.push(child);
                }
            }
            continue;
        }
        if child.is_dir() {
            if matches!(
                ext.as_str(),
                "docc" | "playground" | "xcodeproj" | "xcworkspace"
            ) {
                continue;
            }
            if walk_ctx.collect_implicit_resources
                && let Some(issues) = out.linux_issues.as_deref_mut()
                && let Some(cat) = classify_build_file(&child, None).linux_category()
            {
                issues.push(cat, &child);
                continue;
            }
            if ext == "xcassets" {
                if walk_ctx.collect_implicit_resources {
                    let item = PbxResourceItem::XcAssets(child);
                    if !out.resources.contains(&item) {
                        out.resources.push(item);
                    }
                }
                continue;
            }
            if let Some(lang) = name.strip_suffix(".lproj") {
                if walk_ctx.collect_implicit_resources {
                    let mut lchildren: Vec<PathBuf> =
                        fs::read_dir(&child)?.flatten().map(|e| e.path()).collect();
                    lchildren.sort();
                    for lc in lchildren {
                        check_symlink_confined_if_symlink(
                            &lc,
                            walk_ctx.canon_confine_root,
                            "SwiftPM localized resource",
                        )?;
                        if lc.is_file() {
                            if let Some(issues) = out.linux_issues.as_deref_mut()
                                && let Some(cat) = classify_build_file(&lc, None).linux_category()
                            {
                                issues.push(cat, &lc);
                            }
                            let item = PbxResourceItem::LocalizedFile {
                                lang: lang.to_string(),
                                path: lc,
                            };
                            if !out.resources.contains(&item) {
                                out.resources.push(item);
                            }
                        }
                    }
                }
                continue;
            }
            walk_spm_target_dir(&child, walk_ctx, visited_dirs, out)?;
        } else if child.is_file() {
            record_spm_leaf_file(
                &child,
                walk_ctx.package_root,
                walk_ctx.collect_sources,
                walk_ctx.collect_implicit_resources,
                out,
            );
        }
    }
    Ok(())
}
