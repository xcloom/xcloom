use super::*;
use crate::spm_macros::{
    detect_spm_macro_targets_from_dump_json, detect_spm_macro_targets_from_manifest_str,
    dir_has_any_spm_manifest, extract_balanced_calls, list_confined_spm_manifests_in_dir,
    parse_package_swift_dependencies, read_confined_package_swift, resolve_remote_spm_checkout_dir,
    spm_package_identity_from_url, strip_darwin_cross_env, strip_swift_comments, ResolvedSpmPin,
    SpmMacroTargetSpec,
};
use crate::unsupported::UnsupportedInput;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn find_built_binary_in_scratch(
    scratch_dir: &Path,
    cfg: &str,
    product: &str,
) -> Option<PathBuf> {
    let direct = scratch_dir.join(cfg);
    if direct.join(product).is_file() {
        return Some(direct);
    }
    for entry in fs::read_dir(scratch_dir).ok()?.flatten() {
        let sub = entry.path().join(cfg);
        if sub.join(product).is_file() {
            return Some(sub);
        }
    }
    None
}

pub fn discover_spm_xcassets_in_package(pkg_dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for top_name in ["Sources", "Resources", "Assets.xcassets", "Media.xcassets"] {
        let p = pkg_dir.join(top_name);
        let Ok(smeta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if smeta.file_type().is_symlink() || !smeta.is_dir() {
            continue;
        }
        if p.extension().and_then(|s| s.to_str()) == Some("xcassets") {
            ensure_path_confined_to_source_root(&p, pkg_dir, "SwiftPM .xcassets")?;
            if !out.contains(&p) {
                out.push(p);
            }
        } else {
            collect_spm_xcassets_recursive(&p, pkg_dir, 0, out)?;
        }
    }
    Ok(())
}

pub(super) fn collect_spm_xcassets_recursive(
    dir: &Path,
    pkg_dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    if depth > 6 {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for e in entries.flatten() {
        let p = e.path();
        let Ok(smeta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if smeta.file_type().is_symlink() || !smeta.is_dir() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.starts_with('.')
            || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(fname)
        {
            continue;
        }
        if p.extension().and_then(|s| s.to_str()) == Some("xcassets") {
            ensure_path_confined_to_source_root(&p, pkg_dir, "SwiftPM .xcassets")?;
            if !out.contains(&p) {
                out.push(p);
            }
        } else {
            collect_spm_xcassets_recursive(&p, pkg_dir, depth + 1, out)?;
        }
    }
    Ok(())
}

/// Discover executable product name from `Package.swift` (`swift package dump-package` JSON when
/// available, with pure-Rust `Package.swift` manifest parser fallback).
pub fn discover_spm_executable_product(pkg_dir: &Path, swift_bin: Option<&Path>) -> Result<String> {
    if let Some(sb) = swift_bin {
        let mut dump_cmd = Command::new(sb);
        dump_cmd.args([
            "package",
            "--package-path",
            &pkg_dir.display().to_string(),
            "dump-package",
        ]);
        strip_darwin_cross_env(&mut dump_cmd);
        if let Ok(out) = dump_cmd.output()
            && out.status.success()
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
        {
            if let Some(prods) = val.get("products").and_then(|p| p.as_array()) {
                for prod in prods {
                    let is_exec = prod
                        .get("type")
                        .and_then(|t| t.as_object())
                        .map(|o| o.contains_key("executable"))
                        .unwrap_or(false);
                    if is_exec && let Some(n) = prod.get("name").and_then(|n| n.as_str()) {
                        return Ok(n.to_string());
                    }
                }
            }
            if let Some(targets) = val.get("targets").and_then(|t| t.as_array()) {
                for tgt in targets {
                    if tgt.get("type").and_then(|t| t.as_str()) == Some("executable")
                        && let Some(n) = tgt.get("name").and_then(|n| n.as_str())
                    {
                        return Ok(n.to_string());
                    }
                }
            }
        }
    }

    let raw = read_confined_package_swift(pkg_dir, pkg_dir, None)?;
    parse_spm_executable_from_manifest_str(&raw).ok_or_else(|| {
        anyhow::anyhow!(
            "could not determine executable product in {}/Package.swift",
            pkg_dir.display()
        )
    })
}

pub fn parse_spm_executable_from_manifest_str(manifest: &str) -> Option<String> {
    let clean = strip_swift_comments(manifest);
    for marker in [".executable(", ".executableTarget("] {
        for call_body in extract_balanced_calls(&clean, marker) {
            if let Some(name) = extract_named_swift_string_arg(call_body, "name") {
                return Some(name);
            }
        }
    }
    if let Some(idx) = clean.find("Package(") {
        let tail = &clean[idx + "Package(".len()..];
        if let Some(name) = extract_named_swift_string_arg(tail, "name") {
            return Some(name);
        }
    }
    None
}

pub(super) fn extract_named_swift_string_arg(s: &str, arg_name: &str) -> Option<String> {
    let mut rest = s;
    while let Some(pos) = rest.find(arg_name) {
        let after = rest[pos + arg_name.len()..].trim_start();
        if let Some(after_colon) = after.strip_prefix(':') {
            let val_part = after_colon.trim_start();
            if let Some(stripped) = val_part.strip_prefix('"') {
                let end = stripped.find('"')?;
                return Some(stripped[..end].to_string());
            }
        }
        rest = &rest[pos + arg_name.len()..];
    }
    None
}

fn parse_library_product_kind_from_call(
    call_body: &str,
    prod_name: &str,
) -> Result<crate::spm_graph::SpmProductKind> {
    use crate::spm_graph::SpmProductKind;
    let mut parts: Vec<&str> = Vec::new();
    let (mut depth_p, mut depth_b, mut depth_c) = (0usize, 0usize, 0usize);
    let (mut in_str, mut esc) = (false, false);
    let mut start = 0usize;
    for (idx, ch) in call_body.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' => depth_p += 1,
            ')' => depth_p = depth_p.saturating_sub(1),
            '[' => depth_b += 1,
            ']' => depth_b = depth_b.saturating_sub(1),
            '{' => depth_c += 1,
            '}' => depth_c = depth_c.saturating_sub(1),
            ',' if depth_p == 0 && depth_b == 0 && depth_c == 0 => {
                parts.push(&call_body[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&call_body[start..]);

    for part in parts {
        let trimmed = part.trim();
        let Some(rest) = trimmed.strip_prefix("type") else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(val) = rest.strip_prefix(':') else {
            continue;
        };
        let compact: String = val.chars().filter(|c| !c.is_whitespace()).collect();
        return match compact.as_str() {
            "nil" => Ok(SpmProductKind::Automatic),
            ".dynamic" | "Product.Library.LibraryType.dynamic" | "LibraryType.dynamic" => {
                Ok(SpmProductKind::Dynamic)
            }
            ".static" | "Product.Library.LibraryType.static" | "LibraryType.static" => {
                Ok(SpmProductKind::Static)
            }
            other => Err(anyhow::Error::new(
                crate::unsupported::DirectUnsupportedError::plain(format!(
                    "SwiftPM library product '{}' uses dynamic/unparsed linkage expression `type: {}` in confined manifest mode",
                    prod_name, other
                )),
            )),
        };
    }
    Ok(SpmProductKind::Automatic)
}

/// Discover `.testTarget(name: "...")` names declared in a local SwiftPM package's `Package.swift`
/// using pure-Rust balanced-call parsing (sub-millisecond, zero subprocesses).
pub fn discover_local_spm_test_target_names(pkg_dir: &Path) -> Vec<String> {
    let manifest_path = pkg_dir.join("Package.swift");
    let Ok(raw) = fs::read_to_string(&manifest_path) else {
        return Vec::new();
    };
    let cleaned = strip_swift_comments(&raw);
    let mut names = Vec::new();
    for body in extract_balanced_calls(&cleaned, ".testTarget(") {
        if let Some(name) = extract_named_swift_string_arg(body, "name") {
            let trimmed = name.trim();
            if !trimmed.is_empty() && !names.iter().any(|n| n == trimmed) {
                names.push(trimmed.to_string());
            }
        }
    }
    names
}

// --- Local SwiftPM (`XCLocalSwiftPackageReference` + `XCSwiftPackageProductDependency`) Graph ---

#[derive(Debug, Clone)]
pub struct LocalSpmProductSpec {
    pub name: String,
    pub kind: crate::spm_graph::SpmProductKind,
    pub targets: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct LocalSpmTargetSpec {
    pub package_name: String,
    pub name: String,
    pub module_name: String,
    pub target_dir: PathBuf,
    pub exclude_paths: Vec<PathBuf>,
    pub public_headers_dir: Option<PathBuf>,
    pub sources: Vec<PbxSourceFile>,
    pub header_search_dirs: Vec<PathBuf>,
    pub resources: Vec<PbxResourceItem>,
    pub dependencies: Vec<String>,
    /// Inputs in the target directory that need a macOS-only compiler.
    pub unsupported_inputs: Vec<UnsupportedInput>,
}

#[derive(Debug, Clone)]
pub struct LocalSpmPackageManifest {
    pub package_name: String,
    pub root_dir: PathBuf,
    pub products: Vec<LocalSpmProductSpec>,
    pub targets: Vec<LocalSpmTargetSpec>,
    pub macro_targets: Vec<SpmMacroTargetSpec>,
    pub binary_xcframeworks: BTreeMap<String, PathBuf>,
    pub dependency_package_dirs: Vec<PathBuf>,
    pub dependency_remote_urls: Vec<String>,
}

/// Parse a local SwiftPM `Package.swift` directory (`swift package dump-package` JSON when available,
/// with pure-Rust balanced-call `Package.swift` manifest parser fallback) strictly confined to `source_root`.
pub fn parse_local_spm_package_manifest(
    pkg_dir: &Path,
    source_root: &Path,
    swift_bin: Option<&Path>,
) -> Result<LocalSpmPackageManifest> {
    parse_spm_package_manifest_confined(pkg_dir, source_root, swift_bin, None)
}

pub fn parse_spm_package_manifest_confined(
    pkg_dir: &Path,
    confine_root: &Path,
    swift_bin: Option<&Path>,
    swift_version: Option<&str>,
) -> Result<LocalSpmPackageManifest> {
    ensure_path_confined_to_source_root(pkg_dir, confine_root, "SwiftPM package")?;
    if !dir_has_any_spm_manifest(pkg_dir) {
        bail!("SwiftPM Package.swift not found in {}", pkg_dir.display());
    }

    if let Some(sb) = swift_bin {
        let mut dump_cmd = Command::new(sb);
        dump_cmd.args([
            "package",
            "--package-path",
            &pkg_dir.display().to_string(),
            "dump-package",
        ]);
        strip_darwin_cross_env(&mut dump_cmd);
        if let Ok(out) = dump_cmd.output()
            && out.status.success()
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
        {
            return build_local_spm_from_dump_json(&val, pkg_dir, confine_root);
        }
    }

    let raw = read_confined_package_swift(pkg_dir, confine_root, swift_version)?;
    let mut parsed = parse_local_spm_manifest_str(&raw, pkg_dir, confine_root)?;
    // Also collect any `.package(path:)` / `.package(url:)` / `.macro(...)` declared across sibling `Package@swift-*.swift` manifests!
    for (_, ver_raw) in list_confined_spm_manifests_in_dir(pkg_dir, confine_root)? {
        let (extra_locals, extra_remotes) = parse_package_swift_dependencies(&ver_raw, pkg_dir);
        for lp in extra_locals {
            if !parsed.dependency_package_dirs.contains(&lp) {
                parsed.dependency_package_dirs.push(lp);
            }
        }
        for ru in extra_remotes {
            if !parsed.dependency_remote_urls.contains(&ru) {
                parsed.dependency_remote_urls.push(ru);
            }
        }
        for mspec in detect_spm_macro_targets_from_manifest_str(&ver_raw, pkg_dir) {
            if !parsed
                .macro_targets
                .iter()
                .any(|m| m.target_name == mspec.target_name)
            {
                parsed.macro_targets.push(mspec);
            }
        }
    }
    Ok(parsed)
}

pub(super) fn build_local_spm_from_dump_json(
    val: &serde_json::Value,
    pkg_dir: &Path,
    source_root: &Path,
) -> Result<LocalSpmPackageManifest> {
    let package_name = val
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            pkg_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("LocalPkg")
        })
        .to_string();

    let macro_targets = detect_spm_macro_targets_from_dump_json(val, pkg_dir);

    let mut dependency_package_dirs = Vec::new();
    let mut dependency_remote_urls = Vec::new();
    if let Some(deps_arr) = val.get("dependencies").and_then(|v| v.as_array()) {
        for dep in deps_arr {
            if let Some(fs_arr) = dep.get("fileSystem").and_then(|v| v.as_array()) {
                for entry in fs_arr {
                    if let Some(p_str) = entry.get("path").and_then(|v| v.as_str()) {
                        let p = PathBuf::from(p_str);
                        let resolved = if p.is_absolute() { p } else { pkg_dir.join(p) };
                        if !dependency_package_dirs.contains(&resolved) {
                            dependency_package_dirs.push(resolved);
                        }
                    }
                }
            }
            if let Some(sc_arr) = dep.get("sourceControl").and_then(|v| v.as_array()) {
                for entry in sc_arr {
                    if let Some(url) = entry.get("location").and_then(|loc| {
                        loc.get("remote")
                            .and_then(|r| r.as_array())
                            .and_then(|a| a.first())
                            .and_then(|x| {
                                x.get("urlString")
                                    .and_then(|u| u.as_str())
                                    .or_else(|| x.as_str())
                            })
                            .or_else(|| loc.as_str())
                    }) {
                        let u = url.trim().to_string();
                        if !u.is_empty() && !dependency_remote_urls.contains(&u) {
                            dependency_remote_urls.push(u);
                        }
                    }
                }
            }
        }
    }

    let mut products = Vec::new();
    if let Some(parr) = val.get("products").and_then(|v| v.as_array()) {
        for p in parr {
            let Some(name) = p.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let tgts: Vec<String> = p
                .get("targets")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let kind = match p
                .get("type")
                .and_then(|t| t.get("library"))
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
            {
                Some("dynamic") => crate::spm_graph::SpmProductKind::Dynamic,
                Some("static") => crate::spm_graph::SpmProductKind::Static,
                _ => crate::spm_graph::SpmProductKind::Automatic,
            };
            products.push(LocalSpmProductSpec {
                name: name.to_string(),
                kind,
                targets: tgts,
            });
        }
    }

    let mut targets = Vec::new();
    let mut binary_xcframeworks = BTreeMap::new();
    if let Some(tarr) = val.get("targets").and_then(|v| v.as_array()) {
        let non_test_count = tarr
            .iter()
            .filter(|t| {
                !matches!(
                    t.get("type").and_then(|x| x.as_str()),
                    Some("test") | Some("macro") | Some("plugin") | Some("binary")
                )
            })
            .count();
        for t in tarr {
            let ttype = t.get("type").and_then(|v| v.as_str()).unwrap_or("regular");
            if matches!(ttype, "test" | "macro" | "plugin") {
                continue;
            }
            let Some(name) = t.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            if ttype == "binary" {
                if let Some(rel) = t.get("path").and_then(|v| v.as_str()) {
                    let xcf_p = pkg_dir.join(rel);
                    ensure_path_confined_to_source_root(
                        &xcf_p,
                        source_root,
                        "SwiftPM binaryTarget .xcframework",
                    )?;
                    binary_xcframeworks.insert(name.to_string(), xcf_p);
                }
                continue;
            }
            let custom_path = t.get("path").and_then(|v| v.as_str());
            let pub_hdr = t.get("publicHeadersPath").and_then(|v| v.as_str());
            let exclude_rels: Vec<String> = t
                .get("exclude")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let explicit_sources: Vec<String> = t
                .get("sources")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let explicit_resource_rels: Vec<(String, bool)> = t
                .get("resources")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|r| {
                            let rel = r.get("path").and_then(|v| v.as_str())?;
                            let is_copy = r.get("rule").and_then(|o| o.get("copy")).is_some();
                            Some((rel.to_string(), is_copy))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut deps = Vec::new();
            if let Some(darr) = t.get("dependencies").and_then(|v| v.as_array()) {
                for d in darr {
                    if let Some(by_name) = d
                        .get("byName")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                    {
                        deps.push(by_name.to_string());
                    } else if let Some(tn) = d
                        .get("target")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                    {
                        deps.push(tn.to_string());
                    } else if let Some(pn) = d
                        .get("product")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                    {
                        deps.push(pn.to_string());
                    }
                }
            }
            targets.push(populate_local_spm_target_files(
                &LocalSpmTargetPopulateInput {
                    package_name: &package_name,
                    name,
                    pkg_dir,
                    source_root,
                    custom_path,
                    public_headers_rel: pub_hdr,
                    exclude_rels: &exclude_rels,
                    explicit_sources: &explicit_sources,
                    explicit_resource_rels: &explicit_resource_rels,
                    dependencies: deps,
                    single_target: non_test_count == 1,
                    collect_implicit_resources:
                        crate::spm_graph::sources::spm_dump_supports_resources(val),
                },
            )?);
        }
    }

    Ok(LocalSpmPackageManifest {
        package_name,
        root_dir: pkg_dir.to_path_buf(),
        products,
        targets,
        macro_targets,
        binary_xcframeworks,
        dependency_package_dirs,
        dependency_remote_urls,
    })
}

pub(super) fn parse_local_spm_manifest_str(
    manifest: &str,
    pkg_dir: &Path,
    source_root: &Path,
) -> Result<LocalSpmPackageManifest> {
    if matches!(
        crate::spm_graph::sources::parse_manifest_tools_version(manifest),
        crate::spm_graph::sources::ManifestToolsVersion::Malformed
    ) {
        bail!(
            "SwiftPM manifest in {} has a malformed or backward-incompatible swift-tools-version declaration",
            pkg_dir.display()
        );
    }
    let clean = strip_swift_manifest_comments(manifest);
    let package_name = clean
        .find("Package(")
        .and_then(|idx| extract_named_swift_string_arg(&clean[idx + 8..], "name"))
        .unwrap_or_else(|| {
            pkg_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("LocalPackage")
                .to_string()
        });

    let macro_targets = detect_spm_macro_targets_from_manifest_str(manifest, pkg_dir);
    let (dependency_package_dirs, dependency_remote_urls) =
        parse_package_swift_dependencies(manifest, pkg_dir);

    let mut products = Vec::new();
    for call_body in extract_swift_calls(&clean, ".library(") {
        if let Some(name) = extract_named_swift_string_arg(call_body, "name") {
            let kind = parse_library_product_kind_from_call(call_body, &name)?;
            let tgts = extract_named_swift_array_strings(call_body, "targets")
                .unwrap_or_else(|| vec![name.clone()]);
            products.push(LocalSpmProductSpec {
                name,
                kind,
                targets: tgts,
            });
        }
    }

    let mut binary_xcframeworks = BTreeMap::new();
    for call_body in extract_swift_calls(&clean, ".binaryTarget(") {
        if let (Some(name), Some(rel_path)) = (
            extract_named_swift_string_arg(call_body, "name"),
            extract_named_swift_string_arg(call_body, "path"),
        ) {
            let xcf_p = pkg_dir.join(rel_path);
            ensure_path_confined_to_source_root(
                &xcf_p,
                source_root,
                "SwiftPM binaryTarget .xcframework",
            )?;
            binary_xcframeworks.insert(name, xcf_p);
        }
    }

    let mut raw_target_calls = extract_swift_calls(&clean, ".target(");
    raw_target_calls.extend(extract_swift_calls(&clean, ".executableTarget("));
    let single_target = raw_target_calls.len() == 1 && macro_targets.is_empty();

    let mut targets = Vec::new();
    for call_body in raw_target_calls {
        let Some(name) = extract_named_swift_string_arg(call_body, "name") else {
            continue;
        };
        let custom_path = extract_named_swift_string_arg(call_body, "path");
        let pub_hdr = extract_named_swift_string_arg(call_body, "publicHeadersPath");
        let exclude_rels =
            extract_named_swift_array_strings(call_body, "exclude").unwrap_or_default();
        let explicit_sources =
            extract_named_swift_array_strings(call_body, "sources").unwrap_or_default();
        let explicit_resource_rels = extract_spm_target_resource_rels(call_body);
        let deps = extract_spm_target_dependency_names(call_body);
        targets.push(populate_local_spm_target_files(
            &LocalSpmTargetPopulateInput {
                package_name: &package_name,
                name: &name,
                pkg_dir,
                source_root,
                custom_path: custom_path.as_deref(),
                public_headers_rel: pub_hdr.as_deref(),
                exclude_rels: &exclude_rels,
                explicit_sources: &explicit_sources,
                explicit_resource_rels: &explicit_resource_rels,
                dependencies: deps,
                single_target,
                collect_implicit_resources:
                    crate::spm_graph::sources::spm_manifest_raw_supports_resources(manifest),
            },
        )?);
    }

    if products.is_empty() {
        for t in &targets {
            products.push(LocalSpmProductSpec {
                name: t.name.clone(),
                kind: crate::spm_graph::SpmProductKind::Automatic,
                targets: vec![t.name.clone()],
            });
        }
        for bname in binary_xcframeworks.keys() {
            products.push(LocalSpmProductSpec {
                name: bname.clone(),
                kind: crate::spm_graph::SpmProductKind::Automatic,
                targets: vec![bname.clone()],
            });
        }
    }

    Ok(LocalSpmPackageManifest {
        package_name,
        root_dir: pkg_dir.to_path_buf(),
        products,
        targets,
        macro_targets,
        binary_xcframeworks,
        dependency_package_dirs,
        dependency_remote_urls,
    })
}

struct LocalSpmTargetPopulateInput<'a> {
    package_name: &'a str,
    name: &'a str,
    pkg_dir: &'a Path,
    source_root: &'a Path,
    custom_path: Option<&'a str>,
    public_headers_rel: Option<&'a str>,
    exclude_rels: &'a [String],
    explicit_sources: &'a [String],
    explicit_resource_rels: &'a [(String, bool)],
    dependencies: Vec<String>,
    single_target: bool,
    collect_implicit_resources: bool,
}

fn extract_spm_target_resource_rels(call_body: &str) -> Vec<(String, bool)> {
    let Some(res_body) = extract_named_swift_bracket_body(call_body, "resources") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (marker, is_copy) in [(".process(", false), (".copy(", true)] {
        for sub in extract_swift_calls(res_body, marker) {
            if let Some(first) = extract_top_level_quoted_strings(sub).into_iter().next() {
                out.push((first, is_copy));
            }
        }
    }
    out
}

fn populate_local_spm_target_files(
    input: &LocalSpmTargetPopulateInput<'_>,
) -> Result<LocalSpmTargetSpec> {
    let LocalSpmTargetPopulateInput {
        package_name,
        name,
        pkg_dir,
        source_root,
        custom_path,
        public_headers_rel,
        exclude_rels,
        explicit_sources,
        explicit_resource_rels,
        single_target,
        collect_implicit_resources,
        ..
    } = *input;
    ensure_safe_bundle_leaf_name(name, "SwiftPM target name")?;
    let raw_target_dir = if let Some(cp) = custom_path.filter(|s| !s.trim().is_empty()) {
        pkg_dir.join(cp)
    } else {
        crate::spm_graph::sources::resolve_default_spm_target_dir(
            pkg_dir,
            name,
            false,
            false,
            single_target,
        )
    };
    ensure_path_confined_to_source_root(&raw_target_dir, pkg_dir, "SwiftPM target path")?;
    let target_dir = crate::spm_graph::sources::strip_curdir_components(&raw_target_dir);

    let exclude_paths: Vec<PathBuf> = exclude_rels
        .iter()
        .map(|rel| crate::spm_graph::sources::join_spm_rel(&target_dir, rel))
        .collect();

    let mut explicit_resource_paths: Vec<PathBuf> = Vec::new();
    let mut sources: Vec<PbxSourceFile> = Vec::new();
    let mut resources: Vec<PbxResourceItem> = Vec::new();
    let mut core_data_models: Vec<PathBuf> = Vec::new();
    let mut core_data_mapping_models: Vec<PathBuf> = Vec::new();
    let mut header_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut unsupported_inputs = Vec::new();
    let issue_target = format!("{package_name}/{name}");

    let mut issues = FileIssues {
        unsupported: &mut unsupported_inputs,
        target_name: &issue_target,
        source_root,
    };

    for (rel, is_copy) in explicit_resource_rels {
        let raw_rp = target_dir.join(rel);
        ensure_path_confined_to_source_root(&raw_rp, pkg_dir, "SwiftPM target resource")?;
        let rpath = crate::spm_graph::sources::strip_curdir_components(&raw_rp);
        explicit_resource_paths.push(rpath.clone());
        if *is_copy {
            if rpath.exists() {
                let item = PbxResourceItem::BundleFile(rpath);
                if !resources.contains(&item) {
                    resources.push(item);
                }
            }
        } else if rpath.exists() {
            crate::spm_graph::sources::collect_processed_spm_resources(
                &rpath,
                pkg_dir,
                &mut resources,
                &mut core_data_models,
                &mut core_data_mapping_models,
                Some(&mut issues),
            )?;
        }
    }

    if target_dir.is_dir() {
        crate::spm_graph::sources::collect_spm_target_files(
            &crate::spm_graph::sources::SpmTargetFilesRequest {
                package_root: pkg_dir,
                confine_root: pkg_dir,
                target_dir: &target_dir,
                target_name: name,
                exclude_paths: &exclude_paths,
                explicit_sources,
                explicit_resources: &explicit_resource_paths,
                collect_implicit_resources,
            },
            &mut crate::spm_graph::sources::SpmTargetFilesOut {
                sources: &mut sources,
                resources: &mut resources,
                core_data_models: &mut core_data_models,
                core_data_mapping_models: &mut core_data_mapping_models,
                header_dirs: &mut header_set,
                linux_issues: Some(&mut issues),
            },
        )?;
    }
    sources.sort_by(|a, b| a.path.cmp(&b.path));

    let cand_pub_hdr = match public_headers_rel {
        Some(rel) if rel.trim().is_empty() => target_dir.clone(),
        Some(rel) => target_dir.join(rel),
        None => target_dir.join("include"),
    };
    if cand_pub_hdr != target_dir
        && (public_headers_rel.is_some() || cand_pub_hdr.symlink_metadata().is_ok())
    {
        ensure_path_confined_to_source_root(&cand_pub_hdr, pkg_dir, "SwiftPM publicHeadersPath")?;
    }
    let public_headers_dir = if cand_pub_hdr.is_dir() {
        let norm_pub = crate::spm_graph::sources::strip_curdir_components(&cand_pub_hdr);
        header_set.insert(norm_pub.clone());
        Some(norm_pub)
    } else {
        None
    };

    Ok(LocalSpmTargetSpec {
        package_name: package_name.to_string(),
        name: name.to_string(),
        module_name: c99_ext_identifier(name),
        target_dir,
        exclude_paths,
        public_headers_dir,
        sources,
        header_search_dirs: header_set.into_iter().collect(),
        resources,
        dependencies: input.dependencies.clone(),
        unsupported_inputs,
    })
}

pub(super) fn strip_swift_manifest_comments(src: &str) -> String {
    strip_swift_comments(src)
}

pub(super) fn extract_swift_calls<'a>(src: &'a str, marker: &str) -> Vec<&'a str> {
    extract_balanced_calls(src, marker)
}

pub(super) fn extract_named_swift_array_strings(
    call_body: &str,
    arg_name: &str,
) -> Option<Vec<String>> {
    let bracket_body = extract_named_swift_bracket_body(call_body, arg_name)?;
    Some(extract_top_level_quoted_strings(bracket_body))
}

pub(super) fn extract_spm_target_dependency_names(call_body: &str) -> Vec<String> {
    let Some(dep_body) = extract_named_swift_bracket_body(call_body, "dependencies") else {
        return Vec::new();
    };
    let mut names = extract_top_level_quoted_strings(dep_body);
    for sub_marker in [".target(", ".byName(", ".product("] {
        for sub in extract_swift_calls(dep_body, sub_marker) {
            if let Some(n) = extract_named_swift_string_arg(sub, "name")
                && !names.contains(&n)
            {
                names.push(n);
            }
        }
    }
    names
}

pub(super) fn extract_named_swift_bracket_body<'a>(s: &'a str, arg_name: &str) -> Option<&'a str> {
    let mut rest = s;
    let mut base_off = 0usize;
    while let Some(pos) = rest.find(arg_name) {
        let after_idx = base_off + pos + arg_name.len();
        let after = s[after_idx..].trim_start();
        if let Some(after_colon) = after.strip_prefix(':') {
            let val = after_colon.trim_start();
            if val.starts_with('[') {
                let open_off = s.len() - val.len() + 1;
                let bytes = &s.as_bytes()[open_off..];
                let mut depth = 1usize;
                let mut in_str = false;
                let mut j = 0usize;
                while j < bytes.len() {
                    let b = bytes[j];
                    if in_str {
                        if b == b'\\' {
                            j += 2;
                            continue;
                        }
                        if b == b'"' {
                            in_str = false;
                        }
                        j += 1;
                        continue;
                    }
                    match b {
                        b'"' => in_str = true,
                        b'[' => depth += 1,
                        b']' => {
                            depth -= 1;
                            if depth == 0 {
                                return Some(&s[open_off..open_off + j]);
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
            }
        }
        base_off = after_idx;
        rest = &s[base_off..];
    }
    None
}

pub(super) fn extract_top_level_quoted_strings(bracket_body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = bracket_body.as_bytes();
    let mut paren_depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
            }
            b'"' => {
                let start = i + 1;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                if paren_depth == 0 && i <= bytes.len() {
                    out.push(bracket_body[start..i].to_string());
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

pub fn hash_swiftmodule_dir(hasher: &mut Sha256, module_name: &str, smod_dir: &Path) {
    hasher.update(module_name.as_bytes());
    hasher.update(b"\0");
    let sm_file = smod_dir.join(format!("{module_name}.swiftmodule"));
    if let Ok(b) = fs::read(&sm_file) {
        hasher.update((b.len() as u64).to_le_bytes());
        hasher.update(&b);
    } else if let Ok(entries) = fs::read_dir(smod_dir) {
        let mut mod_files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        mod_files.sort();
        for mf in mod_files {
            if let Ok(b) = fs::read(&mf) {
                hasher.update((b.len() as u64).to_le_bytes());
                hasher.update(&b);
            }
        }
    }
}

/// Remote SwiftPM checkout: reuse an existing checkout or, in trusted builds, clone the
/// revision pinned in `Package.resolved` into `<work_root>/SourcePackages/checkouts/<identity>`.
pub fn resolve_or_fetch_remote_spm(
    key: &str,
    pins: &[ResolvedSpmPin],
    source_root: &Path,
    work_root: &Path,
    trusted: bool,
) -> Result<Option<(PathBuf, PathBuf)>> {
    if let Some(found) = resolve_remote_spm_checkout_dir(key, source_root, work_root)? {
        return Ok(Some(found));
    }
    if !trusted {
        return Ok(None);
    }
    let identity = spm_package_identity_from_url(key).to_ascii_lowercase();
    let Some(pin) = pins.iter().find(|p| {
        p.identity.eq_ignore_ascii_case(&identity)
            || (!p.location.is_empty()
                && spm_package_identity_from_url(&p.location).eq_ignore_ascii_case(&identity))
    }) else {
        return Ok(None);
    };
    fetch_pinned_remote_spm_package(pin, &identity, work_root)?;
    resolve_remote_spm_checkout_dir(key, source_root, work_root)
}

/// Clone `pin.location` at exactly `pin.revision` (git, no hooks, no `ext::` transport).
pub(crate) fn fetch_pinned_remote_spm_package(
    pin: &ResolvedSpmPin,
    identity: &str,
    work_root: &Path,
) -> Result<PathBuf> {
    let url = pin.location.trim();
    let scheme_ok = url.starts_with("https://")
        || url.starts_with("ssh://")
        || url.starts_with("file://")
        || (url.starts_with("git@") && url.contains(':'));
    if !scheme_ok || url.contains("::") {
        bail!("refusing to fetch Swift package '{identity}' from unsupported URL '{url}' (allowed: https://, ssh://, git@host:path, file://)");
    }
    let rev = pin.revision.trim();
    if !(rev.len() == 40 || rev.len() == 64) || !rev.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("Package.resolved pin for '{identity}' has no exact git revision ('{rev}'); cannot fetch reproducibly");
    }
    if identity.is_empty() || identity.contains('/') || identity.contains("..") {
        bail!("invalid Swift package identity '{identity}'");
    }
    let checkouts = work_root.join("SourcePackages").join("checkouts");
    fs::create_dir_all(&checkouts)?;
    let dest = checkouts.join(identity);
    let tmp = checkouts.join(format!(".{identity}.fetch-{}", std::process::id()));
    if tmp.exists() {
        fs::remove_dir_all(&tmp)?;
    }
    let git = |args: &[&str], cwd: Option<&Path>| -> Result<String> {
        let mut cmd = Command::new("git");
        cmd.args([
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "advice.detachedHead=false",
        ])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0");
        if let Some(d) = cwd {
            cmd.current_dir(d);
        }
        let out = cmd
            .output()
            .context("spawning git (needed to fetch remote Swift packages)")?;
        if !out.status.success() {
            bail!(
                "git {} failed for Swift package '{identity}': {}",
                args.first().copied().unwrap_or(""),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let tmp_s = tmp.display().to_string();
    git(
        &["clone", "--quiet", "--no-checkout", "--", url, &tmp_s],
        None,
    )?;
    git(&["checkout", "--quiet", "--detach", rev], Some(&tmp))?;
    let head = git(&["rev-parse", "HEAD"], Some(&tmp))?;
    if !head.eq_ignore_ascii_case(rev) {
        let _ = fs::remove_dir_all(&tmp);
        bail!("fetched Swift package '{identity}' is at {head}, expected pinned {rev}");
    }
    if dest.exists() {
        fs::remove_dir_all(&dest)?;
    }
    fs::rename(&tmp, &dest)?;
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::extract_spm_target_resource_rels;

    #[test]
    fn extract_spm_target_resource_rels_parses_process_and_copy_entries() {
        let body = r#"
            name: "ResPkg",
            resources: [
                .process("Resources"),
                .process("Localized/Extra", localization: .default),
                .copy("Fixtures/raw.json"),
            ]
        "#;
        assert_eq!(
            extract_spm_target_resource_rels(body),
            vec![
                ("Resources".to_string(), false),
                ("Localized/Extra".to_string(), false),
                ("Fixtures/raw.json".to_string(), true),
            ]
        );
        assert!(extract_spm_target_resource_rels(r#"name: "NoRes""#).is_empty());
    }

    #[test]
    fn empty_public_headers_path_resolves_to_target_dir() {
        let td = tempfile::tempdir().unwrap();
        let pkg = td.path().join("EmptyPubHdrPkg");
        let src_dir = pkg.join("Sources").join("CLib");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::write(src_dir.join("clib.h"), "int clib_answer(void);\n").unwrap();
        std::fs::write(
            src_dir.join("clib.c"),
            "#include \"clib.h\"\nint clib_answer(void) { return 42; }\n",
        )
        .unwrap();
        std::fs::write(
            pkg.join("Package.swift"),
            r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "EmptyPubHdrPkg",
    products: [.library(name: "CLib", targets: ["CLib"])],
    targets: [
        .target(name: "CLib", path: "Sources/CLib", publicHeadersPath: "")
    ]
)
"#,
        )
        .unwrap();
        let manifest =
            super::parse_spm_package_manifest_confined(&pkg, td.path(), None, None).unwrap();
        assert_eq!(manifest.targets.len(), 1);
        assert_eq!(
            manifest.targets[0].public_headers_dir.as_deref(),
            Some(src_dir.as_path())
        );
        assert!(manifest.targets[0].header_search_dirs.contains(&src_dir));

        // Out-of-package publicHeadersPath must fail closed even when the resolved header path does
        // not exist on disk.
        std::fs::write(
            pkg.join("Package.swift"),
            r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "EmptyPubHdrPkg",
    products: [.library(name: "CLib", targets: ["CLib"])],
    targets: [
        .target(name: "CLib", path: "Sources/CLib", publicHeadersPath: "../../../../nonexistent-hdr")
    ]
)
"#,
        )
        .unwrap();
        let err = super::parse_spm_package_manifest_confined(&pkg, td.path(), None, None)
            .expect_err("escaping publicHeadersPath must fail closed");
        assert!(
            err.to_string().contains("publicHeadersPath"),
            "expected SwiftPM publicHeadersPath confinement error, got: {err}"
        );
    }
}
