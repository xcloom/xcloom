//! `Package.resolved` (v1/v2/v3) parsing, remote checkout lookup, C `module.modulemap`
//! synthesis, and Swift 6 `Sendable` `Bundle.module` accessor generation.

use super::manifest::{dir_has_any_spm_manifest, extract_balanced_calls, extract_named_string_arg};
use crate::pbxproj_build::ensure_path_confined_to_source_root;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::swift_syntax::strip_swift_comments;

// --- Bone 2: Remote SwiftPM (`Package.resolved` v1 / v2 / v3) & Checkout Resolution ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSpmPin {
    pub identity: String,
    pub location: String,
    pub revision: String,
    pub version: Option<String>,
    pub branch: Option<String>,
    pub kind: String,
}

/// Derive SwiftPM's canonical package identity from a repository URL or path
/// (e.g. `"https://github.com/apple/swift-collections.git"` -> `"swift-collections"`).
pub fn spm_package_identity_from_url(url: &str) -> String {
    let trimmed = url.trim().trim_end_matches('/');
    let after_sep = trimmed
        .rsplit_once('/')
        .map(|(_, tail)| tail)
        .or_else(|| trimmed.rsplit_once(':').map(|(_, tail)| tail))
        .unwrap_or(trimmed);
    let stem = after_sep.strip_suffix(".git").unwrap_or(after_sep);
    stem.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect::<String>()
        .trim_matches('.')
        .to_ascii_lowercase()
}

/// Parse SwiftPM `Package.resolved` JSON supporting schema versions `1`, `2`, and `3`.
pub fn parse_package_resolved_str(raw_json: &str) -> Result<Vec<ResolvedSpmPin>> {
    let val: serde_json::Value =
        serde_json::from_str(raw_json).context("parsing Package.resolved JSON")?;
    let version = val
        .get("version")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| anyhow::anyhow!("Package.resolved missing numeric 'version' field"))?;

    let pins_arr = match version {
        1 => val
            .get("object")
            .and_then(|o| o.get("pins"))
            .and_then(|p| p.as_array())
            .ok_or_else(|| anyhow::anyhow!("Package.resolved v1 missing object.pins array"))?,
        2 | 3 => val
            .get("pins")
            .and_then(|p| p.as_array())
            .ok_or_else(|| anyhow::anyhow!("Package.resolved v{version} missing pins array"))?,
        other => bail!("unsupported Package.resolved schema version {other} (expected 1, 2, or 3)"),
    };

    let mut pins = Vec::with_capacity(pins_arr.len());
    for (idx, pin) in pins_arr.iter().enumerate() {
        let location = pin
            .get("location")
            .or_else(|| pin.get("repositoryURL"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();

        let raw_identity = pin
            .get("identity")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_ascii_lowercase())
            .or_else(|| {
                if !location.is_empty() {
                    Some(spm_package_identity_from_url(&location))
                } else {
                    None
                }
            })
            .or_else(|| {
                pin.get("package")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
            })
            .ok_or_else(|| {
                anyhow::anyhow!("Package.resolved pin #{idx} missing identity/location")
            })?;

        if raw_identity.is_empty()
            || raw_identity.contains('/')
            || raw_identity.contains('\\')
            || raw_identity.contains("..")
        {
            bail!("unsafe package identity '{raw_identity}' in Package.resolved");
        }

        let state = pin.get("state");
        let revision = state
            .and_then(|s| s.get("revision"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let ver = state
            .and_then(|s| s.get("version"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let branch = state
            .and_then(|s| s.get("branch"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let kind = pin
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("remoteSourceControl")
            .to_string();

        pins.push(ResolvedSpmPin {
            identity: raw_identity,
            location,
            revision,
            version: ver,
            branch,
            kind,
        });
    }
    Ok(pins)
}

/// Discover and parse `Package.resolved` from standard `.xcodeproj` / SwiftPM locations.
pub fn discover_and_parse_package_resolved(
    source_root: &Path,
    xcodeproj_path: Option<&Path>,
    work_root: Option<&Path>,
) -> Result<Vec<ResolvedSpmPin>> {
    let mut candidates = Vec::new();
    if let Some(xp) = xcodeproj_path {
        let xp_dir = if xp.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
            xp.parent().unwrap_or(xp)
        } else {
            xp
        };
        candidates.push(
            xp_dir
                .join("project.xcworkspace")
                .join("xcshareddata")
                .join("swiftpm")
                .join("Package.resolved"),
        );
    }
    candidates.push(source_root.join("Package.resolved"));
    if let Some(w) = work_root {
        candidates.push(w.join("SourcePackages").join("Package.resolved"));
    }
    candidates.push(source_root.join(".build").join("Package.resolved"));

    let mut merged: Vec<ResolvedSpmPin> = Vec::new();
    let mut seen_identities: BTreeSet<String> = BTreeSet::new();

    for cand in candidates {
        if let Ok(smeta) = fs::symlink_metadata(&cand) {
            if smeta.file_type().is_symlink() || !smeta.is_file() {
                continue;
            }
            let raw =
                fs::read_to_string(&cand).with_context(|| format!("reading {}", cand.display()))?;
            let pins = parse_package_resolved_str(&raw)
                .with_context(|| format!("in {}", cand.display()))?;
            for pin in pins {
                if seen_identities.insert(pin.identity.clone()) {
                    merged.push(pin);
                }
            }
        }
    }
    Ok(merged)
}

/// Extract remote package URLs and local package paths declared in `Package.swift` `dependencies: [...]`.
pub fn parse_package_swift_dependencies(
    manifest: &str,
    pkg_dir: &Path,
) -> (Vec<PathBuf>, Vec<String>) {
    let clean = strip_swift_comments(manifest);
    let mut local_paths = Vec::new();
    let mut remote_urls = Vec::new();
    for call_body in extract_balanced_calls(&clean, ".package(") {
        if let Some(rel_path) = extract_named_string_arg(call_body, "path") {
            let p = pkg_dir.join(rel_path);
            if !local_paths.contains(&p) {
                local_paths.push(p);
            }
        } else if let Some(url) = extract_named_string_arg(call_body, "url")
            && !remote_urls.contains(&url)
        {
            remote_urls.push(url);
        }
    }
    (local_paths, remote_urls)
}

/// Resolve a remote SwiftPM package checkout directory under:
/// 1. `<work_root>/SourcePackages/checkouts/<identity>`
/// 2. `<source_root>/SourcePackages/checkouts/<identity>`
/// 3. `<source_root>/.build/checkouts/<identity>`
/// 4. `<work_root>/.build/checkouts/<identity>`
///
/// Returns `Ok(Some((checkout_dir, confinement_root)))` when found, verifying strict path &
/// symlink confinement within `confinement_root`.
pub fn resolve_remote_spm_checkout_dir(
    identity_or_url: &str,
    source_root: &Path,
    work_root: &Path,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let identity = spm_package_identity_from_url(identity_or_url);
    if identity.is_empty()
        || identity == "."
        || identity == ".."
        || identity.contains('/')
        || identity.contains('\\')
    {
        bail!("invalid remote SwiftPM package identity derived from '{identity_or_url}'");
    }

    let checkout_roots: [(PathBuf, PathBuf); 4] = [
        (
            work_root.join("SourcePackages").join("checkouts"),
            work_root.join("SourcePackages").join("checkouts"),
        ),
        (
            source_root.join("SourcePackages").join("checkouts"),
            source_root.to_path_buf(),
        ),
        (
            source_root.join(".build").join("checkouts"),
            source_root.to_path_buf(),
        ),
        (
            work_root.join(".build").join("checkouts"),
            work_root.join(".build").join("checkouts"),
        ),
    ];

    for (checkouts_dir, confine_root) in checkout_roots {
        if !checkouts_dir.is_dir() {
            continue;
        }
        let exact = checkouts_dir.join(&identity);
        if dir_has_any_spm_manifest(&exact) {
            ensure_path_confined_to_source_root(&exact, &confine_root, "remote SwiftPM checkout")?;
            return Ok(Some((exact, confine_root)));
        }
        // Case-insensitive and hyphen/underscore-insensitive directory match (e.g. `SwiftCollections` vs `swift-collections`)
        if let Ok(entries) = fs::read_dir(&checkouts_dir) {
            let norm_id: String = identity
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            let mut subdirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            subdirs.sort();
            for sub in subdirs {
                let Some(fname) = sub.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let norm_fname: String = fname
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                let matches_id = fname.eq_ignore_ascii_case(&identity)
                    || (!norm_id.is_empty() && norm_fname == norm_id);
                if matches_id && dir_has_any_spm_manifest(&sub) {
                    ensure_path_confined_to_source_root(
                        &sub,
                        &confine_root,
                        "remote SwiftPM checkout",
                    )?;
                    return Ok(Some((sub, confine_root)));
                }
            }
        }
    }

    Ok(None)
}

fn format_synthesized_c_modulemap(module_name: &str, public_headers_dir: &Path) -> String {
    let abs_hdr =
        fs::canonicalize(public_headers_dir).unwrap_or_else(|_| public_headers_dir.to_path_buf());
    let escaped_dir = abs_hdr
        .display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!("module {module_name} {{\n    umbrella \"{escaped_dir}\"\n    export *\n}}\n")
}

/// Auto-synthesize a Clang `module.modulemap` (`module <ModuleName> { umbrella "<dir>" export * }`)
/// in `out_dir` if `public_headers_dir/module.modulemap` does not already exist.
pub fn ensure_or_synthesize_c_modulemap(
    module_name: &str,
    public_headers_dir: &Path,
    out_dir: &Path,
) -> Result<PathBuf> {
    let existing = public_headers_dir.join("module.modulemap");
    if existing.is_file() {
        return Ok(existing);
    }
    let body = format_synthesized_c_modulemap(module_name, public_headers_dir);
    fs::create_dir_all(out_dir)?;
    let out_path = out_dir.join("module.modulemap");
    fs::write(&out_path, body.as_bytes())
        .with_context(|| format!("writing synthesized modulemap {}", out_path.display()))?;
    Ok(out_path)
}

static SYNTH_MM_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Return `public_headers_dir/module.modulemap` when present, or atomically materialize a
/// content-addressed synthesized `module.modulemap` under `<cache_dir>/spm-mm/<sha256>/` so
/// every target and worktree referencing the same `umbrella` directory shares the exact same
/// canonical path and inode (preventing Clang duplicate-umbrella errors across cached modules).
pub fn ensure_or_synthesize_c_modulemap_cached(
    module_name: &str,
    public_headers_dir: &Path,
    cache_dir: &Path,
) -> Result<(PathBuf, bool)> {
    let existing = public_headers_dir.join("module.modulemap");
    if existing.is_file() {
        return Ok((existing, false));
    }
    let body = format_synthesized_c_modulemap(module_name, public_headers_dir);
    let digest = hex::encode(Sha256::digest(body.as_bytes()));
    let dir = cache_dir.join("spm-mm").join(&digest);
    let out_path = dir.join("module.modulemap");
    if !out_path.is_file() {
        fs::create_dir_all(&dir)?;
        let seq = SYNTH_MM_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = dir.join(format!(".tmp-{}-{seq}.modulemap", std::process::id()));
        fs::write(&tmp, body.as_bytes())
            .with_context(|| format!("writing synthesized modulemap {}", tmp.display()))?;
        if let Err(e) = fs::rename(&tmp, &out_path) {
            let _ = fs::remove_file(&tmp);
            if !out_path.is_file() {
                return Err(e).with_context(|| {
                    format!("committing synthesized modulemap {}", out_path.display())
                });
            }
        }
    }
    Ok((out_path, true))
}

/// Generate a Swift 5 + Swift 6 strict-concurrency (`Sendable`) clean `resource_bundle_accessor.swift`.
/// `Foundation.Bundle` is `Sendable` in Swift 6+, so `nonisolated static let module: Bundle` needs no
/// `nonisolated(unsafe)` (which would emit a warning and fail under `-warnings-as-errors`), while
/// remaining accessible from any actor context when `SWIFT_DEFAULT_ACTOR_ISOLATION = MainActor`.
pub fn render_swift6_sendable_bundle_module_accessor(bundle_name: &str) -> String {
    let escaped = bundle_name.replace('\\', "\\\\").replace('"', "\\\"");
    let body = format!(
        r#"        let bundleName = "{escaped}.bundle"
        let candidates: [URL?] = [
            Bundle.main.resourceURL,
            Bundle(for: BundleFinder.self).resourceURL,
            Bundle.main.bundleURL,
        ]
        for candidate in candidates {{
            if let bundleURL = candidate?.appendingPathComponent(bundleName),
               let bundle = Bundle(url: bundleURL) {{
                return bundle
            }}
        }}
        return Bundle.main"#
    );
    format!(
        "import class Foundation.Bundle\nimport struct Foundation.URL\n\nprivate class BundleFinder {{}}\n\nextension Foundation.Bundle {{\n    #if compiler(>=6.0)\n    nonisolated static let module: Bundle = {{\n{body}\n    }}()\n    #else\n    static let module: Bundle = {{\n{body}\n    }}()\n    #endif\n}}\n"
    )
}

/// Transitively collect all macro plugin names required by `target_names` across SPM targets.
pub fn collect_transitive_macro_deps<F>(
    seed_targets: &[String],
    known_macro_names: &BTreeSet<String>,
    mut deps_of: F,
) -> Vec<String>
where
    F: FnMut(&str) -> Vec<String>,
{
    let mut visited = BTreeSet::new();
    let mut stack: Vec<String> = seed_targets.to_vec();
    let mut needed_macros = Vec::new();

    while let Some(cur) = stack.pop() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        if known_macro_names.contains(&cur) && !needed_macros.contains(&cur) {
            needed_macros.push(cur.clone());
        }
        for dep in deps_of(&cur) {
            if known_macro_names.contains(&dep) && !needed_macros.contains(&dep) {
                needed_macros.push(dep.clone());
            }
            if !visited.contains(&dep) {
                stack.push(dep);
            }
        }
    }
    needed_macros.sort();
    needed_macros
}

pub(super) fn c99_identifier(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    if out.is_empty() {
        "_Macro".to_string()
    } else {
        out
    }
}
