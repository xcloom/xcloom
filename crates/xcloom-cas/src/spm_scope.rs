//! Cross-repo shared SwiftPM dependency scoping and fail-closed artifact attribution.
//!
//! Two distinct repositories pinning the same external SwiftPM package revision (e.g.
//! `keychain-swift @ 5e1b02b6a9da`) with the same Xcode toolchain, SDK build version,
//! platform, and build configuration derive the exact same per-pin scope key — even when
//! their `.xcodeproj` names, checkout paths, or remaining dependency graphs differ.
//!
//! Attribution is strictly fail-closed:
//! - Only content-addressed external package artifacts (`spm-mod`, `spm-dump`, `host-macros`,
//!   `spm-plugin-tools`) that uniquely resolve to an external pinned package are published into
//!   shared per-pin manifests.
//! - Repository-local SwiftPM packages, app targets, unattributed entries, and raw `clang/*.o`
//!   objects are NEVER published into cross-repo per-pin manifests; they stay strictly inside
//!   the repository's private project scope manifest.

use crate::direct_remote::{compute_direct_cas_scope_key, DirectCasLocalEntry};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Normalized external SwiftPM pin parsed from `Package.resolved` (v1, v2, or v3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ResolvedSpmPin {
    /// Lowercased SwiftPM package identity (e.g. `"keychain-swift"`, `"swift-syntax"`).
    pub identity: String,
    /// Canonical repository/registry location (credentials, scheme differences, trailing `/`
    /// and `.git` normalized away).
    pub location: String,
    /// Exact git commit revision (lowercased) or registry version string.
    pub revision: String,
    /// Optional semantic version string (e.g. `"24.0.0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional branch name when pinned by branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

/// Per-pin remote CAS manifest scope binding one [`ResolvedSpmPin`] to toolchain/SDK/flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpmPinScope {
    pub pin: ResolvedSpmPin,
    pub scope_key: String,
}

/// Complete remote CAS scope plan for one direct build: private project manifest + optional
/// legacy canonical `Package.resolved` manifest + cross-repo per-pin external SPM manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectCasScopePlan {
    pub project_scope_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_resolved_scope_key: Option<String>,
    #[serde(default)]
    pub spm_pin_scopes: Vec<SpmPinScope>,
}

impl DirectCasScopePlan {
    /// Deduplicated list of all scope keys to prefetch before a build.
    pub fn all_prefetch_scope_keys(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(self.spm_pin_scopes.len() + 2);
        for ps in &self.spm_pin_scopes {
            if seen.insert(ps.scope_key.clone()) {
                out.push(ps.scope_key.clone());
            }
        }
        if let Some(ref pk) = self.package_resolved_scope_key
            && seen.insert(pk.clone())
        {
            out.push(pk.clone());
        }
        if seen.insert(self.project_scope_key.clone()) {
            out.push(self.project_scope_key.clone());
        }
        out
    }
}

/// Inputs used after a build to strictly partition external pinned SPM artifacts from
/// repo-local artifacts.
#[derive(Debug, Clone)]
pub struct SpmAttributionContext {
    pub repo_root: PathBuf,
    pub cloned_source_packages_dirs: Vec<PathBuf>,
    pub spm_pin_scopes: Vec<SpmPinScope>,
}

/// Normalize a package URL / SSH spec into a canonical lowercase `host/path` form so
/// `https://github.com/Org/Repo.git`, `https://user:tok@github.com/Org/Repo/`, and
/// `git@github.com:Org/Repo.git` all canonicalize identically.
pub fn normalize_spm_location(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let stripped_scheme = if let Some((_scheme, rest)) = trimmed.split_once("://") {
        // Drop optional userinfo (`user:pass@host/path`).
        if let Some((_creds, host_and_path)) = rest.split_once('@') {
            host_and_path.to_string()
        } else {
            rest.to_string()
        }
    } else if let Some(rest) = trimmed.strip_prefix("git@") {
        // `git@github.com:org/repo.git` -> `github.com/org/repo.git`
        if let Some((host, path)) = rest.split_once(':') {
            format!("{host}/{}", path.trim_start_matches('/'))
        } else {
            rest.to_string()
        }
    } else {
        trimmed.to_string()
    };

    let lower = stripped_scheme.to_ascii_lowercase();
    lower
        .trim_end_matches('/')
        .strip_suffix(".git")
        .unwrap_or(lower.trim_end_matches('/'))
        .trim_end_matches('/')
        .to_string()
}

fn location_repo_slug(normalized_location: &str) -> Option<String> {
    normalized_location
        .rsplit('/')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
}

/// Normalize a package or target name for fuzzy cross-referencing between `Package.resolved`
/// identities (`keychain-swift`) and `Package.swift` names (`KeychainSwift`): lowercase ASCII
/// alphanumeric characters only.
fn normalize_match_token(raw: &str) -> String {
    raw.bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .map(|b| (b as char).to_ascii_lowercase())
        .collect()
}

/// Convert a SwiftPM target/package name into its C99 extended identifier (matching SwiftPM's
/// `c99extidentifier` rule where non-alnum chars become `_`).
fn c99_identifier(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// Parse normalized external pins from a `Package.resolved` JSON payload (supports v1, v2, and v3).
pub fn parse_package_resolved_pins(raw: &[u8]) -> Result<Vec<ResolvedSpmPin>> {
    let root: Value = serde_json::from_slice(raw).context("parsing Package.resolved JSON")?;
    let mut pins_set: BTreeSet<ResolvedSpmPin> = BTreeSet::new();

    // v2 / v3 format: top-level `pins: [...]`
    if let Some(arr) = root.get("pins").and_then(|v| v.as_array()) {
        for item in arr {
            let location_raw = item.get("location").and_then(|v| v.as_str()).unwrap_or("");
            let location = normalize_spm_location(location_raw);
            let identity_raw = item
                .get("identity")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase());
            let identity = identity_raw
                .or_else(|| location_repo_slug(&location))
                .unwrap_or_default();
            let state = item.get("state");
            let version = state
                .and_then(|s| s.get("version"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let branch = state
                .and_then(|s| s.get("branch"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let revision = state
                .and_then(|s| s.get("revision"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .or_else(|| version.clone())
                .unwrap_or_default();
            if identity.is_empty() || revision.is_empty() {
                continue;
            }
            pins_set.insert(ResolvedSpmPin {
                identity,
                location,
                revision,
                version,
                branch,
            });
        }
    }

    // v1 format: `object.pins: [...]`
    if let Some(arr) = root
        .get("object")
        .and_then(|o| o.get("pins"))
        .and_then(|v| v.as_array())
    {
        for item in arr {
            let repo_url = item
                .get("repositoryURL")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let location = normalize_spm_location(repo_url);
            let pkg_name = item
                .get("package")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase());
            // SwiftPM v2 derives `identity` from the repository URL's final path component.
            let identity = location_repo_slug(&location)
                .or(pkg_name)
                .unwrap_or_default();
            let state = item.get("state");
            let version = state
                .and_then(|s| s.get("version"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let branch = state
                .and_then(|s| s.get("branch"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let revision = state
                .and_then(|s| s.get("revision"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .or_else(|| version.clone())
                .unwrap_or_default();
            if identity.is_empty() || revision.is_empty() {
                continue;
            }
            pins_set.insert(ResolvedSpmPin {
                identity,
                location,
                revision,
                version,
                branch,
            });
        }
    }

    Ok(pins_set.into_iter().collect())
}

/// Discover all `Package.resolved` files under `repo_root` (SwiftPM root, `.xcodeproj`, `.xcworkspace`).
pub fn discover_package_resolved_files(repo_root: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let root_pr = repo_root.join("Package.resolved");
    if root_pr.is_file() {
        paths.push(root_pr);
    }
    if let Ok(rd) = fs::read_dir(repo_root) {
        for ent in rd.flatten() {
            let p = ent.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.ends_with(".xcodeproj") {
                let pr = p.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
                if pr.is_file() {
                    paths.push(pr);
                }
            } else if name.ends_with(".xcworkspace") {
                let pr = p.join("xcshareddata/swiftpm/Package.resolved");
                if pr.is_file() {
                    paths.push(pr);
                }
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Discover and parse all deduplicated external SwiftPM pins declared in `repo_root`.
pub fn discover_package_resolved_pins(repo_root: &Path) -> Vec<ResolvedSpmPin> {
    let mut merged = BTreeSet::new();
    for path in discover_package_resolved_files(repo_root) {
        if let Ok(raw) = fs::read(&path)
            && let Ok(pins) = parse_package_resolved_pins(&raw)
        {
            merged.extend(pins);
        }
    }
    merged.into_iter().collect()
}

/// Compute a canonical, repo-name- and path-independent fingerprint over all discovered
/// `Package.resolved` files in `repo_root`.
///
/// Unlike raw file-path hashing, two different repositories with different `.xcodeproj` names
/// or v1-vs-v2 formatting that pin the exact same dependency set produce the exact same hash.
pub fn canonical_package_resolved_fingerprint(repo_root: &Path) -> Option<String> {
    let files = discover_package_resolved_files(repo_root);
    if files.is_empty() {
        return None;
    }
    let pins = discover_package_resolved_pins(repo_root);
    if !pins.is_empty() {
        let mut h = Sha256::new();
        h.update(b"xcloom-pkg-resolved-canonical-v2\0");
        for p in &pins {
            h.update(p.identity.as_bytes());
            h.update(b"\0");
            h.update(p.location.as_bytes());
            h.update(b"\0");
            h.update(p.revision.as_bytes());
            h.update(b"\0");
            if let Some(ref v) = p.version {
                h.update(v.as_bytes());
            }
            h.update(b"\0");
            if let Some(ref b) = p.branch {
                h.update(b.as_bytes());
            }
            h.update(b"\n");
        }
        return Some(hex::encode(h.finalize()));
    }

    // Fallback for malformed or empty Package.resolved: hash sorted file digests without repo path.
    let mut digests: Vec<[u8; 32]> = files
        .iter()
        .filter_map(|p| fs::read(p).ok())
        .map(|b| Sha256::digest(&b).into())
        .collect();
    if digests.is_empty() {
        return None;
    }
    digests.sort();
    let mut h = Sha256::new();
    h.update(b"xcloom-pkg-resolved-raw-v2\0");
    for d in digests {
        h.update(d);
    }
    Some(hex::encode(h.finalize()))
}

/// Compute the deterministic 64-hex remote CAS scope key for one external [`ResolvedSpmPin`].
///
/// Bound to `(xcode_build_version, swift_version, sdk_build_version, platform, configuration,
/// pin.identity, pin.location, pin.revision, optional_flags_fingerprint)` so:
/// - Any two repositories pinning the exact same package revision with the same toolchain,
///   SDK build version, platform, configuration, and build flags hit the exact same scope key.
/// - Changing pin revision, Xcode build, Swift version, SDK build, platform, configuration,
///   or build flags produces a completely distinct scope key (zero false hits).
pub fn compute_spm_pin_scope_key(
    xcode_build_version: &str,
    swift_version: &str,
    sdk_build_version: &str,
    platform: &str,
    configuration: &str,
    pin: &ResolvedSpmPin,
) -> String {
    compute_spm_pin_scope_key_with_flags(
        xcode_build_version,
        swift_version,
        sdk_build_version,
        platform,
        configuration,
        pin,
        None,
    )
}

/// Like [`compute_spm_pin_scope_key`], also binding an optional normalized build-flags fingerprint.
pub fn compute_spm_pin_scope_key_with_flags(
    xcode_build_version: &str,
    swift_version: &str,
    sdk_build_version: &str,
    platform: &str,
    configuration: &str,
    pin: &ResolvedSpmPin,
    flags_fingerprint: Option<&str>,
) -> String {
    let mut fp = Sha256::new();
    fp.update(b"xcloom-spm-pin-fp-v1\0");
    fp.update(sdk_build_version.trim().as_bytes());
    fp.update(b"\0");
    fp.update(pin.identity.trim().to_ascii_lowercase().as_bytes());
    fp.update(b"\0");
    fp.update(pin.location.trim().to_ascii_lowercase().as_bytes());
    fp.update(b"\0");
    fp.update(pin.revision.trim().to_ascii_lowercase().as_bytes());
    fp.update(b"\0");
    if let Some(ff) = flags_fingerprint.map(str::trim).filter(|s| !s.is_empty()) {
        fp.update(ff.as_bytes());
    }
    let pin_fp = hex::encode(fp.finalize());
    compute_direct_cas_scope_key(
        "spm-pin-v1",
        xcode_build_version,
        swift_version,
        platform,
        configuration,
        &pin_fp,
    )
}

/// Compute a deterministic fingerprint over extra build settings relevant to SwiftPM compilation
/// (ignoring per-build ephemeral stamps like `CURRENT_PROJECT_VERSION` and path-dependent roots).
pub fn compute_spm_flags_fingerprint(
    extra_build_settings: &BTreeMap<String, String>,
) -> Option<String> {
    const RELEVANT_KEYS: &[&str] = &[
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS",
        "OTHER_SWIFT_FLAGS",
        "GCC_PREPROCESSOR_DEFINITIONS",
        "OTHER_CFLAGS",
        "OTHER_CPLUSPLUSFLAGS",
        "SWIFT_VERSION",
        "SWIFT_STRICT_CONCURRENCY",
        "SWIFT_UPCOMING_FEATURE_FLAGS",
        "ENABLE_TESTING_SEARCH_PATHS",
    ];
    let mut relevant: BTreeMap<&str, &str> = BTreeMap::new();
    for &k in RELEVANT_KEYS {
        if let Some(v) = extra_build_settings.get(k) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                relevant.insert(k, trimmed);
            }
        }
    }
    if relevant.is_empty() {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"xcloom-spm-flags-v1\0");
    for (k, v) in relevant {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    Some(hex::encode(h.finalize()))
}

/// Compute the complete [`DirectCasScopePlan`] for a repository given resolved toolchain metadata.
#[allow(clippy::too_many_arguments)]
pub fn compute_direct_cas_scope_plan(
    repo_root: &Path,
    project_fingerprint: &str,
    domain: &str,
    xcode_build_version: &str,
    swift_version: &str,
    sdk_build_version: &str,
    platform: &str,
    configuration: &str,
    spm_flags_fingerprint: Option<&str>,
) -> DirectCasScopePlan {
    let project_scope_key = compute_direct_cas_scope_key(
        domain,
        xcode_build_version,
        swift_version,
        platform,
        configuration,
        project_fingerprint,
    );
    let package_resolved_scope_key = canonical_package_resolved_fingerprint(repo_root).map(|fp| {
        let mut combined = fp;
        if !sdk_build_version.trim().is_empty() {
            combined.push(':');
            combined.push_str(sdk_build_version.trim());
        }
        if let Some(ff) = spm_flags_fingerprint
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            combined.push(':');
            combined.push_str(ff);
        }
        compute_direct_cas_scope_key(
            "package-resolved",
            xcode_build_version,
            swift_version,
            platform,
            configuration,
            &combined,
        )
    });
    let pins = discover_package_resolved_pins(repo_root);
    let spm_pin_scopes = pins
        .into_iter()
        .map(|pin| {
            let scope_key = compute_spm_pin_scope_key_with_flags(
                xcode_build_version,
                swift_version,
                sdk_build_version,
                platform,
                configuration,
                &pin,
                spm_flags_fingerprint,
            );
            SpmPinScope { pin, scope_key }
        })
        .collect();

    DirectCasScopePlan {
        project_scope_key,
        package_resolved_scope_key,
        spm_pin_scopes,
    }
}

// ---------------------------------------------------------------------------
// Fail-Closed External SPM Entry Attribution
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct ParsedPackageSwiftNames {
    package_name: Option<String>,
    target_names: BTreeSet<String>,
}

/// Lightweight parser extracting `Package(name: "...")` and declared target/macro/plugin names
/// from a `Package.swift` source string without invoking `swift`.
fn extract_package_swift_names(src: &str) -> ParsedPackageSwiftNames {
    let mut out = ParsedPackageSwiftNames::default();
    let cleaned = strip_swift_comments(src);

    // Find `Package(` then first `name: "..."` inside its immediate arguments.
    if let Some(pkg_idx) = cleaned.find("Package(") {
        let slice = &cleaned[pkg_idx + "Package(".len()..];
        let search_window = &slice[..slice.len().min(512)];
        if let Some(n) = extract_named_string_arg(search_window, "name") {
            out.package_name = Some(n);
        }
    }

    const TARGET_CTORS: &[&str] = &[
        ".target(",
        ".executableTarget(",
        ".macro(",
        ".plugin(",
        ".systemLibrary(",
        ".binaryTarget(",
        ".testTarget(",
        "Target.target(",
        "Target.executableTarget(",
        "Target.macro(",
        "Target.plugin(",
        "Target.systemLibrary(",
        "Target.binaryTarget(",
    ];

    for ctor in TARGET_CTORS {
        let mut pos = 0usize;
        while let Some(rel) = cleaned[pos..].find(ctor) {
            let start = pos + rel + ctor.len();
            let window = &cleaned[start..cleaned.len().min(start + 256)];
            if let Some(tname) = extract_named_string_arg(window, "name") {
                out.target_names.insert(tname);
            }
            pos = start;
        }
    }

    out
}

fn strip_swift_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            let c = bytes[i];
            out.push(c as char);
            if c == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if c == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else {
            // Preserve UTF-8 multi-byte chars cleanly.
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn extract_named_string_arg(window: &str, label: &str) -> Option<String> {
    let mut pos = 0usize;
    while let Some(rel) = window[pos..].find(label) {
        let idx = pos + rel;
        let bytes = window.as_bytes();
        let before_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        let mut after = idx + label.len();
        while after < bytes.len() && bytes[after].is_ascii_whitespace() {
            after += 1;
        }
        if before_ok && after < bytes.len() && bytes[after] == b':' {
            after += 1;
            while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                after += 1;
            }
            if after < bytes.len() && bytes[after] == b'"' {
                let str_start = after + 1;
                let mut cur = str_start;
                while cur < bytes.len() {
                    if bytes[cur] == b'\\' {
                        cur += 2;
                        continue;
                    }
                    if bytes[cur] == b'"' {
                        let val = window[str_start..cur].trim();
                        if !val.is_empty() {
                            return Some(val.to_string());
                        }
                        break;
                    }
                    cur += 1;
                }
            }
        }
        pos = idx + label.len();
    }
    None
}

fn collect_local_package_swift_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 5 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if p.is_file() && (name == "Package.swift" || name.starts_with("Package@swift-")) {
            out.push(p);
        } else if p.is_dir() {
            let skip = matches!(
                name,
                "SourcePackages"
                    | "checkouts"
                    | "DerivedData"
                    | "Pods"
                    | "Carthage"
                    | "node_modules"
                    | "target"
                    | "build"
            ) || name.ends_with(".xcodeproj")
                || name.ends_with(".xcworkspace")
                || name.ends_with(".xcframework")
                || name.ends_with(".app");
            if !skip {
                collect_local_package_swift_files(&p, depth + 1, out);
            }
        }
    }
}

/// Fail-closed attributor mapping local direct-CAS entries to verified external per-pin scopes.
#[derive(Debug, Default)]
pub struct SpmEntryAttributor {
    /// Lowercased repo-local package & module names strictly barred from cross-repo sharing.
    local_excluded_names: BTreeSet<String>,
    /// Normalized package token (`normalize_match_token`) -> set of matching external pin scopes.
    pkg_token_to_scopes: BTreeMap<String, BTreeSet<String>>,
    /// Lowercased module/target name (raw and C99) -> set of matching external pin scopes.
    module_to_scopes: BTreeMap<String, BTreeSet<String>>,
}

impl SpmEntryAttributor {
    /// Build an attributor from [`SpmAttributionContext`] and the current build's scanned CAS
    /// entries (inspecting `spm-dump/*.json` for exact dynamically computed target graphs).
    pub fn build(ctx: &SpmAttributionContext, local_entries: &[DirectCasLocalEntry]) -> Self {
        let mut attr = Self::default();
        if ctx.spm_pin_scopes.is_empty() {
            return attr;
        }

        // 1. Collect all repo-local SwiftPM package & target names to strictly exclude.
        let mut local_manifests = Vec::new();
        collect_local_package_swift_files(&ctx.repo_root, 0, &mut local_manifests);
        for mf in local_manifests {
            if let Some(dir_name) = mf
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
            {
                attr.add_local_exclusion(dir_name);
            }
            if let Ok(src) = fs::read_to_string(&mf) {
                let parsed = extract_package_swift_names(&src);
                if let Some(pkg) = parsed.package_name {
                    attr.add_local_exclusion(&pkg);
                }
                for t in parsed.target_names {
                    attr.add_local_exclusion(&t);
                }
            }
        }

        // 2. Seed external package tokens from `Package.resolved` pins.
        for ps in &ctx.spm_pin_scopes {
            attr.register_pkg_token(&ps.pin.identity, &ps.scope_key);
            if let Some(slug) = location_repo_slug(&ps.pin.location) {
                attr.register_pkg_token(&slug, &ps.scope_key);
            }
        }

        // 3. Inspect external checkout directories (`SourcePackages/checkouts/*`) to map
        //    checkout folder -> Package.swift package name & targets -> pin scope.
        let mut checkout_roots: Vec<PathBuf> = Vec::new();
        for sp_dir in &ctx.cloned_source_packages_dirs {
            let checkouts = sp_dir.join("checkouts");
            if checkouts.is_dir() {
                checkout_roots.push(checkouts);
            } else if sp_dir.is_dir() {
                checkout_roots.push(sp_dir.clone());
            }
        }
        let repo_sp_checkouts = ctx.repo_root.join(".build/checkouts");
        if repo_sp_checkouts.is_dir() {
            checkout_roots.push(repo_sp_checkouts);
        }

        for root in checkout_roots {
            let Ok(rd) = fs::read_dir(&root) else {
                continue;
            };
            for ent in rd.flatten() {
                let pkg_dir = ent.path();
                if !pkg_dir.is_dir() {
                    continue;
                }
                let Some(dir_name) = pkg_dir.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Some(scope_key) = attr.unique_scope_for_pkg_name(dir_name) else {
                    continue;
                };
                let mut mf_paths = Vec::new();
                let main_mf = pkg_dir.join("Package.swift");
                if main_mf.is_file() {
                    mf_paths.push(main_mf);
                }
                if let Ok(prd) = fs::read_dir(&pkg_dir) {
                    for pent in prd.flatten() {
                        let pp = pent.path();
                        if pp.is_file()
                            && let Some(n) = pp.file_name().and_then(|s| s.to_str())
                            && n.starts_with("Package@swift-")
                            && n.ends_with(".swift")
                        {
                            mf_paths.push(pp);
                        }
                    }
                }
                for mf in mf_paths {
                    if let Ok(src) = fs::read_to_string(&mf) {
                        let parsed = extract_package_swift_names(&src);
                        if let Some(pkg) = parsed.package_name {
                            attr.register_pkg_token(&pkg, &scope_key);
                        }
                        for t in parsed.target_names {
                            attr.register_module_name(&t, &scope_key);
                        }
                    }
                }
            }
        }

        // 4. Enrich exact target/module lists from external `spm-dump/*.json` artifacts produced
        //    during the build (covers dynamically computed Swift target loops in Package.swift).
        for ent in local_entries {
            if ent.bucket != "spm-dump" || !ent.path.is_file() {
                continue;
            }
            let Ok(raw) = fs::read(&ent.path) else {
                continue;
            };
            let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
                continue;
            };
            if dump_json_has_filesystem_dep(&val) {
                continue;
            }
            let Some(pkg_name) = val.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            if attr.is_locally_excluded(pkg_name) {
                continue;
            }
            let Some(scope_key) = attr.unique_scope_for_pkg_name(pkg_name) else {
                continue;
            };
            attr.register_pkg_token(pkg_name, &scope_key);
            if let Some(targets) = val.get("targets").and_then(|v| v.as_array()) {
                for t in targets {
                    if let Some(tname) = t.get("name").and_then(|v| v.as_str()) {
                        attr.register_module_name(tname, &scope_key);
                    }
                }
            }
            if let Some(products) = val.get("products").and_then(|v| v.as_array()) {
                for p in products {
                    if let Some(pname) = p.get("name").and_then(|v| v.as_str()) {
                        attr.register_module_name(pname, &scope_key);
                    }
                }
            }
        }

        attr
    }

    fn add_local_exclusion(&mut self, name: &str) {
        let low = name.trim().to_ascii_lowercase();
        if !low.is_empty() {
            self.local_excluded_names.insert(low.clone());
            self.local_excluded_names
                .insert(c99_identifier(&low).to_ascii_lowercase());
            let norm = normalize_match_token(&low);
            if !norm.is_empty() {
                self.local_excluded_names.insert(norm);
            }
        }
    }

    fn is_locally_excluded(&self, name: &str) -> bool {
        let low = name.trim().to_ascii_lowercase();
        let c99 = c99_identifier(&low);
        let norm = normalize_match_token(&low);
        self.local_excluded_names.contains(&low)
            || self.local_excluded_names.contains(&c99)
            || (!norm.is_empty() && self.local_excluded_names.contains(&norm))
    }

    fn register_pkg_token(&mut self, raw: &str, scope_key: &str) {
        let norm = normalize_match_token(raw);
        if !norm.is_empty() {
            self.pkg_token_to_scopes
                .entry(norm)
                .or_default()
                .insert(scope_key.to_string());
        }
    }

    fn register_module_name(&mut self, raw: &str, scope_key: &str) {
        let low = raw.trim().to_ascii_lowercase();
        if low.is_empty() {
            return;
        }
        self.module_to_scopes
            .entry(low.clone())
            .or_default()
            .insert(scope_key.to_string());
        let c99 = c99_identifier(&low);
        if c99 != low {
            self.module_to_scopes
                .entry(c99)
                .or_default()
                .insert(scope_key.to_string());
        }
    }

    fn unique_scope_for_pkg_name(&self, raw: &str) -> Option<String> {
        if self.is_locally_excluded(raw) {
            return None;
        }
        let norm = normalize_match_token(raw);
        let scopes = self.pkg_token_to_scopes.get(&norm)?;
        if scopes.len() == 1 {
            scopes.iter().next().cloned()
        } else {
            None
        }
    }

    fn unique_scope_for_module(&self, raw: &str) -> Option<String> {
        if self.is_locally_excluded(raw) {
            return None;
        }
        let low = raw.trim().to_ascii_lowercase();
        if let Some(scopes) = self.module_to_scopes.get(&low) {
            if scopes.len() == 1 {
                return scopes.iter().next().cloned();
            }
            return None;
        }
        let c99 = c99_identifier(&low);
        if let Some(scopes) = self.module_to_scopes.get(&c99) {
            if scopes.len() == 1 {
                return scopes.iter().next().cloned();
            }
            return None;
        }
        // Single-target packages frequently match their normalized package identity directly.
        self.unique_scope_for_pkg_name(raw)
    }

    /// Return the unique external per-pin `scope_key` owning `entry`, or `None` if `entry` is
    /// repo-local, non-SPM, unattributed, or ambiguous (strict fail-closed).
    pub fn attribute_entry(&self, entry: &DirectCasLocalEntry) -> Option<String> {
        match entry.bucket.as_str() {
            "spm-mod" => {
                let meta_path = entry.path.join("spm-meta.json");
                let raw = fs::read_to_string(&meta_path).ok()?;
                let val: Value = serde_json::from_str(&raw).ok()?;
                let module_name = val.get("module_name").and_then(|v| v.as_str())?;
                self.unique_scope_for_module(module_name)
            }
            "spm-dump" => {
                let raw = fs::read(&entry.path).ok()?;
                let val: Value = serde_json::from_slice(&raw).ok()?;
                if dump_json_has_filesystem_dep(&val) {
                    return None;
                }
                let pkg_name = val.get("name").and_then(|v| v.as_str())?;
                self.unique_scope_for_pkg_name(pkg_name)
            }
            "host-macros" | "spm-plugin-tools" => {
                // Inspect staged executable names (all non-hidden files under `staged/` or root).
                let probe_dir = if entry.path.join("staged").is_dir() {
                    entry.path.join("staged")
                } else {
                    entry.path.clone()
                };
                let rd = fs::read_dir(&probe_dir).ok()?;
                let mut matched_scopes = BTreeSet::new();
                let mut saw_candidate = false;
                for ent in rd.flatten() {
                    let p = ent.path();
                    if !p.is_file() {
                        continue;
                    }
                    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if fname.starts_with('.')
                        || fname.ends_with(".json")
                        || fname.ends_with(".d")
                        || fname.ends_with(".o")
                        || fname.ends_with(".a")
                    {
                        continue;
                    }
                    saw_candidate = true;
                    let Some(sk) = self.unique_scope_for_module(fname) else {
                        // Any unattributed or local executable fails the whole entry closed.
                        return None;
                    };
                    matched_scopes.insert(sk);
                }
                if saw_candidate && matched_scopes.len() == 1 {
                    matched_scopes.into_iter().next()
                } else {
                    None
                }
            }
            // All other buckets (`clang`, `swift-wmo`, `actool`, `ibtool`, `link`, `dsym`,
            // `signed-appex`, `spm-plugin-out`, `plugin-shim`, ...) stay strictly in the
            // repo's private project manifest.
            _ => None,
        }
    }
}

fn dump_json_has_filesystem_dep(val: &Value) -> bool {
    let Some(deps) = val.get("dependencies").and_then(|v| v.as_array()) else {
        return false;
    };
    deps.iter().any(|d| d.get("fileSystem").is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parses_package_resolved_v1_v2_v3_and_normalizes_urls() {
        let v1 = br#"{
          "object": {
            "pins": [
              {
                "package": "KeychainSwift",
                "repositoryURL": "git@github.com:evgenyneu/keychain-swift.git",
                "state": { "branch": null, "revision": "5E1B02B6A9DA1111111111111111111111111111", "version": "24.0.0" }
              }
            ]
          },
          "version": 1
        }"#;
        let v2 = br#"{
          "pins": [
            {
              "identity": "keychain-swift",
              "kind": "remoteSourceControl",
              "location": "https://user:secret@github.com/evgenyneu/keychain-swift.git/",
              "state": { "revision": "5e1b02b6a9da1111111111111111111111111111", "version": "24.0.0" }
            }
          ],
          "version": 2
        }"#;
        let v3 = br#"{
          "originHash": "deadbeef",
          "pins": [
            {
              "identity": "keychain-swift",
              "kind": "remoteSourceControl",
              "location": "https://github.com/evgenyneu/keychain-swift",
              "state": { "revision": "5e1b02b6a9da1111111111111111111111111111", "version": "24.0.0" }
            }
          ],
          "version": 3
        }"#;

        let p1 = parse_package_resolved_pins(v1).unwrap();
        let p2 = parse_package_resolved_pins(v2).unwrap();
        let p3 = parse_package_resolved_pins(v3).unwrap();
        assert_eq!(p1.len(), 1);
        assert_eq!(p1, p2);
        assert_eq!(p2, p3);
        assert_eq!(p1[0].identity, "keychain-swift");
        assert_eq!(p1[0].location, "github.com/evgenyneu/keychain-swift");
        assert_eq!(p1[0].revision, "5e1b02b6a9da1111111111111111111111111111");
    }

    #[test]
    fn two_different_repos_sharing_a_pin_derive_identical_pin_scope_and_distinct_project_scopes() {
        let td = TempDir::new().unwrap();
        let repo_a = td.path().join("icecubes-clone");
        let repo_b = td.path().join("swiftfin-clone");

        let pr_a = repo_a.join(
            "IceCubesApp.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved",
        );
        let pr_b = repo_b
            .join("Swiftfin.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
        fs::create_dir_all(pr_a.parent().unwrap()).unwrap();
        fs::create_dir_all(pr_b.parent().unwrap()).unwrap();

        fs::write(
            &pr_a,
            r#"{
              "pins": [
                {
                  "identity": "keychain-swift",
                  "kind": "remoteSourceControl",
                  "location": "https://github.com/evgenyneu/keychain-swift.git",
                  "state": { "revision": "5e1b02b6a9da1234567890abcdef1234567890ab", "version": "24.0.0" }
                },
                {
                  "identity": "only-in-repo-a",
                  "kind": "remoteSourceControl",
                  "location": "https://github.com/example/only-a.git",
                  "state": { "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "version": "1.0.0" }
                }
              ],
              "version": 2
            }"#,
        )
        .unwrap();

        fs::write(
            &pr_b,
            r#"{
              "pins": [
                {
                  "identity": "keychain-swift",
                  "kind": "remoteSourceControl",
                  "location": "git@github.com:evgenyneu/keychain-swift.git",
                  "state": { "revision": "5e1b02b6a9da1234567890abcdef1234567890ab", "version": "24.0.0" }
                },
                {
                  "identity": "only-in-repo-b",
                  "kind": "remoteSourceControl",
                  "location": "https://github.com/example/only-b.git",
                  "state": { "revision": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "version": "2.0.0" }
                }
              ],
              "version": 3
            }"#,
        )
        .unwrap();

        let plan_a = compute_direct_cas_scope_plan(
            &repo_a,
            "fp-repo-a",
            "project",
            "16C5032a",
            "swift 6.2",
            "22C150",
            "ios-simulator",
            "Debug",
            None,
        );
        let plan_b = compute_direct_cas_scope_plan(
            &repo_b,
            "fp-repo-b",
            "project",
            "16C5032a",
            "swift 6.2",
            "22C150",
            "ios-simulator",
            "Debug",
            None,
        );

        assert_ne!(plan_a.project_scope_key, plan_b.project_scope_key);
        assert_ne!(
            plan_a.package_resolved_scope_key, plan_b.package_resolved_scope_key,
            "different total pin graphs must produce different monolithic Package.resolved scopes"
        );

        let kc_a = plan_a
            .spm_pin_scopes
            .iter()
            .find(|p| p.pin.identity == "keychain-swift")
            .unwrap();
        let kc_b = plan_b
            .spm_pin_scopes
            .iter()
            .find(|p| p.pin.identity == "keychain-swift")
            .unwrap();
        assert_eq!(
            kc_a.scope_key, kc_b.scope_key,
            "shared external pin across two distinct repos MUST derive the exact same per-pin scope key"
        );

        // Changing revision, SDK build, Xcode build, configuration, or flags MUST invalidate the scope key.
        let mut diff_rev = kc_a.pin.clone();
        diff_rev.revision = "ffffffffffffffffffffffffffffffffffffffff".into();
        assert_ne!(
            kc_a.scope_key,
            compute_spm_pin_scope_key(
                "16C5032a",
                "swift 6.2",
                "22C150",
                "ios-simulator",
                "Debug",
                &diff_rev
            )
        );
        assert_ne!(
            kc_a.scope_key,
            compute_spm_pin_scope_key(
                "16C5032a",
                "swift 6.2",
                "22D999",
                "ios-simulator",
                "Debug",
                &kc_a.pin
            )
        );
        assert_ne!(
            kc_a.scope_key,
            compute_spm_pin_scope_key(
                "16C5032a",
                "swift 6.2",
                "22C150",
                "ios-simulator",
                "Release",
                &kc_a.pin
            )
        );
        assert_ne!(
            kc_a.scope_key,
            compute_spm_pin_scope_key_with_flags(
                "16C5032a",
                "swift 6.2",
                "22C150",
                "ios-simulator",
                "Debug",
                &kc_a.pin,
                Some("custom-flags-fp"),
            )
        );
    }

    #[test]
    fn attributor_shares_only_verified_external_spm_entries_and_blocks_local_leakage() {
        let td = TempDir::new().unwrap();
        let repo = td.path().join("repo-a");
        let sp_dir = td.path().join("DerivedData/SourcePackages");
        let cas = td.path().join("direct-cas");

        // Local SwiftPM package inside repo (MUST NOT leak).
        let local_pkg = repo.join("Packages/SecretLocalKit");
        fs::create_dir_all(&local_pkg).unwrap();
        fs::write(
            local_pkg.join("Package.swift"),
            r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SecretLocalKit",
    targets: [.target(name: "SecretLocalCore")]
)
"#,
        )
        .unwrap();

        // External checkout under SourcePackages/checkouts/keychain-swift
        let ext_checkout = sp_dir.join("checkouts/keychain-swift");
        fs::create_dir_all(&ext_checkout).unwrap();
        fs::write(
            ext_checkout.join("Package.swift"),
            r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "KeychainSwift",
    targets: [
        .target(name: "KeychainSwift"),
        .macro(name: "KeychainMacros")
    ]
)
"#,
        )
        .unwrap();

        let pin = ResolvedSpmPin {
            identity: "keychain-swift".into(),
            location: "github.com/evgenyneu/keychain-swift".into(),
            revision: "5e1b02b6a9da1234567890abcdef1234567890ab".into(),
            version: Some("24.0.0".into()),
            branch: None,
        };
        let pin_scope = compute_spm_pin_scope_key(
            "16C5032a",
            "swift 6.2",
            "22C150",
            "ios-simulator",
            "Debug",
            &pin,
        );

        // Populate CAS entries:
        // 1. External spm-mod (KeychainSwift) -> SHARED
        let k_ext_mod = "1111111111111111111111111111111111111111111111111111111111111111";
        let ext_mod_dir = cas.join("spm-mod").join(k_ext_mod);
        fs::create_dir_all(&ext_mod_dir).unwrap();
        fs::write(
            ext_mod_dir.join("spm-meta.json"),
            r#"{"key":"1111","module_name":"KeychainSwift"}"#,
        )
        .unwrap();

        // 2. Repo-local spm-mod (SecretLocalCore) -> BLOCKED
        let k_loc_mod = "2222222222222222222222222222222222222222222222222222222222222222";
        let loc_mod_dir = cas.join("spm-mod").join(k_loc_mod);
        fs::create_dir_all(&loc_mod_dir).unwrap();
        fs::write(
            loc_mod_dir.join("spm-meta.json"),
            r#"{"key":"2222","module_name":"SecretLocalCore"}"#,
        )
        .unwrap();

        // 3. External host-macro (KeychainMacros) -> SHARED
        let k_ext_macro = "3333333333333333333333333333333333333333333333333333333333333333";
        let ext_macro_dir = cas.join("host-macros").join(k_ext_macro).join("staged");
        fs::create_dir_all(&ext_macro_dir).unwrap();
        fs::write(ext_macro_dir.join("KeychainMacros"), b"macro-bin").unwrap();

        // 4. External spm-dump (KeychainSwift) -> SHARED
        let k_ext_dump = "4444444444444444444444444444444444444444444444444444444444444444.json";
        fs::create_dir_all(cas.join("spm-dump")).unwrap();
        let ext_dump_path = cas.join("spm-dump").join(k_ext_dump);
        fs::write(
            &ext_dump_path,
            r#"{"name":"KeychainSwift","dependencies":[],"targets":[{"name":"KeychainSwift"}]}"#,
        )
        .unwrap();

        // 5. Local path-dep spm-dump -> BLOCKED
        let k_loc_dump = "5555555555555555555555555555555555555555555555555555555555555555.json";
        let loc_dump_path = cas.join("spm-dump").join(k_loc_dump);
        fs::write(
            &loc_dump_path,
            r#"{"name":"KeychainSwift","dependencies":[{"fileSystem":[{"path":"/tmp/local"}]}],"targets":[]}"#,
        )
        .unwrap();

        // 6. App clang/*.o -> BLOCKED
        let k_clang = "6666666666666666666666666666666666666666666666666666666666666666.o";
        fs::create_dir_all(cas.join("clang")).unwrap();
        let clang_path = cas.join("clang").join(k_clang);
        fs::write(&clang_path, b"app-private-obj").unwrap();

        let entries = vec![
            DirectCasLocalEntry {
                bucket: "spm-mod".into(),
                key: k_ext_mod.into(),
                path: ext_mod_dir,
                size_bytes: 64,
            },
            DirectCasLocalEntry {
                bucket: "spm-mod".into(),
                key: k_loc_mod.into(),
                path: loc_mod_dir,
                size_bytes: 64,
            },
            DirectCasLocalEntry {
                bucket: "host-macros".into(),
                key: k_ext_macro.into(),
                path: cas.join("host-macros").join(k_ext_macro),
                size_bytes: 64,
            },
            DirectCasLocalEntry {
                bucket: "spm-dump".into(),
                key: k_ext_dump.into(),
                path: ext_dump_path,
                size_bytes: 64,
            },
            DirectCasLocalEntry {
                bucket: "spm-dump".into(),
                key: k_loc_dump.into(),
                path: loc_dump_path,
                size_bytes: 64,
            },
            DirectCasLocalEntry {
                bucket: "clang".into(),
                key: k_clang.into(),
                path: clang_path,
                size_bytes: 64,
            },
        ];

        let ctx = SpmAttributionContext {
            repo_root: repo,
            cloned_source_packages_dirs: vec![sp_dir],
            spm_pin_scopes: vec![SpmPinScope {
                pin,
                scope_key: pin_scope.clone(),
            }],
        };
        let attr = SpmEntryAttributor::build(&ctx, &entries);

        assert_eq!(
            attr.attribute_entry(&entries[0]).as_deref(),
            Some(pin_scope.as_str())
        );
        assert_eq!(
            attr.attribute_entry(&entries[1]),
            None,
            "local spm-mod must never leak"
        );
        assert_eq!(
            attr.attribute_entry(&entries[2]).as_deref(),
            Some(pin_scope.as_str())
        );
        assert_eq!(
            attr.attribute_entry(&entries[3]).as_deref(),
            Some(pin_scope.as_str())
        );
        assert_eq!(
            attr.attribute_entry(&entries[4]),
            None,
            "fileSystem-dep spm-dump must never leak"
        );
        assert_eq!(
            attr.attribute_entry(&entries[5]),
            None,
            "app clang/*.o must never leak"
        );
    }
}
