//! Unified SwiftPM product resolution, preflight verification, and stale-hint reconciliation
//! shared by preflight, app builds, unit-test builds, and watchOS companion builds.

use super::declarative::{
    extract_balanced, extract_balanced_parens, extract_named_string_arg, extract_string_literals,
    find_top_level_named_arg, prescan_package_swift_dep_refs, split_top_level_commas,
    try_parse_declarative_package_swift, try_parse_declarative_package_swift_inner,
    unquote_swift_string,
};
use super::graph::{
    discover_preseeded_source_packages, normalize_spm_identity, parse_swift_version_tuple,
    select_active_package_swift_file,
};
use super::plugins;
use crate::pbxproj_build::{
    c99_ext_identifier, display_rel, ensure_path_confined_to_source_root, PbxProject,
    ResolvedPbxTarget,
};
use crate::spm_macros::{
    dir_has_any_spm_manifest, enforce_zero_trust_spm_tree, extract_balanced_calls,
    strip_swift_comments,
};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// Outcome of fast, subprocess-free SwiftPM product verification across a set of Xcode targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpmProductCheckOutcome {
    Ok,
    MissingRemoteCheckouts(Vec<String>),
    Fallback(String),
}

/// Optional target, architecture, and cache parameters for [`verify_pbx_spm_products_for_platform`].
#[derive(Debug, Default, Clone, Copy)]
pub struct PbxSpmVerifyOptions<'a> {
    pub platform: Option<ApplePlatform>,
    pub target_arch: Option<&'a str>,
    pub swift_version_hint: Option<&'a str>,
    pub cache_dir: Option<&'a Path>,
    pub developer_dir: Option<&'a Path>,
    /// When `true` (trusted read-only preflight on a scheme with `BuildAction` `<PreActions>`
    /// shell scripts), local SwiftPM packages or local binary artifacts not yet present on disk
    /// are deferred so `<PreActions>` can download/generate them; confinement is still enforced
    /// and the actual build fails closed if they remain missing after `<PreActions>`.
    pub allow_deferred_local_packages: bool,
}

/// Request parameters for verifying a standalone `Package.swift` for Direct Engine build or test.
pub struct StandaloneSpmVerifyRequest<'a> {
    pub pkg_root: &'a Path,
    pub confine_root: &'a Path,
    pub scheme: &'a str,
    pub platform: ApplePlatform,
    pub for_tests: bool,
    pub cloned_source_packages_dirs: &'a [PathBuf],
    pub allow_untrusted_plugins: bool,
    pub swift_version_hint: Option<&'a str>,
    pub cache_dir: Option<&'a Path>,
    pub developer_dir: Option<&'a Path>,
}

/// Outcome of standalone `Package.swift` Direct Engine preflight verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandaloneSpmVerifyOutcome {
    Ok {
        /// Sorted root `testTarget` names discovered in `Package.swift` (populated when `for_tests`).
        root_test_targets: Vec<String>,
    },
    MissingRemoteCheckouts(Vec<String>),
    UnknownScheme(String),
    Fallback(String),
}

/// Resolved & stale-hint-reconciled seed lists passed into `load_full_spm_graph`.
#[derive(Debug, Clone, Default)]
pub struct SpmProductSeeds {
    pub locals: Vec<PathBuf>,
    pub remotes: Vec<String>,
    pub products: Vec<(Option<String>, String)>,
}

struct ManifestProductIndex {
    names: BTreeSet<String>,
    imperative_fallback_text: Option<String>,
}

impl ManifestProductIndex {
    fn provides(&self, product_name: &str) -> bool {
        if self.names.contains(product_name) {
            return true;
        }
        if let Some(ref text) = self.imperative_fallback_text {
            let quoted = format!("\"{product_name}\"");
            if text.contains(&quoted) {
                return true;
            }
        }
        false
    }
}

fn extract_swift_str_arg(s: &str, label: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = s[offset..].find(label) {
        let pos = offset + rel;
        let prev_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let after_pos = pos + label.len();
        if prev_ok {
            let after = s[after_pos..].trim_start();
            if let Some(after_colon) = after.strip_prefix(':') {
                let val_part = after_colon.trim_start();
                if let Some(stripped) = val_part.strip_prefix('"') {
                    let end = stripped.find('"')?;
                    return Some(stripped[..end].to_string());
                }
            }
        }
        offset = after_pos;
    }
    None
}

fn extract_swift_name_arg(s: &str) -> Option<String> {
    extract_swift_str_arg(s, "name")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ManifestTargetKind {
    Regular,
    Executable,
    Test,
    Binary,
    System,
    Macro,
    Plugin,
}

#[derive(Debug, Clone)]
pub(super) enum ManifestTargetDep {
    Target(String),
    Product {
        product_name: String,
        package_ref: String,
    },
    ByName(String),
}

#[derive(Debug, Clone)]
pub(super) enum ManifestPluginUsage {
    LocalPlugin(String),
    PackagePlugin {
        plugin_name: String,
        package_ref: String,
    },
}

#[derive(Debug, Clone)]
pub(super) struct ManifestTargetInfo {
    pub(super) name: String,
    pub(super) kind: ManifestTargetKind,
    pub(super) local_binary_path: Option<String>,
    pub(super) deps: Vec<ManifestTargetDep>,
    pub(super) plugin_usages: Vec<ManifestPluginUsage>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct ParsedManifestGraph {
    pub(super) package_name_ident: Option<String>,
    pub(super) local_deps: BTreeMap<String, PathBuf>,
    pub(super) remote_deps: BTreeMap<String, String>,
    pub(super) products: BTreeMap<String, Vec<String>>,
    pub(super) dynamic_products: BTreeSet<String>,
    pub(super) targets: BTreeMap<String, ManifestTargetInfo>,
}

fn strip_product_dep_calls(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b".product(") {
            i += ".product(".len();
            let mut depth = 1usize;
            let mut in_str = false;
            let mut esc = false;
            while i < bytes.len() && depth > 0 {
                let b = bytes[i];
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                }
                i += 1;
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn index_spm_package_products(pkg_dir: &Path) -> Option<ManifestProductIndex> {
    if !pkg_dir.is_dir() || !dir_has_any_spm_manifest(pkg_dir) {
        return None;
    }
    let mut manifest_paths: Vec<PathBuf> = Vec::new();
    let default_manifest = pkg_dir.join("Package.swift");
    if default_manifest.is_file() {
        manifest_paths.push(default_manifest);
    }
    if let Ok(rd) = fs::read_dir(pkg_dir) {
        let mut versioned: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n.starts_with("Package@swift-") && n.ends_with(".swift"))
            })
            .collect();
        versioned.sort();
        manifest_paths.extend(versioned);
    }
    if manifest_paths.is_empty() {
        return None;
    }

    let mut names = BTreeSet::new();
    let mut imperative_chunks = String::new();
    for mpath in manifest_paths {
        let Ok(raw) = fs::read_to_string(&mpath) else {
            continue;
        };
        if let Some(val) = try_parse_declarative_package_swift(&raw, pkg_dir) {
            if let Some(prods) = val.get("products").and_then(|v| v.as_array()) {
                for p in prods {
                    if let Some(n) = p.get("name").and_then(|v| v.as_str()) {
                        names.insert(n.to_string());
                    }
                }
            }
            if let Some(tgts) = val.get("targets").and_then(|v| v.as_array()) {
                for t in tgts {
                    if let Some(n) = t.get("name").and_then(|v| v.as_str()) {
                        names.insert(n.to_string());
                    }
                }
            }
            continue;
        }
        let clean = strip_swift_comments(&raw);
        for marker in [
            ".library(",
            ".executable(",
            ".plugin(",
            ".macro(",
            ".target(",
            ".executableTarget(",
            ".binaryTarget(",
            ".systemLibrary(",
        ] {
            for body in extract_balanced_calls(&clean, marker) {
                if let Some(n) = extract_swift_name_arg(body) {
                    names.insert(n);
                }
            }
        }
        if clean.contains("for ")
            || clean.contains("while ")
            || clean.contains("func ")
            || clean.contains("package.products")
            || clean.contains("package.targets")
            || clean.contains("append(")
            || clean.contains("let ")
            || clean.contains("var ")
        {
            imperative_chunks.push_str(&strip_product_dep_calls(&clean));
            imperative_chunks.push('\n');
        }
    }

    Some(ManifestProductIndex {
        names,
        imperative_fallback_text: (!imperative_chunks.is_empty()).then_some(imperative_chunks),
    })
}

enum FallbackProvider {
    Local { identity: String, dir: PathBuf },
    Remote { identity: String },
}

fn has_resolved_binary_artifacts_dir(explicit_dirs: &[PathBuf], source_root: &Path) -> bool {
    let mut roots: Vec<PathBuf> = Vec::new();
    for d in explicit_dirs {
        if d.is_dir() && !roots.contains(d) {
            roots.push(d.clone());
        }
    }
    if let Ok(env_dir) = std::env::var("XCLOOM_SPM_SOURCE_PACKAGES_DIR") {
        let p = PathBuf::from(env_dir.trim());
        if p.is_dir() && !roots.contains(&p) {
            roots.push(p);
        }
    }
    for cand in [
        source_root.join(".build"),
        source_root.join("SourcePackages"),
    ] {
        if cand.is_dir() && !roots.contains(&cand) {
            roots.push(cand);
        }
    }
    roots
        .iter()
        .any(|r| r.join("artifacts").is_dir() || r.join("workspace-state.json").is_file())
}

struct PackageProductCatalog {
    checkouts: BTreeMap<String, PathBuf>,
    artifacts: BTreeMap<(String, String), PathBuf>,
    artifact_bundles: BTreeMap<(String, String), PathBuf>,
    has_resolved_binary_artifacts: bool,
    local_by_ident: BTreeMap<String, PathBuf>,
    manifest_cache: BTreeMap<PathBuf, Option<ManifestProductIndex>>,
    allow_untrusted_plugins: bool,
}

impl PackageProductCatalog {
    fn new(
        proj: &PbxProject,
        cloned_source_packages_dirs: &[PathBuf],
        allow_untrusted_plugins: bool,
    ) -> Self {
        let (checkouts, artifacts) =
            discover_preseeded_source_packages(cloned_source_packages_dirs, &proj.source_root);
        let artifact_bundles = plugins::discover_preseeded_artifact_bundles(
            cloned_source_packages_dirs,
            &proj.source_root,
        );
        let has_resolved_binary_artifacts =
            has_resolved_binary_artifacts_dir(cloned_source_packages_dirs, &proj.source_root);
        let local_by_ident = proj
            .local_spm_packages
            .iter()
            .filter_map(|d| {
                let ident = d
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(normalize_spm_identity)?;
                Some((ident, d.clone()))
            })
            .collect();
        Self {
            checkouts,
            artifacts,
            artifact_bundles,
            has_resolved_binary_artifacts,
            local_by_ident,
            manifest_cache: BTreeMap::new(),
            allow_untrusted_plugins,
        }
    }

    fn for_standalone(
        confine_root: &Path,
        cloned_source_packages_dirs: &[PathBuf],
        allow_untrusted_plugins: bool,
    ) -> Self {
        let (checkouts, artifacts) =
            discover_preseeded_source_packages(cloned_source_packages_dirs, confine_root);
        let artifact_bundles =
            plugins::discover_preseeded_artifact_bundles(cloned_source_packages_dirs, confine_root);
        let has_resolved_binary_artifacts =
            has_resolved_binary_artifacts_dir(cloned_source_packages_dirs, confine_root);
        Self {
            checkouts,
            artifacts,
            artifact_bundles,
            has_resolved_binary_artifacts,
            local_by_ident: BTreeMap::new(),
            manifest_cache: BTreeMap::new(),
            allow_untrusted_plugins,
        }
    }

    fn binary_artifact_path(
        &self,
        pkg_ident: &str,
        pkg_name_ident: Option<&str>,
        target_name: &str,
    ) -> Option<&Path> {
        let low = target_name.to_ascii_lowercase();
        if let Some(p) = self.artifacts.get(&(pkg_ident.to_string(), low.clone())) {
            return Some(p.as_path());
        }
        if let Some(pni) = pkg_name_ident
            && let Some(p) = self.artifacts.get(&(pni.to_string(), low.clone()))
        {
            return Some(p.as_path());
        }
        self.artifacts
            .get(&(String::new(), low))
            .map(PathBuf::as_path)
    }

    fn artifact_bundle_path(
        &self,
        pkg_ident: &str,
        pkg_name_ident: Option<&str>,
        target_name: &str,
    ) -> Option<&Path> {
        let low = target_name.to_ascii_lowercase();
        if let Some(p) = self
            .artifact_bundles
            .get(&(pkg_ident.to_string(), low.clone()))
        {
            return Some(p.as_path());
        }
        if let Some(pni) = pkg_name_ident
            && let Some(p) = self.artifact_bundles.get(&(pni.to_string(), low.clone()))
        {
            return Some(p.as_path());
        }
        self.artifact_bundles
            .get(&(String::new(), low))
            .map(PathBuf::as_path)
    }

    fn has_remote_checkout(&self, raw_ref: &str) -> bool {
        let ident = normalize_spm_identity(raw_ref);
        self.checkouts.contains_key(&ident)
    }

    fn manifest_provides(&mut self, pkg_dir: &Path, product_name: &str) -> (bool, bool) {
        let entry = self
            .manifest_cache
            .entry(pkg_dir.to_path_buf())
            .or_insert_with(|| index_spm_package_products(pkg_dir));
        match entry {
            Some(idx) => (true, idx.provides(product_name)),
            None => (false, false),
        }
    }

    fn find_fallback_provider(
        &mut self,
        proj: &PbxProject,
        product_name: &str,
    ) -> Option<FallbackProvider> {
        for local_dir in &proj.local_spm_packages {
            if self.manifest_provides(local_dir, product_name).1 {
                let identity = local_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(normalize_spm_identity)
                    .unwrap_or_default();
                return Some(FallbackProvider::Local {
                    identity,
                    dir: local_dir.clone(),
                });
            }
        }
        for remote in &proj.remote_spm_packages {
            let ident = normalize_spm_identity(&remote.identity);
            if let Some(chk_dir) = self.checkouts.get(&ident).cloned()
                && self.manifest_provides(&chk_dir, product_name).1
            {
                return Some(FallbackProvider::Remote { identity: ident });
            }
        }
        None
    }

    fn collect_missing_project_remotes(
        &self,
        proj: &PbxProject,
        seen_missing_norm: &mut BTreeSet<String>,
        missing_remote_identities: &mut Vec<String>,
    ) -> bool {
        let mut any_missing = false;
        for remote in &proj.remote_spm_packages {
            if !self.has_remote_checkout(&remote.identity) {
                any_missing = true;
                let norm = normalize_spm_identity(&remote.identity);
                if seen_missing_norm.insert(norm) {
                    missing_remote_identities.push(remote.identity.clone());
                }
            }
        }
        any_missing
    }
}

fn platform_matches_spm_name(platform: ApplePlatform, spm_name: &str) -> bool {
    let low = spm_name.to_ascii_lowercase();
    match platform {
        ApplePlatform::MacOs => low == "macos",
        ApplePlatform::Ios | ApplePlatform::IosSimulator => low == "ios",
        ApplePlatform::WatchOs => low == "watchos",
        ApplePlatform::TvOs => low == "tvos",
        ApplePlatform::VisionOs => low == "visionos",
    }
}

fn is_spm_dep_condition_active_for_apple_preflight(
    cond: Option<&serde_json::Value>,
    platform: Option<ApplePlatform>,
    default_traits: Option<&BTreeSet<String>>,
) -> bool {
    let Some(c) = cond else {
        return true;
    };
    if c.is_null() {
        return true;
    }
    if let Some(plats) = c.get("platformNames").and_then(|v| v.as_array())
        && !plats.is_empty()
    {
        let active = plats
            .iter()
            .filter_map(|p| p.as_str())
            .any(|p| match platform {
                Some(target_plat) => platform_matches_spm_name(target_plat, p),
                None => matches!(
                    p.to_ascii_lowercase().as_str(),
                    "ios" | "macos" | "maccatalyst" | "watchos" | "tvos" | "visionos" | "driverkit"
                ),
            });
        if !active {
            return false;
        }
    }
    if let Some(defaults) = default_traits
        && let Some(traits) = c.get("traits").and_then(|v| v.as_array())
        && !traits.is_empty()
        && !traits
            .iter()
            .filter_map(|t| t.as_str())
            .all(|t| defaults.contains(t))
    {
        return false;
    }
    true
}

#[cfg(test)]
pub(super) fn parse_declarative_json_to_graph(
    val: &serde_json::Value,
    pkg_dir: &Path,
) -> ParsedManifestGraph {
    parse_declarative_json_to_graph_for_platform(val, pkg_dir, None)
}

fn parse_declarative_json_to_graph_for_platform(
    val: &serde_json::Value,
    pkg_dir: &Path,
    platform: Option<ApplePlatform>,
) -> ParsedManifestGraph {
    let default_traits = super::graph::parse_default_traits(val);
    let mut graph = ParsedManifestGraph {
        package_name_ident: val
            .get("name")
            .and_then(|v| v.as_str())
            .map(normalize_spm_identity)
            .filter(|s| !s.is_empty()),
        ..Default::default()
    };

    if let Some(deps) = val.get("dependencies").and_then(|v| v.as_array()) {
        for dep in deps {
            if let Some(fs_obj) = dep
                .get("fileSystem")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
            {
                if let Some(rel) = fs_obj.get("path").and_then(|v| v.as_str()) {
                    let full = if Path::new(rel).is_absolute() {
                        PathBuf::from(rel)
                    } else {
                        pkg_dir.join(rel)
                    };
                    if let Some(id) = fs_obj
                        .get("identity")
                        .and_then(|v| v.as_str())
                        .map(normalize_spm_identity)
                        .filter(|s| !s.is_empty())
                    {
                        graph.local_deps.insert(id, full.clone());
                    }
                    if let Some(alias) = fs_obj
                        .get("nameForTargetDependencyResolutionOnly")
                        .and_then(|v| v.as_str())
                        .map(normalize_spm_identity)
                        .filter(|s| !s.is_empty())
                    {
                        graph.local_deps.insert(alias, full.clone());
                    }
                    if let Some(base_id) = full
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(normalize_spm_identity)
                        .filter(|s| !s.is_empty())
                    {
                        graph.local_deps.entry(base_id).or_insert(full);
                    }
                }
            } else if let Some(sc_obj) = dep
                .get("sourceControl")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
            {
                let loc = sc_obj
                    .get("location")
                    .and_then(|l| l.get("remote"))
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|o| o.get("urlString"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let url_id = normalize_spm_identity(loc);
                let ident = sc_obj
                    .get("identity")
                    .and_then(|v| v.as_str())
                    .map(normalize_spm_identity)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| url_id.clone());
                let canonical = if !url_id.is_empty() {
                    url_id
                } else {
                    ident.clone()
                };
                if !ident.is_empty() {
                    graph.remote_deps.insert(ident, canonical.clone());
                }
                if let Some(alias) = sc_obj
                    .get("nameForTargetDependencyResolutionOnly")
                    .and_then(|v| v.as_str())
                    .map(normalize_spm_identity)
                    .filter(|s| !s.is_empty())
                {
                    graph.remote_deps.insert(alias, canonical.clone());
                }
                if !canonical.is_empty() {
                    graph.remote_deps.insert(canonical.clone(), canonical);
                }
            }
        }
    }

    if let Some(prods) = val.get("products").and_then(|v| v.as_array()) {
        for p in prods {
            let Some(pname) = p.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let tlist: Vec<String> = p
                .get("targets")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if p.get("type")
                .and_then(|t| t.get("library"))
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                == Some("dynamic")
            {
                graph.dynamic_products.insert(pname.to_string());
            }
            graph
                .products
                .entry(pname.to_string())
                .or_default()
                .extend(tlist);
        }
    }

    if let Some(targets_arr) = val.get("targets").and_then(|v| v.as_array()) {
        for tobj in targets_arr {
            let Some(tn) = tobj.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let kind = match tobj
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("regular")
            {
                "executable" => ManifestTargetKind::Executable,
                "test" => ManifestTargetKind::Test,
                "binary" => ManifestTargetKind::Binary,
                "system" => ManifestTargetKind::System,
                "macro" => ManifestTargetKind::Macro,
                "plugin" => ManifestTargetKind::Plugin,
                _ => ManifestTargetKind::Regular,
            };
            let local_binary_path = tobj
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let mut deps = Vec::new();
            if let Some(tdeps) = tobj.get("dependencies").and_then(|v| v.as_array()) {
                for d in tdeps {
                    if let Some(arr) = d.get("target").and_then(|v| v.as_array()) {
                        if !is_spm_dep_condition_active_for_apple_preflight(
                            arr.get(1),
                            platform,
                            Some(&default_traits),
                        ) {
                            continue;
                        }
                        if let Some(dn) = arr.first().and_then(|v| v.as_str()) {
                            deps.push(ManifestTargetDep::Target(dn.to_string()));
                        }
                    } else if let Some(arr) = d.get("product").and_then(|v| v.as_array()) {
                        if !is_spm_dep_condition_active_for_apple_preflight(
                            arr.get(3),
                            platform,
                            Some(&default_traits),
                        ) {
                            continue;
                        }
                        if let (Some(pn), Some(pkg_ref)) = (
                            arr.first().and_then(|v| v.as_str()),
                            arr.get(1).and_then(|v| v.as_str()),
                        ) {
                            deps.push(ManifestTargetDep::Product {
                                product_name: pn.to_string(),
                                package_ref: pkg_ref.to_string(),
                            });
                        }
                    } else if let Some(arr) = d.get("byName").and_then(|v| v.as_array()) {
                        if !is_spm_dep_condition_active_for_apple_preflight(
                            arr.get(1),
                            platform,
                            Some(&default_traits),
                        ) {
                            continue;
                        }
                        if let Some(bn) = arr.first().and_then(|v| v.as_str()) {
                            deps.push(ManifestTargetDep::ByName(bn.to_string()));
                        }
                    }
                }
            }
            let mut plugin_usages = Vec::new();
            if let Some(usages) = tobj.get("pluginUsages").and_then(|v| v.as_array()) {
                for u in usages {
                    if let Some(arr) = u.get("plugin").and_then(|v| v.as_array()) {
                        let pname = arr.first().and_then(|v| v.as_str()).unwrap_or("");
                        if pname.is_empty() {
                            continue;
                        }
                        if let Some(pkg_ref) = arr.get(1).and_then(|v| v.as_str()) {
                            plugin_usages.push(ManifestPluginUsage::PackagePlugin {
                                plugin_name: pname.to_string(),
                                package_ref: pkg_ref.to_string(),
                            });
                        } else {
                            plugin_usages.push(ManifestPluginUsage::LocalPlugin(pname.to_string()));
                        }
                    }
                }
            }
            graph.targets.insert(
                tn.to_string(),
                ManifestTargetInfo {
                    name: tn.to_string(),
                    kind,
                    local_binary_path,
                    deps,
                    plugin_usages,
                },
            );
        }
    }

    graph
}

fn collect_simple_array_let_bindings(clean: &str) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    let bytes = clean.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let kw_len = if bytes[idx..].starts_with(b"let ") || bytes[idx..].starts_with(b"var ") {
            4
        } else {
            idx += 1;
            continue;
        };
        let prev_ok = idx == 0 || matches!(bytes[idx - 1], b'\n' | b'\r' | b' ' | b'\t' | b';');
        if !prev_ok {
            idx += 1;
            continue;
        }
        let mut p = idx + kw_len;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        let nstart = p;
        while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') {
            p += 1;
        }
        let vname = &clean[nstart..p];
        if vname.is_empty() || vname == "package" {
            idx = p;
            continue;
        }
        let mut br = 0usize;
        let mut eq = None;
        while p < bytes.len() {
            match bytes[p] {
                b'[' => br += 1,
                b']' => br = br.saturating_sub(1),
                b'=' if br == 0 => {
                    eq = Some(p);
                    p += 1;
                    break;
                }
                b'\n' if br == 0 => break,
                _ => {}
            }
            p += 1;
        }
        let Some(_) = eq else {
            idx = p;
            continue;
        };
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p < bytes.len()
            && bytes[p] == b'['
            && let Some(inner) = extract_balanced(&clean[p + 1..], b'[', b']')
        {
            vars.insert(vname.to_string(), format!("[{inner}]"));
            idx = p + 1 + inner.len() + 1;
            continue;
        }
        idx = p;
    }
    vars
}

fn split_structural_top_level_plus(expr: &str) -> Vec<&str> {
    let bytes = expr.as_bytes();
    let mut parts = Vec::new();
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut in_str = false;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => in_str = true,
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'+' if paren == 0 && bracket == 0 && brace == 0 => {
                parts.push(expr[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(expr[start..].trim());
    parts
}

/// Normalize a zero-arg Swift helper call like `packageTargets( )` to `packageTargets()`.
fn normalize_zero_arg_call_key(expr: &str) -> Option<String> {
    let t = expr.trim();
    let open = t.find('(')?;
    let close = t.strip_suffix(')')?;
    let name = t[..open].trim();
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let inside = &close[open + 1..];
    if inside.trim().is_empty() {
        Some(format!("{name}()"))
    } else {
        None
    }
}

/// Strip leading `#if ...` / `#elseif ...` / `#else` / `#endif` compiler directive lines from a
/// comma-separated Swift array item so targets/products guarded by `#if` inside arrays parse cleanly.
fn trim_leading_swift_directives(mut s: &str) -> &str {
    loop {
        let t = s.trim_start();
        if !t.starts_with('#') {
            return t;
        }
        match t.find('\n') {
            Some(nl) => s = &t[nl + 1..],
            None => return "",
        }
    }
}

/// Extract a statement-ending expression starting at `start` (stops at top-level `\n` or `;`).
fn extract_statement_rhs(src: &str, start: usize) -> &str {
    let bytes = src.as_bytes();
    let mut i = start;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => in_str = true,
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'\n' | b';' if paren == 0 && bracket == 0 && brace == 0 => break,
            _ => {}
        }
        i += 1;
    }
    src[start..i].trim()
}

/// Collect appended chunks for a local mutable array variable `vname` inside a Swift function body
/// (supporting `vname.append(elem)`, `vname.append(contentsOf: [...])`, and `vname += [...]`).
fn collect_var_array_mutations(
    body: &str,
    vname: &str,
    local_vars: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut chunks = Vec::new();
    let append_needle = format!("{vname}.append(");
    for arg in extract_balanced_calls(body, &append_needle) {
        let trimmed = arg.trim();
        if let Some(rest) = trimmed.strip_prefix("contentsOf:") {
            if let Some(inner) = resolve_structural_array_inner(rest.trim(), local_vars) {
                let c = inner.trim().trim_end_matches(',');
                if !c.is_empty() {
                    chunks.push(c.to_string());
                }
            }
        } else if !trimmed.is_empty() {
            chunks.push(trimmed.trim_end_matches(',').to_string());
        }
    }

    // Also scan `vname += <expr>` statements outside string literals.
    let bytes = body.as_bytes();
    let vbytes = vname.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    while i + vbytes.len() < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(vbytes) {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let mut p = i + vbytes.len();
            let next_ok =
                p >= bytes.len() || !(bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_');
            if prev_ok && next_ok {
                while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                    p += 1;
                }
                if p + 1 < bytes.len() && bytes[p] == b'+' && bytes[p + 1] == b'=' {
                    p += 2;
                    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    let rhs = extract_statement_rhs(body, p);
                    if let Some(inner) = resolve_structural_array_inner(rhs, local_vars) {
                        let c = inner.trim().trim_end_matches(',');
                        if !c.is_empty() {
                            chunks.push(c.to_string());
                        }
                    }
                    i = p + rhs.len();
                    continue;
                }
            }
        }
        i += 1;
    }
    chunks
}

/// Evaluate a zero-arg Swift helper function body into an array expression string `"[...]"`,
/// supporting `return [...]`, `var x: [...] = [...]` + `.append(...)` / `+= [...]` + `return x`,
/// and implicit single-expression `[...]` returns.
fn evaluate_zero_arg_array_helper_body(
    body: &str,
    outer_vars: &BTreeMap<String, String>,
) -> Option<String> {
    let mut local_vars = outer_vars.clone();
    local_vars.extend(collect_simple_array_let_bindings(body));

    // Find top-level `return <expr>` statements in `body` (outside string literals and nested blocks).
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut in_str = false;
    let mut return_exprs: Vec<&str> = Vec::new();
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => in_str = true,
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            _ if paren == 0 && bracket == 0 && brace == 0 && bytes[i..].starts_with(b"return") => {
                let prev_ok =
                    i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                let after = i + "return".len();
                let next_ok = after < bytes.len() && bytes[after].is_ascii_whitespace();
                if prev_ok && next_ok {
                    let mut p = after;
                    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    let expr = extract_statement_rhs(body, p);
                    if !expr.is_empty() {
                        return_exprs.push(expr);
                    }
                    i = p + expr.len();
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }

    if !return_exprs.is_empty() {
        let mut combined_chunks: Vec<String> = Vec::new();
        let mut saw_any = false;
        for expr in return_exprs {
            if let Some(inner) = resolve_structural_array_inner(expr, &local_vars) {
                saw_any = true;
                let c = inner.trim().trim_end_matches(',');
                if !c.is_empty() {
                    combined_chunks.push(c.to_string());
                }
                // If returning a local variable (e.g. `return targets`), also include any
                // `targets.append(...)` / `targets.append(contentsOf: ...)` / `targets += [...]`
                // mutations performed in the function body.
                let trimmed = expr.trim();
                if trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && local_vars.contains_key(trimmed)
                {
                    combined_chunks.extend(collect_var_array_mutations(body, trimmed, &local_vars));
                }
            }
        }
        if saw_any {
            return Some(format!("[{}]", combined_chunks.join(", ")));
        }
        return None;
    }

    // Swift single-expression implicit return (e.g. `func packageProducts() -> [Product] { [...] }`).
    let trimmed_body = body.trim();
    if let Some(inner) = resolve_structural_array_inner(trimmed_body, &local_vars) {
        return Some(format!("[{inner}]"));
    }
    None
}

/// Discover zero-arg Swift helper functions (e.g. `func packageProducts() -> [Product]`,
/// `func packageTargets() -> [Target]`) and merge their resolved array literals into `vars` under
/// key `"<name>()"`. Runs two passes so chained helper functions resolve cleanly.
fn merge_zero_arg_array_helper_functions(clean: &str, vars: &mut BTreeMap<String, String>) {
    let mut raw_helpers: Vec<(String, &str)> = Vec::new();
    let bytes = clean.as_bytes();
    let mut idx = 0usize;
    let mut in_str = false;
    while idx < bytes.len() {
        if in_str {
            if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
                idx += 2;
                continue;
            }
            if bytes[idx] == b'"' {
                in_str = false;
            }
            idx += 1;
            continue;
        }
        if bytes[idx] == b'"' {
            in_str = true;
            idx += 1;
            continue;
        }
        if bytes[idx..].starts_with(b"func") {
            let prev_ok =
                idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
            let after_kw = idx + 4;
            let next_ok = after_kw < bytes.len() && bytes[after_kw].is_ascii_whitespace();
            if prev_ok && next_ok {
                let mut p = after_kw;
                while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                let nstart = p;
                while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') {
                    p += 1;
                }
                let fname = &clean[nstart..p];
                while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if !fname.is_empty()
                    && p < bytes.len()
                    && bytes[p] == b'('
                    && let Some(params) = extract_balanced_parens(&clean[p + 1..])
                {
                    let after_params = p + 1 + params.len() + 1;
                    if params.trim().is_empty() {
                        // Advance past optional return type (`-> [Target]`) to opening `{`.
                        let mut q = after_params;
                        let mut brace_pos = None;
                        while q < bytes.len() {
                            match bytes[q] {
                                b'{' => {
                                    brace_pos = Some(q);
                                    break;
                                }
                                b';' => break,
                                _ => q += 1,
                            }
                        }
                        if let Some(bp) = brace_pos
                            && let Some(body) = extract_balanced(&clean[bp + 1..], b'{', b'}')
                        {
                            raw_helpers.push((format!("{fname}()"), body));
                            idx = bp + 1 + body.len() + 1;
                            continue;
                        }
                    }
                }
            }
        }
        idx += 1;
    }

    // Two passes allow helper A to reference helper B regardless of declaration order.
    for _ in 0..2 {
        let snapshot = vars.clone();
        let mut changed = false;
        for (key, body) in &raw_helpers {
            if let Some(resolved) = evaluate_zero_arg_array_helper_body(body, &snapshot)
                && vars.get(key).map(String::as_str) != Some(resolved.as_str())
            {
                vars.insert(key.clone(), resolved);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

fn resolve_structural_array_inner(
    raw_expr: &str,
    vars: &BTreeMap<String, String>,
) -> Option<String> {
    let mut resolved_chunks: Vec<String> = Vec::new();
    let mut saw_any_array = false;
    for term in split_structural_top_level_plus(raw_expr) {
        let t = term.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix('[')
            && let Some(inner) = extract_balanced(rest, b'[', b']')
        {
            saw_any_array = true;
            let trimmed = inner.trim().trim_end_matches(',');
            if !trimmed.is_empty() {
                resolved_chunks.push(trimmed.to_string());
            }
            continue;
        }
        let lookup = vars
            .get(t)
            .or_else(|| normalize_zero_arg_call_key(t).and_then(|k| vars.get(&k)));
        if let Some(bound) = lookup
            && let Some(rest) = bound.trim().strip_prefix('[')
            && let Some(inner) = extract_balanced(rest, b'[', b']')
        {
            saw_any_array = true;
            let trimmed = inner.trim().trim_end_matches(',');
            if !trimmed.is_empty() {
                resolved_chunks.push(trimmed.to_string());
            }
        }
    }
    if saw_any_array {
        Some(resolved_chunks.join(", "))
    } else {
        None
    }
}

fn is_structural_dep_active_for_platform(
    body: &str,
    vars: &BTreeMap<String, String>,
    platform: Option<ApplePlatform>,
) -> bool {
    let Some(cond) = super::declarative::parse_optional_condition_arg(body, vars) else {
        return true;
    };
    // Structural fallback parsing does not extract `Package.traits` defaults, so pass `None`
    // to keep trait-gated dependencies active (fail closed) while still filtering on `platformNames`.
    is_spm_dep_condition_active_for_apple_preflight(Some(&cond), platform, None)
}

fn parse_structural_target_deps(
    body: &str,
    vars: &BTreeMap<String, String>,
    platform: Option<ApplePlatform>,
) -> Vec<ManifestTargetDep> {
    let mut deps = Vec::new();
    let Some(raw_deps) = find_top_level_named_arg(body, "dependencies") else {
        return deps;
    };
    let Some(arr_inner) = resolve_structural_array_inner(raw_deps, vars) else {
        return deps;
    };
    for item in split_top_level_commas(&arr_inner) {
        let it = item.trim();
        if it.is_empty() {
            continue;
        }
        if let Some(s) = unquote_swift_string(it) {
            deps.push(ManifestTargetDep::ByName(s));
        } else if let Some(rest) = it.strip_prefix(".target(") {
            if let Some(b) = extract_balanced_parens(rest)
                && is_structural_dep_active_for_platform(b, vars, platform)
                && let Some(dn) = extract_named_string_arg(b, "name")
            {
                deps.push(ManifestTargetDep::Target(dn));
            }
        } else if let Some(rest) = it.strip_prefix(".byName(") {
            if let Some(b) = extract_balanced_parens(rest)
                && is_structural_dep_active_for_platform(b, vars, platform)
                && let Some(dn) = extract_named_string_arg(b, "name")
            {
                deps.push(ManifestTargetDep::ByName(dn));
            }
        } else if let Some(rest) = it.strip_prefix(".product(")
            && let Some(b) = extract_balanced_parens(rest)
            && is_structural_dep_active_for_platform(b, vars, platform)
            && let (Some(pn), Some(pk)) = (
                extract_named_string_arg(b, "name"),
                extract_named_string_arg(b, "package"),
            )
        {
            deps.push(ManifestTargetDep::Product {
                product_name: pn,
                package_ref: pk,
            });
        }
    }
    deps
}

fn parse_structural_plugin_usages(
    body: &str,
    vars: &BTreeMap<String, String>,
) -> Vec<ManifestPluginUsage> {
    let mut usages = Vec::new();
    let Some(raw_plugins) = find_top_level_named_arg(body, "plugins") else {
        return usages;
    };
    let Some(arr_inner) = resolve_structural_array_inner(raw_plugins, vars) else {
        return usages;
    };
    for item in split_top_level_commas(&arr_inner) {
        let it = item.trim();
        if it.is_empty() {
            continue;
        }
        if let Some(s) = unquote_swift_string(it) {
            usages.push(ManifestPluginUsage::LocalPlugin(s));
        } else if let Some(rest) = it.strip_prefix(".plugin(")
            && let Some(b) = extract_balanced_parens(rest)
            && let Some(pn) = extract_named_string_arg(b, "name")
        {
            if let Some(pk) = extract_named_string_arg(b, "package") {
                usages.push(ManifestPluginUsage::PackagePlugin {
                    plugin_name: pn,
                    package_ref: pk,
                });
            } else {
                usages.push(ManifestPluginUsage::LocalPlugin(pn));
            }
        }
    }
    usages
}

fn parse_structural_products_from_array(
    arr_inner: &str,
    vars: &BTreeMap<String, String>,
    out: &mut BTreeMap<String, Vec<String>>,
    dynamic_out: &mut BTreeSet<String>,
) {
    for item in split_top_level_commas(arr_inner) {
        let t = trim_leading_swift_directives(item.trim());
        let Some(rest) = t.strip_prefix('.') else {
            continue;
        };
        let Some(open) = rest.find('(') else {
            continue;
        };
        let kind = rest[..open].trim();
        if !matches!(kind, "library" | "executable" | "plugin") {
            continue;
        }
        let Some(body) = extract_balanced_parens(&rest[open + 1..]) else {
            continue;
        };
        let Some(pname) = extract_named_string_arg(body, "name") else {
            continue;
        };
        if kind == "library"
            && find_top_level_named_arg(body, "type")
                .is_some_and(|v| v.trim().ends_with(".dynamic"))
        {
            dynamic_out.insert(pname.clone());
        }
        let tlist = find_top_level_named_arg(body, "targets")
            .and_then(|tr| resolve_structural_array_inner(tr, vars))
            .map(|inner| extract_string_literals(&inner))
            .unwrap_or_default();
        out.entry(pname).or_default().extend(tlist);
    }
}

fn parse_structural_targets_from_array(
    arr_inner: &str,
    vars: &BTreeMap<String, String>,
    platform: Option<ApplePlatform>,
    out: &mut BTreeMap<String, ManifestTargetInfo>,
) {
    for item in split_top_level_commas(arr_inner) {
        let t = trim_leading_swift_directives(item.trim());
        let Some(rest) = t.strip_prefix('.') else {
            continue;
        };
        let Some(open) = rest.find('(') else {
            continue;
        };
        let kind = match rest[..open].trim() {
            "target" => ManifestTargetKind::Regular,
            "executableTarget" => ManifestTargetKind::Executable,
            "testTarget" => ManifestTargetKind::Test,
            "binaryTarget" => ManifestTargetKind::Binary,
            "systemLibrary" => ManifestTargetKind::System,
            "macro" => ManifestTargetKind::Macro,
            "plugin" => ManifestTargetKind::Plugin,
            _ => continue,
        };
        let Some(body) = extract_balanced_parens(&rest[open + 1..]) else {
            continue;
        };
        let Some(tname) = extract_named_string_arg(body, "name") else {
            continue;
        };
        let local_binary_path = if kind == ManifestTargetKind::Binary {
            extract_named_string_arg(body, "path")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let deps = parse_structural_target_deps(body, vars, platform);
        let plugin_usages = parse_structural_plugin_usages(body, vars);
        out.insert(
            tname.clone(),
            ManifestTargetInfo {
                name: tname,
                kind,
                local_binary_path,
                deps,
                plugin_usages,
            },
        );
    }
}

/// Find the byte offset of a word-bounded `Package(` call outside Swift string literals
/// (matching `Package(` and `PackageDescription.Package(`, but rejecting `MyPackage(`).
fn find_word_bounded_package_call(clean: &str) -> Option<usize> {
    let bytes = clean.as_bytes();
    let needle = b"Package(";
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(needle) {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if prev_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Index `.binaryTarget(name: ...)` declarations that live in dynamic target variables/branches
/// (e.g. Signal `ringrtc/Package.swift` `targets: [ ... ] + binaryTargets`) into `graph.targets`
/// so reachable targets depending on those binary targets resolve cleanly without pulling in
/// unreferenced `.testTarget` package dependencies like `Nimble`.
fn index_dynamic_binary_targets(
    clean: &str,
    pkg_dir: &Path,
    targets: &mut BTreeMap<String, ManifestTargetInfo>,
) {
    let mut by_name: BTreeMap<String, (bool, Vec<String>)> = BTreeMap::new();
    for body in extract_balanced_calls(clean, ".binaryTarget(") {
        let Some(tname) = extract_named_string_arg(body, "name") else {
            continue;
        };
        let entry = by_name.entry(tname).or_default();
        if extract_named_string_arg(body, "url").is_some() {
            entry.0 = true;
        }
        if let Some(p) = extract_named_string_arg(body, "path")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            && !entry.1.contains(&p)
        {
            entry.1.push(p);
        }
    }
    for (tname, (has_url, local_paths)) in by_name {
        if targets.contains_key(&tname) {
            continue;
        }
        let existing_local = local_paths
            .iter()
            .find(|rel| pkg_dir.join(rel).is_dir())
            .cloned();
        let local_binary_path = if existing_local.is_some() {
            existing_local
        } else if has_url {
            None
        } else {
            local_paths.into_iter().next()
        };
        targets.insert(
            tname.clone(),
            ManifestTargetInfo {
                name: tname,
                kind: ManifestTargetKind::Binary,
                local_binary_path,
                deps: Vec::new(),
                plugin_usages: Vec::new(),
            },
        );
    }
}

/// Structural manifest parser used when `try_parse_declarative_package_swift` declines a manifest
/// (e.g. packages containing `.plugin(...)`, `.macro(...)`, `package.dependencies.append(...)`,
/// `#if`, or versioned `Package@swift-*.swift`). Extracts exact product -> target -> dependency
/// edges so preflight only inspects the reachable closure and skips unreferenced command/DocC
/// plugins and unreferenced binary tools.
#[cfg(test)]
pub(super) fn parse_manifest_graph_structural(raw: &str, pkg_dir: &Path) -> ParsedManifestGraph {
    parse_manifest_graph_structural_for_platform(raw, pkg_dir, None)
}

fn parse_manifest_graph_structural_for_platform(
    raw: &str,
    pkg_dir: &Path,
    platform: Option<ApplePlatform>,
) -> ParsedManifestGraph {
    let clean = strip_swift_comments(raw);
    let mut vars = collect_simple_array_let_bindings(&clean);
    merge_zero_arg_array_helper_functions(&clean, &mut vars);
    let mut graph = ParsedManifestGraph::default();

    for body in extract_balanced_calls(&clean, ".package(") {
        if let Some(path_str) = extract_named_string_arg(body, "path") {
            let abs = pkg_dir.join(&path_str);
            let full = fs::canonicalize(&abs).unwrap_or(abs);
            if let Some(n) = extract_named_string_arg(body, "name") {
                let id = normalize_spm_identity(&n);
                if !id.is_empty() {
                    graph.local_deps.insert(id, full.clone());
                }
            }
            let base_id = full
                .file_name()
                .and_then(|s| s.to_str())
                .map(normalize_spm_identity)
                .unwrap_or_else(|| normalize_spm_identity(&path_str));
            if !base_id.is_empty() {
                graph.local_deps.entry(base_id).or_insert(full);
            }
        } else if let Some(url_str) = extract_named_string_arg(body, "url") {
            let url_id = normalize_spm_identity(&url_str);
            if !url_id.is_empty() {
                graph.remote_deps.insert(url_id.clone(), url_id.clone());
            }
            if let Some(n) = extract_named_string_arg(body, "name") {
                let nid = normalize_spm_identity(&n);
                if !nid.is_empty() {
                    graph.remote_deps.insert(
                        nid.clone(),
                        if !url_id.is_empty() {
                            url_id.clone()
                        } else {
                            nid
                        },
                    );
                }
            }
        }
    }

    if let Some(pkg_idx) = find_word_bounded_package_call(&clean)
        && let Some(pkg_body) = extract_balanced_parens(&clean[pkg_idx + "Package(".len()..])
    {
        graph.package_name_ident = extract_named_string_arg(pkg_body, "name")
            .map(|s| normalize_spm_identity(&s))
            .filter(|s| !s.is_empty());
        if let Some(prods_raw) = find_top_level_named_arg(pkg_body, "products")
            && let Some(inner) = resolve_structural_array_inner(prods_raw, &vars)
        {
            parse_structural_products_from_array(
                &inner,
                &vars,
                &mut graph.products,
                &mut graph.dynamic_products,
            );
        }
        if let Some(tgts_raw) = find_top_level_named_arg(pkg_body, "targets") {
            if let Some(inner) = resolve_structural_array_inner(tgts_raw, &vars) {
                parse_structural_targets_from_array(&inner, &vars, platform, &mut graph.targets);
            }
            if split_structural_top_level_plus(tgts_raw).len() > 1
                || normalize_zero_arg_call_key(tgts_raw).is_some()
            {
                index_dynamic_binary_targets(&clean, pkg_dir, &mut graph.targets);
            }
        }
    }

    for body in extract_balanced_calls(&clean, "package.products.append(") {
        if let Some(inner) = resolve_structural_array_inner(body, &vars) {
            parse_structural_products_from_array(
                &inner,
                &vars,
                &mut graph.products,
                &mut graph.dynamic_products,
            );
        } else {
            parse_structural_products_from_array(
                body,
                &vars,
                &mut graph.products,
                &mut graph.dynamic_products,
            );
        }
    }
    for body in extract_balanced_calls(&clean, "package.targets.append(") {
        if let Some(inner) = resolve_structural_array_inner(body, &vars) {
            parse_structural_targets_from_array(&inner, &vars, platform, &mut graph.targets);
        } else {
            parse_structural_targets_from_array(body, &vars, platform, &mut graph.targets);
        }
        index_dynamic_binary_targets(&clean, pkg_dir, &mut graph.targets);
    }

    graph
}

fn detect_host_swift_version_for_preflight() -> &'static str {
    static HOST_SWIFT_VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HOST_SWIFT_VERSION.get_or_init(|| {
        if let Ok(v) = std::env::var("XCLOOM_HOST_SWIFT_VERSION") {
            let trimmed = v.trim();
            if parse_swift_version_tuple(trimmed).is_some() {
                return trimmed.to_string();
            }
        }
        for bin in ["/usr/bin/swift", "swift"] {
            if let Ok(out) = std::process::Command::new(bin).arg("--version").output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                if parse_swift_version_tuple(&text).is_some() {
                    return text.lines().next().unwrap_or("6.0").trim().to_string();
                }
            }
        }
        "6.0".to_string()
    })
}

#[cfg(test)]
pub(super) fn load_manifest_graph_for_swift_version_with_cache(
    pkg_dir: &Path,
    swift_version: &str,
    allow_untrusted_plugins: bool,
    cache_dir: Option<&Path>,
    developer_dir: Option<&Path>,
) -> Option<ParsedManifestGraph> {
    load_manifest_graph_for_swift_version_with_cache_and_platform(
        pkg_dir,
        swift_version,
        allow_untrusted_plugins,
        cache_dir,
        developer_dir,
        None,
    )
}

fn load_manifest_graph_for_swift_version_with_cache_and_platform(
    pkg_dir: &Path,
    swift_version: &str,
    allow_untrusted_plugins: bool,
    cache_dir: Option<&Path>,
    developer_dir: Option<&Path>,
    platform: Option<ApplePlatform>,
) -> Option<ParsedManifestGraph> {
    let manifest_path = select_active_package_swift_file(pkg_dir, swift_version);
    if !manifest_path.is_file() {
        return None;
    }
    let raw_bytes = super::dump_package::read_package_manifest_bounded(&manifest_path).ok()?;
    let raw = String::from_utf8(raw_bytes).ok()?;
    let is_default_manifest =
        manifest_path.file_name().and_then(|s| s.to_str()) == Some("Package.swift");
    if let Some(val) = try_parse_declarative_package_swift_inner(&raw, pkg_dir, true) {
        return Some(parse_declarative_json_to_graph_for_platform(
            &val, pkg_dir, platform,
        ));
    }
    if allow_untrusted_plugins
        && let Some(val) = super::dump_package::try_dump_package_authoritative_cached_with_dev_dir(
            pkg_dir,
            swift_version,
            cache_dir,
            developer_dir,
            allow_untrusted_plugins,
        )
    {
        return Some(parse_declarative_json_to_graph_for_platform(
            &val, pkg_dir, platform,
        ));
    }
    let mut graph = parse_manifest_graph_structural_for_platform(&raw, pkg_dir, platform);
    // If a versioned manifest omitted products/targets that live in Package.swift, merge fallback.
    if graph.targets.is_empty()
        && !is_default_manifest
        && let Ok(base_bytes) =
            super::dump_package::read_package_manifest_bounded(&pkg_dir.join("Package.swift"))
        && let Ok(base_raw) = String::from_utf8(base_bytes)
    {
        graph = parse_manifest_graph_structural_for_platform(&base_raw, pkg_dir, platform);
    }
    Some(graph)
}

#[cfg(test)]
pub(super) fn load_manifest_graph_for_swift_version(
    pkg_dir: &Path,
    swift_version: &str,
    allow_untrusted_plugins: bool,
) -> Option<ParsedManifestGraph> {
    load_manifest_graph_for_swift_version_with_cache(
        pkg_dir,
        swift_version,
        allow_untrusted_plugins,
        None,
        None,
    )
}

fn load_manifest_graph_with_options(
    pkg_dir: &Path,
    allow_untrusted_plugins: bool,
    swift_version_hint: Option<&str>,
    cache_dir: Option<&Path>,
    developer_dir: Option<&Path>,
    platform: Option<ApplePlatform>,
) -> Option<ParsedManifestGraph> {
    let sv = swift_version_hint
        .map(str::trim)
        .filter(|s| parse_swift_version_tuple(s).is_some())
        .unwrap_or_else(|| detect_host_swift_version_for_preflight());
    load_manifest_graph_for_swift_version_with_cache_and_platform(
        pkg_dir,
        sv,
        allow_untrusted_plugins,
        cache_dir,
        developer_dir,
        platform,
    )
}

/// Fast verification that EVERY `swift_package_products` entry referenced by any target in
/// `targets` (and ONLY the transitive target & package dependency closure reachable from those
/// requested products) resolves cleanly before the direct engine starts compiling.
///
/// Evaluates SwiftPM `.when(platforms: ...)` dependency conditions against `opts.platform` and
/// checks that every reachable binary target's `.xcframework` carries a slice compatible with
/// `(opts.platform, opts.target_arch)`. When `allow_untrusted_plugins == false` (e.g.
/// `--untrusted-pr`), non-declarative `Package.swift` manifests are never executed via
/// `swift package dump-package`.
pub fn verify_pbx_spm_products_for_platform(
    proj: &PbxProject,
    targets: &[&ResolvedPbxTarget],
    cloned_source_packages_dirs: &[PathBuf],
    allow_untrusted_plugins: bool,
    opts: PbxSpmVerifyOptions<'_>,
) -> SpmProductCheckOutcome {
    let mut catalog =
        PackageProductCatalog::new(proj, cloned_source_packages_dirs, allow_untrusted_plugins);
    let mut missing_remote_identities: Vec<String> = Vec::new();
    let mut seen_missing_norm: BTreeSet<String> = BTreeSet::new();
    let mut seed_wanted_by_dir: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();

    let try_seed_fallback = |catalog: &mut PackageProductCatalog,
                             product_name: &str,
                             seed_wanted: &mut BTreeMap<PathBuf, BTreeSet<String>>|
     -> bool {
        let Some(fb) = catalog.find_fallback_provider(proj, product_name) else {
            return false;
        };
        let dir_opt = match fb {
            FallbackProvider::Local { dir, .. } => Some(dir),
            FallbackProvider::Remote { identity } => catalog.checkouts.get(&identity).cloned(),
        };
        if let Some(dir) = dir_opt {
            seed_wanted
                .entry(dir)
                .or_default()
                .insert(product_name.to_string());
        }
        true
    };
    let resolve_or_defer = |catalog: &mut PackageProductCatalog,
                            product_name: &str,
                            seed_wanted: &mut BTreeMap<PathBuf, BTreeSet<String>>,
                            seen_missing: &mut BTreeSet<String>,
                            missing_out: &mut Vec<String>|
     -> bool {
        try_seed_fallback(catalog, product_name, seed_wanted)
            || catalog.collect_missing_project_remotes(proj, seen_missing, missing_out)
    };

    for t in targets {
        for dep in &t.swift_package_products {
            if let Some(ref pkg_dir) = dep.package_dir {
                let (has_manifest, provides) =
                    catalog.manifest_provides(pkg_dir, &dep.product_name);
                if !has_manifest {
                    if opts.allow_deferred_local_packages
                        && ensure_path_confined_to_source_root(
                            pkg_dir,
                            &proj.source_root,
                            "local SwiftPM package",
                        )
                        .is_ok()
                    {
                        continue;
                    }
                    return SpmProductCheckOutcome::Fallback(format!(
                        "local SwiftPM package '{}' referenced by target '{}' is missing Package.swift",
                        display_rel(pkg_dir, &proj.source_root),
                        t.name
                    ));
                }
                if provides {
                    seed_wanted_by_dir
                        .entry(pkg_dir.clone())
                        .or_default()
                        .insert(dep.product_name.clone());
                    continue;
                }
                if resolve_or_defer(
                    &mut catalog,
                    &dep.product_name,
                    &mut seed_wanted_by_dir,
                    &mut seen_missing_norm,
                    &mut missing_remote_identities,
                ) {
                    continue;
                }
                return SpmProductCheckOutcome::Fallback(format!(
                    "SwiftPM product '{}' referenced by target '{}' not found in local package '{}'",
                    dep.product_name,
                    t.name,
                    display_rel(pkg_dir, &proj.source_root)
                ));
            } else if let Some(raw_ref) = dep
                .package_identity
                .as_deref()
                .or(dep.remote_url.as_deref())
            {
                let ident = normalize_spm_identity(raw_ref);
                let Some(chk_dir) = catalog.checkouts.get(&ident).cloned() else {
                    if !try_seed_fallback(&mut catalog, &dep.product_name, &mut seed_wanted_by_dir)
                        && seen_missing_norm.insert(ident)
                    {
                        missing_remote_identities.push(raw_ref.to_string());
                    }
                    continue;
                };
                let (has_manifest, provides) =
                    catalog.manifest_provides(&chk_dir, &dep.product_name);
                if has_manifest && provides {
                    seed_wanted_by_dir
                        .entry(chk_dir)
                        .or_default()
                        .insert(dep.product_name.clone());
                    continue;
                }
                if resolve_or_defer(
                    &mut catalog,
                    &dep.product_name,
                    &mut seed_wanted_by_dir,
                    &mut seen_missing_norm,
                    &mut missing_remote_identities,
                ) {
                    continue;
                }
                return SpmProductCheckOutcome::Fallback(format!(
                    "SwiftPM product '{}' referenced by target '{}' not found in pre-seeded remote package '{}'",
                    dep.product_name, t.name, raw_ref
                ));
            } else {
                // Package-less `XCSwiftPackageProductDependency` (`package = None`): search all
                // in-scope local packages AND all pre-seeded checkouts of project-level
                // `XCRemoteSwiftPackageReference` packages.
                if resolve_or_defer(
                    &mut catalog,
                    &dep.product_name,
                    &mut seed_wanted_by_dir,
                    &mut seen_missing_norm,
                    &mut missing_remote_identities,
                ) {
                    continue;
                }
                return SpmProductCheckOutcome::Fallback(format!(
                    "SwiftPM product '{}' referenced by target '{}' could not be resolved in local or pre-seeded SourcePackages",
                    dep.product_name, t.name
                ));
            }
        }
    }

    // Walk ONLY the transitive target & package dependency closure reachable from the scheme's
    // requested `swift_package_products`, propagating exact requested product names on every edge
    // so unreferenced test/plugin/executable/binary targets and unreferenced package dependencies
    // (e.g. `openapi-generator`, `swift-docc-plugin`) never cause false fallbacks.
    let bfs: VecDeque<(PathBuf, Option<BTreeSet<String>>)> = seed_wanted_by_dir
        .into_iter()
        .map(|(dir, prods)| (dir, Some(prods)))
        .collect();

    let mut manifest_graph_cache: BTreeMap<PathBuf, Option<ParsedManifestGraph>> = BTreeMap::new();
    let outcome = run_spm_product_bfs_closure(
        &proj.source_root,
        None,
        &mut catalog,
        bfs,
        &mut manifest_graph_cache,
        seen_missing_norm,
        missing_remote_identities,
        opts,
    );
    if outcome != SpmProductCheckOutcome::Ok {
        return outcome;
    }
    if let Some(reason) = detect_same_process_duplicate_static_spm_product(targets, |req| {
        collect_static_target_closure_from_manifest_cache(req, &catalog, &manifest_graph_cache)
    }) {
        return SpmProductCheckOutcome::Fallback(reason);
    }
    SpmProductCheckOutcome::Ok
}

fn lookup_cached_graph<'a>(
    dir: &Path,
    cache: &'a BTreeMap<PathBuf, Option<ParsedManifestGraph>>,
) -> Option<(PathBuf, &'a ParsedManifestGraph)> {
    let c = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    cache.get(&c).and_then(|g| g.as_ref()).map(|g| (c, g))
}

fn resolve_dep_pkg_dir_for_closure(
    cur_g: &ParsedManifestGraph,
    package_ref: &str,
    catalog: &PackageProductCatalog,
) -> Option<PathBuf> {
    let norm = normalize_spm_identity(package_ref);
    let lookup_cat = |k: &str| {
        catalog
            .checkouts
            .get(k)
            .or_else(|| catalog.local_by_ident.get(k))
    };
    let raw = cur_g
        .local_deps
        .get(&norm)
        .or_else(|| cur_g.remote_deps.get(&norm).and_then(|r| lookup_cat(r)))
        .or_else(|| lookup_cat(&norm))?;
    Some(fs::canonicalize(raw).unwrap_or_else(|_| raw.clone()))
}

/// Static SwiftPM target contents contributed by one `XCSwiftPackageProductDependency` to a
/// process: targets statically linked into the requesting Mach-O image itself, plus any explicit
/// `type: .dynamic` SwiftPM framework images reached from it (each mapped to the static SwiftPM
/// targets statically absorbed inside that dynamic framework).
#[derive(Debug, Default)]
pub struct SpmProductStaticImageMap {
    pub direct_static_targets: BTreeSet<String>,
    pub dynamic_product_images: BTreeMap<String, BTreeSet<String>>,
}

fn manifest_product_seeds(
    dir: &Path,
    g: &ParsedManifestGraph,
    pname: &str,
) -> Option<Vec<(PathBuf, String)>> {
    if let Some(ts) = g.products.get(pname) {
        Some(
            ts.iter()
                .map(|tn| (dir.to_path_buf(), tn.clone()))
                .collect(),
        )
    } else if g.targets.contains_key(pname) {
        Some(vec![(dir.to_path_buf(), pname.to_string())])
    } else {
        None
    }
}

fn walk_manifest_static_targets(
    seeds: Vec<(PathBuf, String)>,
    catalog: &PackageProductCatalog,
    cache: &BTreeMap<PathBuf, Option<ParsedManifestGraph>>,
    dyn_queue: &mut Vec<(PathBuf, String)>,
) -> BTreeSet<String> {
    let mut stack = seeds;
    let mut seen: BTreeSet<(PathBuf, String)> = BTreeSet::new();
    let mut out: BTreeSet<String> = BTreeSet::new();
    while let Some((pkg_dir, tn)) = stack.pop() {
        if !seen.insert((pkg_dir.clone(), tn.clone())) {
            continue;
        }
        let Some(cur_g) = cache.get(&pkg_dir).and_then(|g| g.as_ref()) else {
            continue;
        };
        let Some(ti) = cur_g
            .targets
            .get(&tn)
            .filter(|t| t.kind == ManifestTargetKind::Regular)
        else {
            continue;
        };
        let pkg_id = pkg_dir
            .file_name()
            .and_then(|s| s.to_str())
            .map(normalize_spm_identity)
            .or_else(|| cur_g.package_name_ident.clone())
            .unwrap_or_else(|| "package".into());
        out.insert(format!("{pkg_id}::{tn}"));
        let push_prod = |dep_dir: PathBuf,
                         pname: &str,
                         stk: &mut Vec<(PathBuf, String)>,
                         dq: &mut Vec<(PathBuf, String)>| {
            let Some(dg) = cache.get(&dep_dir).and_then(|g| g.as_ref()) else {
                return;
            };
            if dg.dynamic_products.contains(pname) {
                dq.push((dep_dir, pname.into()));
            } else if let Some(s) = manifest_product_seeds(&dep_dir, dg, pname) {
                stk.extend(s);
            }
        };
        for dep in &ti.deps {
            match dep {
                ManifestTargetDep::Target(dtn) => stack.push((pkg_dir.clone(), dtn.clone())),
                ManifestTargetDep::Product {
                    product_name,
                    package_ref,
                } => {
                    if let Some(d) = resolve_dep_pkg_dir_for_closure(cur_g, package_ref, catalog) {
                        push_prod(d, product_name, &mut stack, dyn_queue);
                    }
                }
                ManifestTargetDep::ByName(bn) => {
                    if cur_g.targets.contains_key(bn) {
                        stack.push((pkg_dir.clone(), bn.clone()));
                    } else if let Some(d) = resolve_dep_pkg_dir_for_closure(cur_g, bn, catalog)
                        .or_else(|| {
                            cache.iter().find_map(|(c, g)| {
                                g.as_ref()?.products.contains_key(bn).then(|| c.clone())
                            })
                        })
                    {
                        push_prod(d, bn, &mut stack, dyn_queue);
                    }
                }
            }
        }
    }
    out
}

fn collect_static_target_closure_from_manifest_cache(
    req: &crate::pbxproj_build::PbxSwiftPackageProductDep,
    catalog: &PackageProductCatalog,
    cache: &BTreeMap<PathBuf, Option<ParsedManifestGraph>>,
) -> SpmProductStaticImageMap {
    let root_entry = req
        .package_dir
        .as_deref()
        .and_then(|d| lookup_cached_graph(d, cache))
        .or_else(|| {
            let h = normalize_spm_identity(
                req.package_identity
                    .as_deref()
                    .or(req.remote_url.as_deref())?,
            );
            let d = catalog
                .checkouts
                .get(&h)
                .or_else(|| catalog.local_by_ident.get(&h))?;
            lookup_cached_graph(d, cache)
        })
        .or_else(|| {
            cache.iter().find_map(|(c, g)| {
                let g = g.as_ref()?;
                (g.products.contains_key(&req.product_name)
                    || g.targets.contains_key(&req.product_name))
                .then_some((c.clone(), g))
            })
        });
    let mut map = SpmProductStaticImageMap::default();
    let Some((root_dir, root_g)) = root_entry else {
        map.direct_static_targets.insert(req.product_name.clone());
        return map;
    };
    let mut dyn_queue: Vec<(PathBuf, String)> = Vec::new();
    if root_g.dynamic_products.contains(&req.product_name) {
        dyn_queue.push((root_dir, req.product_name.clone()));
    } else if let Some(seeds) = manifest_product_seeds(&root_dir, root_g, &req.product_name) {
        map.direct_static_targets =
            walk_manifest_static_targets(seeds, catalog, cache, &mut dyn_queue);
    } else {
        map.direct_static_targets.insert(req.product_name.clone());
        return map;
    }
    let mut seen_dyn: BTreeSet<(PathBuf, String)> = BTreeSet::new();
    while let Some((d_dir, d_pname)) = dyn_queue.pop() {
        if !seen_dyn.insert((d_dir.clone(), d_pname.clone())) {
            continue;
        }
        let Some(seeds) = cache
            .get(&d_dir)
            .and_then(|g| g.as_ref())
            .and_then(|dg| manifest_product_seeds(&d_dir, dg, &d_pname))
        else {
            continue;
        };
        let targets = walk_manifest_static_targets(seeds, catalog, cache, &mut dyn_queue);
        if !targets.is_empty() {
            map.dynamic_product_images
                .insert(format!("{d_pname}.framework"), targets);
        }
    }
    map
}

/// Detect when a statically compiled SwiftPM target is linked (directly, transitively through
/// different product names, or statically absorbed inside an explicit `type: .dynamic` SwiftPM
/// framework) into 2+ distinct dynamic Mach-O images loaded into the SAME OS process. Separate OS
/// processes (such as an App and its `.appex` extension) and a single shared `type: .dynamic`
/// product with non-overlapping static contents are not flagged.
pub fn detect_same_process_duplicate_static_spm_product<F>(
    targets: &[&ResolvedPbxTarget],
    mut inspect_spm_product: F,
) -> Option<String>
where
    F: FnMut(&crate::pbxproj_build::PbxSwiftPackageProductDep) -> SpmProductStaticImageMap,
{
    let by_id: BTreeMap<&str, &ResolvedPbxTarget> =
        targets.iter().map(|t| (t.id.as_str(), *t)).collect();
    let is_static_lib = |t: &ResolvedPbxTarget| {
        t.product_type == "com.apple.product-type.library.static"
            || (t.product_type == "com.apple.product-type.framework"
                && t.build_settings
                    .get("MACH_O_TYPE")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("staticlib")))
    };
    let is_dyn_lib = |t: &ResolvedPbxTarget| {
        !is_static_lib(t)
            && matches!(
                t.product_type.as_str(),
                "com.apple.product-type.framework" | "com.apple.product-type.library.dynamic"
            )
    };
    let is_process_root = |t: &ResolvedPbxTarget| {
        !is_dyn_lib(t)
            && !is_static_lib(t)
            && t.product_type != crate::pbxproj_build::PRODUCT_TYPE_RESOURCE_BUNDLE
            && !t.is_aggregate()
    };

    for &root in targets.iter().filter(|t| is_process_root(t)) {
        let mut images: Vec<&ResolvedPbxTarget> = vec![root];
        let mut seen_walk: BTreeSet<&str> = BTreeSet::from([root.id.as_str()]);
        let mut stack: Vec<&ResolvedPbxTarget> = vec![root];
        while let Some(cur) = stack.pop() {
            for dep_id in &cur.dependency_target_ids {
                let Some(&dep) = by_id.get(dep_id.as_str()) else {
                    continue;
                };
                if !is_dyn_lib(dep) && !is_static_lib(dep) {
                    continue;
                }
                if seen_walk.insert(dep.id.as_str()) {
                    if is_dyn_lib(dep) {
                        images.push(dep);
                    }
                    stack.push(dep);
                }
            }
        }
        let mut consumers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for img in &images {
            let mut static_stack: Vec<&ResolvedPbxTarget> = vec![img];
            let mut seen_static: BTreeSet<&str> = BTreeSet::from([img.id.as_str()]);
            while let Some(cur) = static_stack.pop() {
                for req in &cur.swift_package_products {
                    let spm_map = inspect_spm_product(req);
                    for tk in spm_map.direct_static_targets {
                        consumers.entry(tk).or_default().insert(img.name.clone());
                    }
                    for (dyn_img, dyn_targets) in spm_map.dynamic_product_images {
                        for tk in dyn_targets {
                            consumers.entry(tk).or_default().insert(dyn_img.clone());
                        }
                    }
                }
                for dep_id in &cur.dependency_target_ids {
                    if let Some(&dep) = by_id.get(dep_id.as_str())
                        && is_static_lib(dep)
                        && seen_static.insert(dep.id.as_str())
                    {
                        static_stack.push(dep);
                    }
                }
            }
        }
        if let Some((target_key, imgs)) = consumers.into_iter().find(|(_, imgs)| imgs.len() >= 2) {
            let names: Vec<String> = imgs.into_iter().collect();
            return Some(format!(
                "same-process duplicate static SwiftPM target '{target_key}' linked by multiple dynamic images in '{}' ({})",
                root.name,
                names.join(", ")
            ));
        }
    }
    None
}

fn preload_manifest_graphs(
    dirs: &[(PathBuf, PathBuf)],
    allow_untrusted_plugins: bool,
    opts: PbxSpmVerifyOptions<'_>,
    cache: &mut BTreeMap<PathBuf, Option<ParsedManifestGraph>>,
) {
    let loaded: Vec<(PathBuf, Option<ParsedManifestGraph>)> = dirs
        .par_iter()
        .map(|(canon, dir)| {
            (
                canon.clone(),
                load_manifest_graph_with_options(
                    dir,
                    allow_untrusted_plugins,
                    opts.swift_version_hint,
                    opts.cache_dir,
                    opts.developer_dir,
                    opts.platform,
                ),
            )
        })
        .collect();
    for (canon, g) in loaded {
        cache.insert(canon, g);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_spm_product_bfs_closure(
    source_root: &Path,
    confine_root: Option<&Path>,
    catalog: &mut PackageProductCatalog,
    bfs: VecDeque<(PathBuf, Option<BTreeSet<String>>)>,
    manifest_graph_cache: &mut BTreeMap<PathBuf, Option<ParsedManifestGraph>>,
    mut seen_missing_norm: BTreeSet<String>,
    mut missing_remote_identities: Vec<String>,
    opts: PbxSpmVerifyOptions<'_>,
) -> SpmProductCheckOutcome {
    let PbxSpmVerifyOptions {
        platform,
        target_arch,
        swift_version_hint,
        cache_dir,
        developer_dir,
        allow_deferred_local_packages,
    } = opts;
    let mut inspected_products_by_dir: BTreeMap<PathBuf, BTreeSet<(String, bool)>> =
        BTreeMap::new();
    let mut inspected_targets_by_dir: BTreeMap<PathBuf, BTreeSet<(String, bool)>> = BTreeMap::new();
    let mut fallback_prescanned_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut bfs: VecDeque<(PathBuf, Option<BTreeSet<String>>, bool)> =
        bfs.into_iter().map(|(d, p)| (d, p, false)).collect();

    // Pre-warm all manifest dumps reachable via fast (<1ms) `prescan_package_swift_dep_refs` from
    // the initial BFS seeds in ONE parallel wave instead of 3-4 sequential BFS waves (~8s saved on
    // large SwiftPM graphs such as Swiftfin on cold builds).
    if !bfs.is_empty() {
        let mut pre_queue: VecDeque<PathBuf> = bfs.iter().map(|(d, _, _)| d.clone()).collect();
        let mut pre_seen: BTreeSet<PathBuf> = BTreeSet::new();
        let mut pre_dirs: Vec<(PathBuf, PathBuf)> = Vec::new();
        while let Some(dir) = pre_queue.pop_front() {
            let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if !pre_seen.insert(canon.clone()) {
                continue;
            }
            if !dir.is_dir() || !dir_has_any_spm_manifest(&dir) {
                continue;
            }
            if !manifest_graph_cache.contains_key(&canon) {
                pre_dirs.push((canon, dir.clone()));
            }
            let (sub_locals, sub_remotes) = prescan_package_swift_dep_refs(&dir);
            for sl in sub_locals {
                if let Some(cr) = confine_root
                    && ensure_path_confined_to_source_root(&sl, cr, "local SwiftPM package")
                        .is_err()
                {
                    continue;
                }
                if sl.is_dir() && dir_has_any_spm_manifest(&sl) {
                    pre_queue.push_back(sl);
                }
            }
            for sr in sub_remotes {
                let norm = normalize_spm_identity(&sr);
                if let Some(chk) = catalog.checkouts.get(&norm) {
                    pre_queue.push_back(chk.clone());
                } else if let Some(loc) = catalog.local_by_ident.get(&norm) {
                    pre_queue.push_back(loc.clone());
                }
            }
        }
        if !pre_dirs.is_empty() {
            preload_manifest_graphs(
                &pre_dirs,
                catalog.allow_untrusted_plugins,
                opts,
                manifest_graph_cache,
            );
        }
    }

    while !bfs.is_empty() {
        // Preload every uncached package manifest in the current BFS wave in parallel so
        // imperative manifests invoking `swift package dump-package` never serialize across cores.
        let mut wave_uncached: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut wave_seen: BTreeSet<PathBuf> = BTreeSet::new();
        for (dir, _, _) in &bfs {
            let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
            if !manifest_graph_cache.contains_key(&canon) && wave_seen.insert(canon.clone()) {
                wave_uncached.push((canon, dir.clone()));
            }
        }
        if wave_uncached.len() > 1 {
            if swift_version_hint
                .map(str::trim)
                .filter(|s| parse_swift_version_tuple(s).is_some())
                .is_none()
            {
                let _ = detect_host_swift_version_for_preflight();
            }
            preload_manifest_graphs(
                &wave_uncached,
                catalog.allow_untrusted_plugins,
                opts,
                manifest_graph_cache,
            );
        }

        let wave_len = bfs.len();
        for _ in 0..wave_len {
            let Some((pkg_dir, wanted_prods_opt, pkg_from_plugin)) = bfs.pop_front() else {
                break;
            };
            let canon = fs::canonicalize(&pkg_dir).unwrap_or_else(|_| pkg_dir.clone());
            let pkg_ident = pkg_dir
                .file_name()
                .and_then(|s| s.to_str())
                .map(normalize_spm_identity)
                .unwrap_or_else(|| "package".to_string());

            let new_wanted: Option<Vec<String>> = match wanted_prods_opt {
                Some(prods) => {
                    let seen_set = inspected_products_by_dir.entry(canon.clone()).or_default();
                    let fresh: Vec<String> = prods
                        .into_iter()
                        .filter(|p| seen_set.insert((p.clone(), pkg_from_plugin)))
                        .collect();
                    if fresh.is_empty() {
                        continue;
                    }
                    Some(fresh)
                }
                None => {
                    if !fallback_prescanned_dirs.insert(canon.clone()) {
                        continue;
                    }
                    None
                }
            };

            let graph_opt = manifest_graph_cache
                .entry(canon.clone())
                .or_insert_with(|| {
                    load_manifest_graph_with_options(
                        &pkg_dir,
                        catalog.allow_untrusted_plugins,
                        swift_version_hint,
                        cache_dir,
                        developer_dir,
                        platform,
                    )
                })
                .clone();

            let Some(graph) = graph_opt.filter(|g| !g.targets.is_empty() || !g.products.is_empty())
            else {
                // Truly opaque imperative manifest with zero structurally parseable products/targets:
                // fall back once to prescanning declared package dependencies.
                if fallback_prescanned_dirs.insert(canon.clone()) || new_wanted.is_none() {
                    let (sub_locals, sub_remotes) = prescan_package_swift_dep_refs(&pkg_dir);
                    for sl in sub_locals {
                        if let Some(cr) = confine_root
                            && let Err(e) = ensure_path_confined_to_source_root(
                                &sl,
                                cr,
                                "local SwiftPM package",
                            )
                        {
                            return SpmProductCheckOutcome::Fallback(format!("{e:#}"));
                        }
                        if !sl.is_dir() || !dir_has_any_spm_manifest(&sl) {
                            if allow_deferred_local_packages {
                                continue;
                            }
                            return SpmProductCheckOutcome::Fallback(format!(
                            "transitive local SwiftPM package '{}' referenced by '{}' is missing Package.swift",
                            display_rel(&sl, source_root),
                            pkg_ident
                        ));
                        }
                        bfs.push_back((sl, None, pkg_from_plugin));
                    }
                    for sr in sub_remotes {
                        let norm = normalize_spm_identity(&sr);
                        if let Some(chk) = catalog.checkouts.get(&norm).cloned() {
                            bfs.push_back((chk, None, pkg_from_plugin));
                        } else if let Some(loc) = catalog.local_by_ident.get(&norm).cloned() {
                            bfs.push_back((loc, None, pkg_from_plugin));
                        } else if seen_missing_norm.insert(norm) {
                            missing_remote_identities.push(sr);
                        }
                    }
                }
                continue;
            };

            let mut target_queue: VecDeque<(String, bool)> = VecDeque::new();
            if let Some(ref fresh_prods) = new_wanted {
                for p in fresh_prods {
                    if let Some(tlist) = graph.products.get(p) {
                        for tn in tlist {
                            target_queue.push_back((tn.clone(), pkg_from_plugin));
                        }
                    } else if graph.targets.contains_key(p) {
                        target_queue.push_back((p.clone(), pkg_from_plugin));
                    }
                }
            } else {
                for (tn, tinfo) in &graph.targets {
                    if matches!(
                        tinfo.kind,
                        ManifestTargetKind::Regular
                            | ManifestTargetKind::Executable
                            | ManifestTargetKind::System
                            | ManifestTargetKind::Macro
                    ) {
                        target_queue.push_back((tn.clone(), pkg_from_plugin));
                    }
                }
            }

            let enqueue_dep_package = |package_ref: &str,
                                       product_name: &str,
                                       from_plugin: bool,
                                       catalog_ref: &PackageProductCatalog,
                                       bfs_q: &mut VecDeque<(
                PathBuf,
                Option<BTreeSet<String>>,
                bool,
            )>,
                                       seen_missing: &mut BTreeSet<String>,
                                       missing_out: &mut Vec<String>|
             -> Option<SpmProductCheckOutcome> {
                let norm = normalize_spm_identity(package_ref);
                let mut wanted = BTreeSet::new();
                wanted.insert(product_name.to_string());
                if let Some(lp) = graph.local_deps.get(&norm) {
                    if let Some(cr) = confine_root
                        && let Err(e) =
                            ensure_path_confined_to_source_root(lp, cr, "local SwiftPM package")
                    {
                        return Some(SpmProductCheckOutcome::Fallback(format!("{e:#}")));
                    }
                    if !lp.is_dir() || !dir_has_any_spm_manifest(lp) {
                        if allow_deferred_local_packages {
                            return None;
                        }
                        return Some(SpmProductCheckOutcome::Fallback(format!(
                            "transitive local SwiftPM package '{}' referenced by '{}' is missing Package.swift",
                            display_rel(lp, source_root),
                            pkg_ident
                        )));
                    }
                    bfs_q.push_back((lp.clone(), Some(wanted), from_plugin));
                    return None;
                }
                let remote_ident = graph
                    .remote_deps
                    .get(&norm)
                    .cloned()
                    .unwrap_or_else(|| norm.clone());
                if let Some(chk) = catalog_ref
                    .checkouts
                    .get(&remote_ident)
                    .or_else(|| catalog_ref.checkouts.get(&norm))
                    .cloned()
                {
                    bfs_q.push_back((chk, Some(wanted), from_plugin));
                } else if let Some(loc) = catalog_ref
                    .local_by_ident
                    .get(&remote_ident)
                    .or_else(|| catalog_ref.local_by_ident.get(&norm))
                    .cloned()
                {
                    bfs_q.push_back((loc, Some(wanted), from_plugin));
                } else if !remote_ident.is_empty() && seen_missing.insert(remote_ident.clone()) {
                    missing_out.push(remote_ident);
                }
                None
            };

            while let Some((tname, from_plugin)) = target_queue.pop_front() {
                let seen_targets = inspected_targets_by_dir.entry(canon.clone()).or_default();
                if !seen_targets.insert((tname.clone(), from_plugin)) {
                    continue;
                }
                let Some(tinfo) = graph.targets.get(&tname) else {
                    continue;
                };
                let dep_from_plugin = from_plugin || tinfo.kind == ManifestTargetKind::Plugin;

                if tinfo.kind == ManifestTargetKind::Binary {
                    if from_plugin {
                        // SE-0305 plugin host-tool binary target (`.artifactbundle`) rather than a
                        // linked `.xcframework`: verify a host-compatible executable exists in the
                        // bundle (or trigger remote resolution when artifacts have not been seeded).
                        let local_is_ab = tinfo.local_binary_path.as_deref().is_some_and(|rel| {
                            Path::new(rel)
                                .extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("artifactbundle"))
                        });
                        if let Some(ref rel) = tinfo.local_binary_path
                            && local_is_ab
                        {
                            let local_ab = pkg_dir.join(rel);
                            if let Err(e) = ensure_path_confined_to_source_root(
                                &local_ab,
                                &pkg_dir,
                                "SwiftPM plugin artifactbundle path",
                            ) {
                                return SpmProductCheckOutcome::Fallback(format!("{e:#}"));
                            }
                            if let Err(e) = plugins::parse_artifactbundle_host_tools(&local_ab) {
                                return SpmProductCheckOutcome::Fallback(format!(
                                    "SwiftPM plugin binary target '{}' in package '{}' has unusable local .artifactbundle '{}': {e:#}",
                                    tinfo.name, pkg_ident, rel
                                ));
                            }
                            continue;
                        }
                        if let Some(ab_path) = catalog.artifact_bundle_path(
                            &pkg_ident,
                            graph.package_name_ident.as_deref(),
                            &tinfo.name,
                        ) {
                            if let Err(e) = plugins::parse_artifactbundle_host_tools(ab_path) {
                                return SpmProductCheckOutcome::Fallback(format!(
                                    "SwiftPM plugin binary target '{}' in package '{}' has incompatible .artifactbundle for host macOS: {e:#}",
                                    tinfo.name, pkg_ident
                                ));
                            }
                            continue;
                        }
                        if catalog
                            .binary_artifact_path(
                                &pkg_ident,
                                graph.package_name_ident.as_deref(),
                                &tinfo.name,
                            )
                            .is_none()
                            && tinfo.local_binary_path.is_none()
                        {
                            if !catalog.has_resolved_binary_artifacts {
                                let key = format!(
                                    "binary:{pkg_ident}:{}",
                                    tinfo.name.to_ascii_lowercase()
                                );
                                if seen_missing_norm.insert(key) {
                                    missing_remote_identities.push(tinfo.name.clone());
                                }
                                continue;
                            }
                            return SpmProductCheckOutcome::Fallback(format!(
                                "SwiftPM plugin binary target '{}' in package '{}' has no pre-seeded .artifactbundle artifact",
                                tinfo.name, pkg_ident
                            ));
                        }
                    }
                    let resolved_xcf: Option<PathBuf> = if let Some(ref rel) =
                        tinfo.local_binary_path
                    {
                        let local_xcf = pkg_dir.join(rel);
                        if let Err(e) = ensure_path_confined_to_source_root(
                            &local_xcf,
                            &pkg_dir,
                            "SwiftPM binary target path",
                        ) {
                            return SpmProductCheckOutcome::Fallback(format!("{e:#}"));
                        }
                        if !local_xcf.is_dir() {
                            if allow_deferred_local_packages {
                                None
                            } else {
                                return SpmProductCheckOutcome::Fallback(format!(
                                    "SwiftPM binary target '{}' in package '{}' references missing local artifact '{}'",
                                    tinfo.name, pkg_ident, rel
                                ));
                            }
                        } else {
                            Some(local_xcf)
                        }
                    } else if let Some(art_xcf) = catalog.binary_artifact_path(
                        &pkg_ident,
                        graph.package_name_ident.as_deref(),
                        &tinfo.name,
                    ) {
                        Some(art_xcf.to_path_buf())
                    } else {
                        if !catalog.has_resolved_binary_artifacts {
                            let key =
                                format!("binary:{pkg_ident}:{}", tinfo.name.to_ascii_lowercase());
                            if seen_missing_norm.insert(key) {
                                missing_remote_identities.push(tinfo.name.clone());
                            }
                        } else {
                            return SpmProductCheckOutcome::Fallback(format!(
                            "SwiftPM binary target '{}' in package '{}' has no pre-seeded .xcframework artifact",
                            tinfo.name, pkg_ident
                        ));
                        }
                        None
                    };
                    if let Some(fail) = resolved_xcf.as_deref().and_then(|p| {
                        check_binary_xcf_slice(p, &tinfo.name, &pkg_ident, platform, target_arch)
                    }) {
                        return fail;
                    }
                }

                for dep in &tinfo.deps {
                    match dep {
                        ManifestTargetDep::Target(dn) => {
                            target_queue.push_back((dn.clone(), dep_from_plugin));
                        }
                        ManifestTargetDep::Product {
                            product_name,
                            package_ref,
                        } => {
                            if let Some(fail) = enqueue_dep_package(
                                package_ref,
                                product_name,
                                dep_from_plugin,
                                catalog,
                                &mut bfs,
                                &mut seen_missing_norm,
                                &mut missing_remote_identities,
                            ) {
                                return fail;
                            }
                        }
                        ManifestTargetDep::ByName(bn) => {
                            if graph.targets.contains_key(bn) {
                                target_queue.push_back((bn.clone(), dep_from_plugin));
                                continue;
                            }
                            let norm = normalize_spm_identity(bn);
                            if graph.local_deps.contains_key(&norm)
                                || graph.remote_deps.contains_key(&norm)
                            {
                                if let Some(fail) = enqueue_dep_package(
                                    bn,
                                    bn,
                                    dep_from_plugin,
                                    catalog,
                                    &mut bfs,
                                    &mut seen_missing_norm,
                                    &mut missing_remote_identities,
                                ) {
                                    return fail;
                                }
                                continue;
                            }
                            // Search declared local & already-checked-out remote dependencies for the
                            // package exporting product `bn`.
                            let cand_dirs: Vec<PathBuf> = graph
                                .local_deps
                                .values()
                                .filter(|lp| {
                                    confine_root.is_none_or(|cr| {
                                        ensure_path_confined_to_source_root(
                                            lp,
                                            cr,
                                            "local SwiftPM package",
                                        )
                                        .is_ok()
                                    })
                                })
                                .cloned()
                                .chain(graph.remote_deps.values().filter_map(|rid| {
                                    catalog
                                        .checkouts
                                        .get(rid)
                                        .or_else(|| catalog.local_by_ident.get(rid))
                                        .cloned()
                                }))
                                .collect();
                            let matched_dep_dir = cand_dirs
                                .into_iter()
                                .find(|cand| catalog.manifest_provides(cand, bn).1);
                            if let Some(dep_dir) = matched_dep_dir {
                                bfs.push_back((
                                    dep_dir,
                                    Some(BTreeSet::from([bn.clone()])),
                                    dep_from_plugin,
                                ));
                            } else if dep_from_plugin
                                && let Some(ab_path) = catalog.artifact_bundle_path(
                                    &pkg_ident,
                                    graph.package_name_ident.as_deref(),
                                    bn,
                                )
                            {
                                if let Err(e) = plugins::parse_artifactbundle_host_tools(ab_path) {
                                    return SpmProductCheckOutcome::Fallback(format!(
                                        "SwiftPM plugin binary target '{bn}' in package '{pkg_ident}' has incompatible .artifactbundle for host macOS: {e:#}"
                                    ));
                                }
                                continue;
                            } else if let Some(art_xcf) = catalog.binary_artifact_path(
                                &pkg_ident,
                                graph.package_name_ident.as_deref(),
                                bn,
                            ) {
                                if let Some(fail) = check_binary_xcf_slice(
                                    art_xcf,
                                    bn,
                                    &pkg_ident,
                                    platform,
                                    target_arch,
                                ) {
                                    return fail;
                                }
                                continue;
                            } else {
                                // If none of the already-present declared dependencies provide `bn`,
                                // request resolution for any declared remote dependencies missing a checkout.
                                for rid in graph.remote_deps.values() {
                                    if !catalog.checkouts.contains_key(rid)
                                        && !catalog.local_by_ident.contains_key(rid)
                                        && seen_missing_norm.insert(rid.clone())
                                    {
                                        missing_remote_identities.push(rid.clone());
                                    }
                                }
                            }
                        }
                    }
                }

                for pu in &tinfo.plugin_usages {
                    match pu {
                        ManifestPluginUsage::LocalPlugin(pn) => {
                            target_queue.push_back((pn.clone(), true));
                        }
                        ManifestPluginUsage::PackagePlugin {
                            plugin_name,
                            package_ref,
                        } => {
                            if let Some(fail) = enqueue_dep_package(
                                package_ref,
                                plugin_name,
                                true,
                                catalog,
                                &mut bfs,
                                &mut seen_missing_norm,
                                &mut missing_remote_identities,
                            ) {
                                return fail;
                            }
                        }
                    }
                }
            }
        }
    }

    if !missing_remote_identities.is_empty() {
        return SpmProductCheckOutcome::MissingRemoteCheckouts(missing_remote_identities);
    }

    SpmProductCheckOutcome::Ok
}

fn check_binary_xcf_slice(
    xcf_path: &Path,
    target_name: &str,
    pkg_ident: &str,
    platform: Option<ApplePlatform>,
    target_arch: Option<&str>,
) -> Option<SpmProductCheckOutcome> {
    let plat = platform?;
    let arch = target_arch.unwrap_or_else(|| crate::direct_macos::default_arch_for_platform(plat));
    crate::xcframework::preflight_check_xcframework_slice(xcf_path, plat, arch)
        .err()
        .map(|e| {
            SpmProductCheckOutcome::Fallback(format!(
                "SwiftPM binary target '{target_name}' in package '{pkg_ident}' has incompatible .xcframework for direct engine: {e:#}"
            ))
        })
}

pub fn pbx_spm_dep_pkg_hint(
    req: &crate::pbxproj_build::PbxSwiftPackageProductDep,
) -> Option<String> {
    req.package_identity
        .as_deref()
        .or_else(|| {
            req.package_dir
                .as_ref()
                .and_then(|d| d.file_name())
                .and_then(|s| s.to_str())
        })
        .or(req.remote_url.as_deref())
        .map(normalize_spm_identity)
}

/// Verify a standalone SwiftPM `Package.swift` for Direct Engine `build` or `test` eligibility:
/// enforces confinement, checks zero-trust manifest rules under `!allow_untrusted_plugins`,
/// validates optional `--scheme` against products/targets/tests, and walks the transitive active
/// dependency closure for the requested `ApplePlatform` to catch missing local packages, binary
/// artifacts, or missing remote checkouts (`MissingRemoteCheckouts`).
pub fn verify_standalone_spm_package_with_options(
    req: &StandaloneSpmVerifyRequest<'_>,
) -> StandaloneSpmVerifyOutcome {
    let pkg_canon = fs::canonicalize(req.pkg_root).unwrap_or_else(|_| req.pkg_root.to_path_buf());
    let confine_canon =
        fs::canonicalize(req.confine_root).unwrap_or_else(|_| req.confine_root.to_path_buf());
    if let Err(e) = ensure_path_confined_to_source_root(&pkg_canon, &confine_canon, "SwiftPM root")
    {
        return StandaloneSpmVerifyOutcome::Fallback(format!("{e:#}"));
    }
    if !req.allow_untrusted_plugins
        && let Err(e) = enforce_zero_trust_spm_tree(&pkg_canon, &confine_canon, None, true)
    {
        return StandaloneSpmVerifyOutcome::Fallback(format!("{e:#}"));
    }

    let Some(root_graph) = load_manifest_graph_with_options(
        &pkg_canon,
        req.allow_untrusted_plugins,
        req.swift_version_hint,
        req.cache_dir,
        req.developer_dir,
        Some(req.platform),
    ) else {
        return StandaloneSpmVerifyOutcome::Fallback(format!(
            "unable to parse Package.swift in {}",
            pkg_canon.display()
        ));
    };

    let pkg_dir_ident = pkg_canon
        .file_name()
        .and_then(|s| s.to_str())
        .map(normalize_spm_identity)
        .unwrap_or_default();
    let scheme_trimmed = req.scheme.trim();
    let scheme_matches_pkg = !scheme_trimmed.is_empty()
        && (root_graph
            .package_name_ident
            .as_deref()
            .is_some_and(|p| p == normalize_spm_identity(scheme_trimmed))
            || (!pkg_dir_ident.is_empty()
                && pkg_dir_ident == normalize_spm_identity(scheme_trimmed)));

    let mut root_test_targets: Vec<String> = root_graph
        .targets
        .values()
        .filter(|t| t.kind == ManifestTargetKind::Test)
        .map(|t| t.name.clone())
        .collect();
    root_test_targets.sort();

    let selected_root_targets: BTreeSet<String> = if req.for_tests {
        if root_test_targets.is_empty() {
            return StandaloneSpmVerifyOutcome::Fallback(
                "standalone Package.swift declares no testTarget".to_string(),
            );
        }
        if scheme_trimmed.is_empty() || scheme_matches_pkg {
            root_test_targets.iter().cloned().collect()
        } else {
            let matched: BTreeSet<String> = root_test_targets
                .iter()
                .filter(|tn| {
                    tn.as_str() == scheme_trimmed || c99_ext_identifier(tn) == scheme_trimmed
                })
                .cloned()
                .collect();
            if matched.is_empty() {
                return StandaloneSpmVerifyOutcome::UnknownScheme(format!(
                    "testTarget '{}' not found in {} (available: {:?})",
                    scheme_trimmed,
                    pkg_canon.display(),
                    root_test_targets
                ));
            }
            matched
        }
    } else {
        let mut buildable: Vec<String> = root_graph
            .targets
            .values()
            .filter(|t| {
                matches!(
                    t.kind,
                    ManifestTargetKind::Regular | ManifestTargetKind::Executable
                )
            })
            .map(|t| t.name.clone())
            .collect();
        buildable.sort();
        if buildable.is_empty() {
            return StandaloneSpmVerifyOutcome::Fallback(
                "standalone Package.swift declares no buildable library or executable target"
                    .to_string(),
            );
        }
        if scheme_trimmed.is_empty() || scheme_matches_pkg {
            buildable.iter().cloned().collect()
        } else if let Some(prod_targets) = root_graph.products.get(scheme_trimmed) {
            let filtered: BTreeSet<String> = prod_targets
                .iter()
                .filter(|tn| root_graph.targets.contains_key(*tn))
                .cloned()
                .collect();
            if filtered.is_empty() {
                prod_targets.iter().cloned().collect()
            } else {
                filtered
            }
        } else {
            let matched: BTreeSet<String> = buildable
                .iter()
                .filter(|tn| {
                    tn.as_str() == scheme_trimmed || c99_ext_identifier(tn) == scheme_trimmed
                })
                .cloned()
                .collect();
            if matched.is_empty() {
                let prod_names: Vec<&str> =
                    root_graph.products.keys().map(String::as_str).collect();
                return StandaloneSpmVerifyOutcome::UnknownScheme(format!(
                    "scheme/target '{}' not found in {} (available products: {:?}, targets: {:?})",
                    scheme_trimmed,
                    pkg_canon.display(),
                    prod_names,
                    buildable
                ));
            }
            matched
        }
    };

    let mut catalog = PackageProductCatalog::for_standalone(
        &confine_canon,
        req.cloned_source_packages_dirs,
        req.allow_untrusted_plugins,
    );
    let mut preseeded_cache = BTreeMap::new();
    preseeded_cache.insert(pkg_canon.clone(), Some(root_graph));
    let mut bfs = VecDeque::new();
    bfs.push_back((pkg_canon, Some(selected_root_targets)));

    match run_spm_product_bfs_closure(
        &confine_canon,
        Some(&confine_canon),
        &mut catalog,
        bfs,
        &mut preseeded_cache,
        BTreeSet::new(),
        Vec::new(),
        PbxSpmVerifyOptions {
            platform: Some(req.platform),
            target_arch: None,
            swift_version_hint: req.swift_version_hint,
            cache_dir: req.cache_dir,
            developer_dir: req.developer_dir,
            allow_deferred_local_packages: false,
        },
    ) {
        SpmProductCheckOutcome::Ok => StandaloneSpmVerifyOutcome::Ok { root_test_targets },
        SpmProductCheckOutcome::MissingRemoteCheckouts(ids) => {
            StandaloneSpmVerifyOutcome::MissingRemoteCheckouts(ids)
        }
        SpmProductCheckOutcome::Fallback(reason) => StandaloneSpmVerifyOutcome::Fallback(reason),
    }
}

/// Collect raw SwiftPM seed lists (`locals`, `remotes`, `(pkg_hint, product)`) for `targets`
/// without inspecting manifests on disk.
pub fn collect_pbx_spm_seeds(proj: &PbxProject, targets: &[&ResolvedPbxTarget]) -> SpmProductSeeds {
    let mut locals: Vec<PathBuf> = Vec::new();
    let mut remotes: Vec<String> = Vec::new();
    let mut products: Vec<(Option<String>, String)> = Vec::new();
    let mut any_packageless_dep = false;

    let push_uniq = |v: &mut Vec<PathBuf>, p: &PathBuf| {
        if !v.contains(p) {
            v.push(p.clone());
        }
    };
    let push_remote = |v: &mut Vec<String>, raw: &str| {
        let norm = normalize_spm_identity(raw);
        if !v.contains(&norm) {
            v.push(norm);
        }
    };
    for t in targets {
        for pd in &t.swift_package_products {
            products.push((pbx_spm_dep_pkg_hint(pd), pd.product_name.clone()));
            if let Some(ref d) = pd.package_dir {
                push_uniq(&mut locals, d);
            } else if pd.package_identity.is_none() && pd.remote_url.is_none() {
                any_packageless_dep = true;
            }
            if let Some(id) = pd.package_identity.as_deref().or(pd.remote_url.as_deref()) {
                push_remote(&mut remotes, id);
            }
        }
    }
    if any_packageless_dep || (locals.is_empty() && remotes.is_empty()) {
        for d in &proj.local_spm_packages {
            push_uniq(&mut locals, d);
        }
        for r in &proj.remote_spm_packages {
            push_remote(&mut remotes, &r.identity);
        }
    }
    SpmProductSeeds {
        locals,
        remotes,
        products,
    }
}

/// Reconcile stale `XCSwiftPackageProductDependency` package hints (e.g. `productName =
/// PulseLogHandler` pointing to `package = Pulse` after `PulseLogHandler` split into its own
/// project-level `XCRemoteSwiftPackageReference`) so `load_full_spm_graph` seeds and activates the
/// package that actually exports the product.
pub fn reconcile_stale_pbx_spm_seeds(
    proj: &PbxProject,
    cloned_source_packages_dirs: &[PathBuf],
    seeds: &mut SpmProductSeeds,
) {
    let mut catalog = PackageProductCatalog::new(proj, cloned_source_packages_dirs, false);
    for (pkg_hint, prod_name) in seeds.products.iter_mut() {
        let &mut Some(ref hint) = pkg_hint else {
            continue;
        };
        let hint_norm = normalize_spm_identity(hint);
        let hinted_dir = catalog
            .local_by_ident
            .get(&hint_norm)
            .or_else(|| catalog.checkouts.get(&hint_norm))
            .cloned();
        let hinted_provides =
            hinted_dir.is_some_and(|hdir| catalog.manifest_provides(&hdir, prod_name).1);
        if hinted_provides {
            continue;
        }
        match catalog.find_fallback_provider(proj, prod_name) {
            Some(FallbackProvider::Local { identity, dir }) => {
                if !seeds.locals.contains(&dir) {
                    seeds.locals.push(dir);
                }
                if !identity.is_empty() {
                    *pkg_hint = Some(identity);
                }
            }
            Some(FallbackProvider::Remote { identity }) => {
                if !seeds.remotes.contains(&identity) {
                    seeds.remotes.push(identity.clone());
                }
                *pkg_hint = Some(identity);
            }
            None => {}
        }
    }
}

/// Unified entry point for app, unit-test, and watchOS direct builds: collects SwiftPM seeds for
/// `targets` and reconciles any stale `XCSwiftPackageProductDependency` package hints against
/// local and pre-seeded `SourcePackages` manifests.
pub fn collect_and_reconcile_pbx_spm_seeds(
    proj: &PbxProject,
    targets: &[&ResolvedPbxTarget],
    cloned_source_packages_dirs: &[PathBuf],
) -> SpmProductSeeds {
    let mut seeds = collect_pbx_spm_seeds(proj, targets);
    if !seeds.products.is_empty() {
        reconcile_stale_pbx_spm_seeds(proj, cloned_source_packages_dirs, &mut seeds);
    }
    seeds
}
