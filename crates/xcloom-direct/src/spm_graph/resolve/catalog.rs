//! SwiftPM package product catalog and lightweight `Package.swift` product indexer.

use super::super::declarative::try_parse_declarative_package_swift;
use super::super::graph::{discover_preseeded_source_packages, normalize_spm_identity};
use super::super::plugins;
use crate::pbxproj_build::PbxProject;
use crate::spm_macros::{dir_has_any_spm_manifest, extract_balanced_calls, strip_swift_comments};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub(super) struct ManifestProductIndex {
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

pub(super) fn extract_swift_str_arg(s: &str, label: &str) -> Option<String> {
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

pub(super) fn extract_swift_name_arg(s: &str) -> Option<String> {
    extract_swift_str_arg(s, "name")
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

pub(super) enum FallbackProvider {
    Local { identity: String, dir: PathBuf },
    Remote { identity: String },
}

pub(super) fn has_resolved_binary_artifacts_dir(
    explicit_dirs: &[PathBuf],
    source_root: &Path,
) -> bool {
    super::super::plugins::collect_preseeded_spm_roots(explicit_dirs, source_root)
        .iter()
        .any(|r| r.join("artifacts").is_dir() || r.join("workspace-state.json").is_file())
}

pub(super) struct PackageProductCatalog {
    pub(super) checkouts: BTreeMap<String, PathBuf>,
    artifacts: BTreeMap<(String, String), PathBuf>,
    artifact_bundles: BTreeMap<(String, String), PathBuf>,
    pub(super) has_resolved_binary_artifacts: bool,
    pub(super) local_by_ident: BTreeMap<String, PathBuf>,
    manifest_cache: BTreeMap<PathBuf, Option<ManifestProductIndex>>,
    pub(super) allow_untrusted_plugins: bool,
}

impl PackageProductCatalog {
    pub(super) fn new(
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

    pub(super) fn for_standalone(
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

    pub(super) fn binary_artifact_path(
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

    pub(super) fn artifact_bundle_path(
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

    pub(super) fn manifest_provides(&mut self, pkg_dir: &Path, product_name: &str) -> (bool, bool) {
        let entry = self
            .manifest_cache
            .entry(pkg_dir.to_path_buf())
            .or_insert_with(|| index_spm_package_products(pkg_dir));
        match entry {
            Some(idx) => (true, idx.provides(product_name)),
            None => (false, false),
        }
    }

    pub(super) fn find_fallback_provider(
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

    pub(super) fn collect_missing_project_remotes(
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
