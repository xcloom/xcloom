//! Selective Test Impact Graph Engine (`compute_affected_test_targets`).
//!
//! Maps a set of repo-relative `changed_files` (e.g. from `git diff --name-only <base>..HEAD`)
//! through `.xcodeproj` / `.xcworkspace` / `project.yml` + local SwiftPM package dependency
//! graphs to determine the exact minimal set of unit-test, UI-test, and SwiftPM `.testTarget`
//! targets affected by the change.
//!
//! **Fail-closed safety**: whenever global build definitions change (`project.pbxproj`,
//! `Package.swift`, `Package.resolved`, `Podfile.lock`, `*.xcconfig`, `project.yml`,
//! `contents.xcworkspacedata`, `*.xcscheme`) OR any changed source/header/build-input file
//! cannot be attributed to a known target, the engine sets [`AffectedTestsMode::AllTests`] with
//! an exact `fallback_reason` so CI never falsely skips tests.

use crate::pbxproj_build::{
    detect_project_kind, display_rel, parse_xcodeproj_with_subprojects_graph,
    parse_xcworkspace_project_for_platform, substitute_build_variables, LinuxProjectKind,
    PbxProject, PbxResourceItem, ResolvedPbxTarget,
};
use crate::spm_graph::sources::{join_spm_rel, resolve_default_spm_target_dir};
use crate::spm_graph::{
    normalize_spm_identity, try_dump_package_authoritative_cached,
    try_parse_declarative_package_swift,
};
use crate::spm_macros::dir_has_any_spm_manifest;
use crate::xcodegen::parse_xcodegen_file;
use crate::xcscheme::resolve_scheme_testable_names;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// Product type identifier for Xcode UI testing bundles.
pub const PRODUCT_TYPE_UI_TEST: &str = "com.apple.product-type.bundle.ui-testing";

/// Selection outcome mode of [`compute_affected_test_targets`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AffectedTestsMode {
    /// Change graph resolved cleanly; run only `affected_targets` (skipping `skipped_targets`).
    Selected,
    /// Fail-closed fallback: global project config changed or an unmapped source/header changed.
    AllTests,
}

/// Request inputs for [`compute_affected_test_targets`].
#[derive(Debug, Clone)]
pub struct AffectedTestsRequest {
    pub repo_root: PathBuf,
    pub project_or_workspace_path: PathBuf,
    pub scheme: Option<String>,
    pub platform: ApplePlatform,
    pub configuration: String,
    pub changed_files: Vec<String>,
}

impl AffectedTestsRequest {
    pub fn new(
        repo_root: impl Into<PathBuf>,
        project_or_workspace_path: impl Into<PathBuf>,
        scheme: Option<String>,
        platform: ApplePlatform,
        changed_files: Vec<String>,
    ) -> Self {
        Self {
            repo_root: repo_root.into(),
            project_or_workspace_path: project_or_workspace_path.into(),
            scheme,
            platform,
            configuration: "Debug".to_string(),
            changed_files,
        }
    }
}

/// Deterministic test-impact report emitted by [`compute_affected_test_targets`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedTestsReport {
    pub mode: AffectedTestsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    pub affected_targets: Vec<String>,
    pub skipped_targets: Vec<String>,
    pub all_test_targets: Vec<String>,
    /// Affected targets outside the selected scheme or standalone package.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_affected_targets: Vec<String>,
    pub reasons: BTreeMap<String, Vec<String>>,
    pub changed_files_analyzed: usize,
}

#[derive(Debug, Clone)]
struct GraphNode {
    id: String,
    display_name: String,
    is_test: bool,
    test_package: Option<PathBuf>,
    /// Exact repo-relative file paths owned by this target.
    owned_files: BTreeSet<String>,
    /// Repo-relative directory prefixes owned by this target (e.g. `.xcassets`, `.xcdatamodeld`,
    /// SwiftPM target source root, or target header dirs).
    owned_dirs: Vec<String>,
    /// Repo-relative excluded subpaths under `owned_dirs` (SwiftPM `exclude:`).
    excluded_prefixes: Vec<String>,
    /// Repo-relative header directories scanned only for header/modulemap files.
    header_dirs: Vec<String>,
    /// Upstream dependency node IDs (`self` depends on each `dep_id`).
    deps: BTreeSet<String>,
}

fn normalize_repo_rel_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    while s.ends_with('/') && s.len() > 1 {
        s.pop();
    }
    // Local packages referenced as `../../packages/X` reach here as `apps/a/ios/../../packages/X`;
    // fold `..` so they compare equal to the `git diff` path `packages/X`.
    if s.split('/').any(|c| c == ".." || c == ".") {
        let mut parts: Vec<&str> = Vec::new();
        for c in s.split('/') {
            match c {
                "." | "" => {}
                ".." if parts.last().is_some_and(|p| *p != "..") => {
                    parts.pop();
                }
                _ => parts.push(c),
            }
        }
        let lead = if s.starts_with('/') { "/" } else { "" };
        s = format!("{lead}{}", parts.join("/"));
    }
    s
}

fn path_to_repo_rel(path: &Path, repo_root: &Path, repo_canon: &Path) -> String {
    let rel = if let Ok(r) = path.strip_prefix(repo_root) {
        r.to_string_lossy().replace('\\', "/")
    } else if let Ok(r) = path.strip_prefix(repo_canon) {
        r.to_string_lossy().replace('\\', "/")
    } else if let Ok(cp) = fs::canonicalize(path) {
        if let Ok(r) = cp.strip_prefix(repo_canon) {
            r.to_string_lossy().replace('\\', "/")
        } else {
            display_rel(&cp, repo_canon)
        }
    } else {
        display_rel(path, repo_root)
    };
    normalize_repo_rel_path(&rel)
}

fn global_build_config_trigger(rel: &str) -> Option<&'static str> {
    let fname = rel.rsplit('/').next().unwrap_or(rel);
    let lower_name = fname.to_ascii_lowercase();
    let lower_path = rel.to_ascii_lowercase();
    if lower_name == "project.pbxproj" {
        return Some("project.pbxproj modified");
    }
    if lower_name == "package.swift"
        || (lower_name.starts_with("package@swift-") && lower_name.ends_with(".swift"))
    {
        return Some("Package.swift manifest modified");
    }
    if lower_name == "package.resolved" {
        return Some("Package.resolved modified");
    }
    if lower_name == "podfile" || lower_name == "podfile.lock" || lower_name == "manifest.lock" {
        return Some("CocoaPods manifest/lockfile modified");
    }
    if lower_name.ends_with(".xcconfig") {
        return Some(".xcconfig build settings modified");
    }
    if lower_name == "project.yml" || lower_name == "project.yaml" {
        return Some("XcodeGen project.yml modified");
    }
    if lower_name == "contents.xcworkspacedata" {
        return Some(".xcworkspace membership modified");
    }
    if lower_name.ends_with(".xcscheme") {
        return Some(".xcscheme configuration modified");
    }
    if lower_path.ends_with(".xcloom.json") || lower_name == ".xcloom.json" {
        return Some(".xcloom.json build config modified");
    }
    None
}

fn is_header_or_modulemap_path(rel: &str) -> bool {
    let fname = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    if fname == "module.modulemap" || fname == "module.private.modulemap" {
        return true;
    }
    matches!(
        Path::new(&fname)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or(""),
        "h" | "hh" | "hpp" | "hxx" | "inc" | "inl" | "pch" | "def" | "modulemap"
    )
}

fn is_pure_non_build_doc_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    if lower.contains(".xcdatamodeld/")
        || lower.contains(".xcdatamodel/")
        || lower.contains(".xcmappingmodel/")
        || lower.contains(".xcassets/")
        || lower.contains(".mlpackage/")
        || lower.contains(".scnassets/")
        || lower.contains(".spriteatlas/")
        || lower.contains(".xcstickers/")
        || lower.contains(".xcframework/")
        || lower.contains(".icon/")
        || lower.contains(".lproj/")
        || lower.contains(".bundle/")
    {
        return false;
    }
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    if matches!(
        fname,
        "license"
            | "license.txt"
            | "license.md"
            | "copying"
            | "copying.txt"
            | "notice"
            | "notice.txt"
            | "authors"
            | "changelog"
            | "contributing"
            | "codeowners"
            | ".gitignore"
            | ".gitattributes"
            | ".editorconfig"
    ) {
        return true;
    }
    let ext = Path::new(fname)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(ext, "md" | "markdown" | "mdx" | "rst" | "adoc")
}

fn is_bundle_like_dir_path(p: &Path) -> bool {
    if p.is_dir() {
        return true;
    }
    let ext = p
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "xcassets"
            | "icon"
            | "xcdatamodeld"
            | "xcdatamodel"
            | "xcmappingmodel"
            | "mlpackage"
            | "scnassets"
            | "spriteatlas"
            | "xcstickers"
            | "xcframework"
            | "lproj"
            | "bundle"
    )
}

fn record_owned_path(
    p: &Path,
    repo_root: &Path,
    repo_canon: &Path,
    owned_files: &mut BTreeSet<String>,
    owned_dirs: &mut Vec<String>,
) {
    let rel = path_to_repo_rel(p, repo_root, repo_canon);
    if rel.is_empty() || rel.starts_with("..") {
        return;
    }
    if is_bundle_like_dir_path(p) {
        if !owned_dirs.contains(&rel) {
            owned_dirs.push(rel);
        }
    } else {
        owned_files.insert(rel);
    }
}

fn is_pbx_test_target(t: &ResolvedPbxTarget) -> bool {
    t.is_unit_test() || t.product_type == PRODUCT_TYPE_UI_TEST
}

fn add_pbx_target_node(
    t: &ResolvedPbxTarget,
    proj: &PbxProject,
    repo_root: &Path,
    repo_canon: &Path,
    nodes: &mut BTreeMap<String, GraphNode>,
) {
    let mut owned_files = BTreeSet::new();
    let mut owned_dirs = Vec::new();
    let mut header_dirs = Vec::new();

    for src in &t.sources {
        owned_files.insert(path_to_repo_rel(&src.path, repo_root, repo_canon));
    }
    for hdr in t
        .public_headers
        .iter()
        .chain(t.private_headers.iter())
        .chain(t.project_headers.iter())
        .chain(t.bridging_header.iter())
        .chain(t.prefix_header.iter())
        .chain(t.modulemap_file.iter())
        .chain(t.infoplist_file.iter())
        .chain(t.code_sign_entitlements.iter())
    {
        owned_files.insert(path_to_repo_rel(hdr, repo_root, repo_canon));
    }
    for hd in &t.header_search_dirs {
        let rel = path_to_repo_rel(hd, repo_root, repo_canon);
        if !rel.is_empty() && !rel.starts_with("..") && !header_dirs.contains(&rel) {
            header_dirs.push(rel);
        }
    }
    for res in &t.resources {
        match res {
            PbxResourceItem::XcAssets(p) => {
                let rel = path_to_repo_rel(p, repo_root, repo_canon);
                if !owned_dirs.contains(&rel) {
                    owned_dirs.push(rel);
                }
            }
            PbxResourceItem::XcStrings(p)
            | PbxResourceItem::LocalizedFile { path: p, .. }
            | PbxResourceItem::BundleFile(p) => {
                record_owned_path(p, repo_root, repo_canon, &mut owned_files, &mut owned_dirs);
            }
        }
    }
    for p in t
        .interface_builder_files
        .iter()
        .chain(t.metal_sources.iter())
        .chain(t.icon_bundles.iter())
        .chain(t.core_data_models.iter())
        .chain(t.core_data_mapping_models.iter())
        .chain(t.intent_definitions.iter())
        .chain(t.ml_models.iter())
        .chain(t.scn_assets.iter())
        .chain(t.sprite_atlases.iter())
        .chain(t.extra_build_rule_inputs.iter())
        .chain(t.xcframeworks.iter())
    {
        record_owned_path(p, repo_root, repo_canon, &mut owned_files, &mut owned_dirs);
    }

    if !t.shell_script_phases.is_empty() || !t.build_rules.is_empty() {
        let mut vars = t.build_settings.clone();
        let src_str = proj.source_root.display().to_string();
        vars.entry("SRCROOT".into())
            .or_insert_with(|| src_str.clone());
        vars.entry("SOURCE_ROOT".into())
            .or_insert_with(|| src_str.clone());
        vars.entry("PROJECT_DIR".into()).or_insert(src_str);
        let resolve_var_path = |raw: &str| -> Option<PathBuf> {
            let expanded = substitute_build_variables(raw, &vars);
            let trimmed = expanded.trim();
            if trimmed.is_empty() || trimmed.contains("$(") || trimmed.contains("${") {
                return None;
            }
            let p = Path::new(trimmed);
            Some(if p.is_absolute() {
                p.to_path_buf()
            } else {
                proj.source_root.join(p)
            })
        };
        for phase in &t.shell_script_phases {
            for raw in &phase.input_paths {
                if let Some(p) = resolve_var_path(raw) {
                    record_owned_path(&p, repo_root, repo_canon, &mut owned_files, &mut owned_dirs);
                }
            }
            for raw_list in &phase.input_file_list_paths {
                if let Some(list_p) = resolve_var_path(raw_list) {
                    record_owned_path(
                        &list_p,
                        repo_root,
                        repo_canon,
                        &mut owned_files,
                        &mut owned_dirs,
                    );
                    if let Ok(list_txt) = fs::read_to_string(&list_p) {
                        for line in list_txt.lines() {
                            let tr = line.trim();
                            if tr.is_empty() || tr.starts_with('#') {
                                continue;
                            }
                            if let Some(item_p) = resolve_var_path(tr) {
                                record_owned_path(
                                    &item_p,
                                    repo_root,
                                    repo_canon,
                                    &mut owned_files,
                                    &mut owned_dirs,
                                );
                            }
                        }
                    }
                }
            }
        }
        for rule in &t.build_rules {
            for raw in &rule.input_files {
                if let Some(p) = resolve_var_path(raw) {
                    record_owned_path(&p, repo_root, repo_canon, &mut owned_files, &mut owned_dirs);
                }
            }
        }
    }

    let mut deps: BTreeSet<String> = t
        .dependency_target_ids
        .iter()
        .map(|did| format!("pbx::{did}"))
        .collect();

    if let Some(host_app) = proj.resolve_host_app_target_for_test(t) {
        deps.insert(format!("pbx::{}", host_app.id));
    }
    if let Some(test_target_name) = t
        .build_settings
        .get("TEST_TARGET_NAME")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        && let Some(host) = proj
            .targets
            .iter()
            .find(|cand| cand.name == test_target_name || cand.product_name == test_target_name)
    {
        deps.insert(format!("pbx::{}", host.id));
    }

    let node_id = format!("pbx::{}", t.id);
    nodes.insert(
        node_id.clone(),
        GraphNode {
            id: node_id,
            display_name: t.name.clone(),
            is_test: is_pbx_test_target(t),
            test_package: None,
            owned_files,
            owned_dirs,
            excluded_prefixes: Vec::new(),
            header_dirs,
            deps,
        },
    );
}

struct LoadedLocalSpmInfo {
    scoped_products: BTreeMap<(String, String), Vec<String>>,
    products_by_name: BTreeMap<String, Vec<String>>,
    unparseable_packages: Vec<String>,
}

fn load_local_spm_packages_into_graph(
    seed_pkg_dirs: &[PathBuf],
    repo_root: &Path,
    repo_canon: &Path,
    allow_untrusted_plugins: bool,
    nodes: &mut BTreeMap<String, GraphNode>,
) -> LoadedLocalSpmInfo {
    let mut scoped_products: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut products_by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unparseable_packages: Vec<String> = Vec::new();
    let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
    let mut queue: VecDeque<PathBuf> = seed_pkg_dirs.iter().cloned().collect();
    let mut raw_dumps: Vec<(String, PathBuf, serde_json::Value)> = Vec::new();
    let mut pkg_local_aliases: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    while let Some(pkg_dir) = queue.pop_front() {
        if !pkg_dir.is_dir() || !dir_has_any_spm_manifest(&pkg_dir) {
            continue;
        }
        let canon = fs::canonicalize(&pkg_dir).unwrap_or_else(|_| pkg_dir.clone());
        if !visited.insert(canon.clone()) {
            continue;
        }
        let manifest_path = pkg_dir.join("Package.swift");
        let dump_opt = fs::read_to_string(&manifest_path)
            .ok()
            .and_then(|raw| try_parse_declarative_package_swift(&raw, &pkg_dir))
            .or_else(|| {
                if allow_untrusted_plugins {
                    try_dump_package_authoritative_cached(
                        &pkg_dir,
                        "6.0",
                        None,
                        allow_untrusted_plugins,
                    )
                } else {
                    None
                }
            });
        let Some(dump) = dump_opt else {
            unparseable_packages.push(path_to_repo_rel(&manifest_path, repo_root, repo_canon));
            continue;
        };
        let identity = pkg_dir
            .file_name()
            .and_then(|s| s.to_str())
            .map(normalize_spm_identity)
            .or_else(|| {
                dump.get("name")
                    .and_then(|v| v.as_str())
                    .map(normalize_spm_identity)
            })
            .unwrap_or_else(|| "package".to_string());

        let mut aliases: BTreeMap<String, String> = BTreeMap::new();
        if let Some(deps) = dump.get("dependencies").and_then(|v| v.as_array()) {
            for dep in deps {
                if let Some(fs_arr) = dep.get("fileSystem").and_then(|v| v.as_array()) {
                    for item in fs_arr {
                        if let Some(rel) = item.get("path").and_then(|v| v.as_str()) {
                            let sub = if Path::new(rel).is_absolute() {
                                PathBuf::from(rel)
                            } else {
                                pkg_dir.join(rel)
                            };
                            let sub_id = sub
                                .file_name()
                                .and_then(|s| s.to_str())
                                .map(normalize_spm_identity)
                                .unwrap_or_else(|| normalize_spm_identity(rel));
                            if let Some(decl_id) = item.get("identity").and_then(|v| v.as_str()) {
                                aliases.insert(normalize_spm_identity(decl_id), sub_id.clone());
                            }
                            aliases.insert(
                                sub_id,
                                sub.file_name()
                                    .and_then(|s| s.to_str())
                                    .map(normalize_spm_identity)
                                    .unwrap_or_default(),
                            );
                            queue.push_back(sub);
                        }
                    }
                }
            }
        }
        pkg_local_aliases.insert(identity.clone(), aliases);

        if let Some(prods) = dump.get("products").and_then(|v| v.as_array()) {
            for p in prods {
                let Some(pname) = p.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let tkeys: Vec<String> = p
                    .get("targets")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|tn| format!("spm::{identity}::{tn}")))
                            .collect()
                    })
                    .unwrap_or_default();
                scoped_products.insert((identity.clone(), pname.to_string()), tkeys.clone());
                if let Some(pkg_name) = dump.get("name").and_then(|v| v.as_str()) {
                    scoped_products.insert(
                        (normalize_spm_identity(pkg_name), pname.to_string()),
                        tkeys.clone(),
                    );
                }
                products_by_name
                    .entry(pname.to_string())
                    .or_default()
                    .extend(tkeys);
            }
        }
        raw_dumps.push((identity, pkg_dir, dump));
    }

    for (identity, pkg_dir, dump) in raw_dumps {
        let Some(targets) = dump.get("targets").and_then(|v| v.as_array()) else {
            continue;
        };
        let local_target_names: BTreeSet<_> = targets
            .iter()
            .filter_map(|t| t.get("name")?.as_str())
            .collect();
        let aliases = pkg_local_aliases.get(&identity);
        let tests = targets.iter().filter(|t| t["type"] == "test").count();

        for tobj in targets {
            let Some(tname) = tobj.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let ttype = tobj
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("regular");
            let is_test = ttype == "test";
            let target_dir = if let Some(custom) = tobj.get("path").and_then(|v| v.as_str()) {
                join_spm_rel(&pkg_dir, custom)
            } else {
                let siblings = if is_test {
                    tests
                } else {
                    targets.len() - tests
                };
                resolve_default_spm_target_dir(
                    &pkg_dir,
                    tname,
                    ttype == "plugin",
                    is_test,
                    siblings <= 1,
                )
            };

            let mut owned_dirs = Vec::new();
            let mut owned_files = BTreeSet::new();
            if target_dir.is_dir() {
                owned_dirs.push(path_to_repo_rel(&target_dir, repo_root, repo_canon));
            } else if target_dir.is_file() {
                owned_files.insert(path_to_repo_rel(&target_dir, repo_root, repo_canon));
            }
            if let Some(res_arr) = tobj.get("resources").and_then(|v| v.as_array()) {
                for r in res_arr {
                    if let Some(rel) = r.get("path").and_then(|v| v.as_str()) {
                        let rp = target_dir.join(rel);
                        let rel_p = path_to_repo_rel(&rp, repo_root, repo_canon);
                        if rp.is_dir() {
                            if !owned_dirs.contains(&rel_p) {
                                owned_dirs.push(rel_p);
                            }
                        } else {
                            owned_files.insert(rel_p);
                        }
                    }
                }
            }
            let excluded_prefixes: Vec<String> = tobj
                .get("exclude")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .map(|rel| path_to_repo_rel(&target_dir.join(rel), repo_root, repo_canon))
                        .collect()
                })
                .unwrap_or_default();

            let mut deps = BTreeSet::new();
            if let Some(tdeps) = tobj.get("dependencies").and_then(|v| v.as_array()) {
                for d in tdeps {
                    if let Some(dn) = d
                        .get("target")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                    {
                        deps.insert(format!("spm::{identity}::{dn}"));
                    } else if let Some(arr) = d.get("product").and_then(|v| v.as_array()) {
                        let pn = arr.first().and_then(|v| v.as_str()).unwrap_or("");
                        let pkg_ref = arr
                            .get(1)
                            .and_then(|v| v.as_str())
                            .map(normalize_spm_identity)
                            .unwrap_or_default();
                        let resolved_pkg = aliases
                            .and_then(|a| a.get(&pkg_ref))
                            .cloned()
                            .unwrap_or(pkg_ref);
                        if let Some(tkeys) = scoped_products
                            .get(&(resolved_pkg, pn.to_string()))
                            .or_else(|| products_by_name.get(pn))
                        {
                            deps.extend(tkeys.iter().cloned());
                        }
                    } else if let Some(bn) = d
                        .get("byName")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                    {
                        if local_target_names.contains(bn) {
                            deps.insert(format!("spm::{identity}::{bn}"));
                        } else if let Some(tkeys) = products_by_name.get(bn) {
                            deps.extend(tkeys.iter().cloned());
                        }
                    }
                }
            }

            let node_id = format!("spm::{identity}::{tname}");
            nodes.insert(
                node_id.clone(),
                GraphNode {
                    id: node_id,
                    display_name: tname.to_string(),
                    is_test,
                    test_package: is_test.then(|| pkg_dir.clone()),
                    owned_files,
                    owned_dirs,
                    excluded_prefixes,
                    header_dirs: Vec::new(),
                    deps,
                },
            );
        }
    }

    LoadedLocalSpmInfo {
        scoped_products,
        products_by_name,
        unparseable_packages,
    }
}

fn rel_matches_dir_prefix(rel: &str, dir_prefix: &str) -> bool {
    if dir_prefix.is_empty() || dir_prefix == "." {
        return true;
    }
    rel == dir_prefix
        || rel
            .strip_prefix(dir_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn node_owns_changed_file(node: &GraphNode, rel: &str) -> bool {
    if node.owned_files.contains(rel) {
        return true;
    }
    let within = |dirs: &[String]| dirs.iter().any(|dir| rel_matches_dir_prefix(rel, dir));
    !within(&node.excluded_prefixes)
        && (within(&node.owned_dirs)
            || (is_header_or_modulemap_path(rel) && within(&node.header_dirs)))
}

/// Compute the minimal affected test target set for `req.changed_files` using the fail-closed
/// untrusted policy (`allow_untrusted_plugins = false`, never executing `Package.swift` via
/// `swift package dump-package`).
pub fn compute_affected_test_targets(req: &AffectedTestsRequest) -> Result<AffectedTestsReport> {
    compute_affected_test_targets_with_policy(req, false)
}

/// Compute the minimal affected test target set for `req.changed_files` with an explicit
/// `allow_untrusted_plugins` policy controlling whether non-declarative `Package.swift` manifests
/// may be evaluated via `swift package dump-package`.
pub fn compute_affected_test_targets_with_policy(
    req: &AffectedTestsRequest,
    allow_untrusted_plugins: bool,
) -> Result<AffectedTestsReport> {
    Ok(compute_affected_test_targets_with_packages(req, allow_untrusted_plugins)?.0)
}

/// Local package owners of test targets outside a standalone root or reachable from Xcode.
pub type TestPackageDirs = BTreeMap<String, Vec<PathBuf>>;

/// Return package owners from the same graph used for selection, without scanning unrelated manifests.
pub fn compute_affected_test_targets_with_packages(
    req: &AffectedTestsRequest,
    allow_untrusted_plugins: bool,
) -> Result<(AffectedTestsReport, TestPackageDirs)> {
    let mut packages = TestPackageDirs::new();
    let report = match select_from_graph(req, allow_untrusted_plugins, &mut packages) {
        Err(err) if err.is::<crate::pbxproj_build::JsonProjectManifest>() => {
            // The scheme runner owns the test inventory. Never select a subset
            // from just the legacy members of a mixed workspace.
            let changed = normalized_changes(req).count();
            Ok(AffectedTestsReport {
                mode: if changed == 0 { AffectedTestsMode::Selected } else { AffectedTestsMode::AllTests },
                fallback_reason: (changed > 0).then(|| "Cannot map changes through project.xcproj. Run the scheme's tests with the requested filters.".into()),
                affected_targets: Vec::new(),
                skipped_targets: Vec::new(),
                all_test_targets: Vec::new(),
                excluded_affected_targets: Vec::new(),
                reasons: BTreeMap::new(),
                changed_files_analyzed: changed,
            })
        }
        result => result,
    }?;
    Ok((report, packages))
}

fn normalized_changes(req: &AffectedTestsRequest) -> impl Iterator<Item = String> + '_ {
    req.changed_files
        .iter()
        .map(|f| normalize_repo_rel_path(f))
        .filter(|f| !f.is_empty())
}

fn select_from_graph(
    req: &AffectedTestsRequest,
    allow_untrusted_plugins: bool,
    packages: &mut TestPackageDirs,
) -> Result<AffectedTestsReport> {
    let repo_canon = fs::canonicalize(&req.repo_root).unwrap_or_else(|_| req.repo_root.clone());
    let container_input = if req.project_or_workspace_path.is_absolute() {
        req.project_or_workspace_path.clone()
    } else {
        req.repo_root.join(&req.project_or_workspace_path)
    };
    let (kind, resolved_path) = detect_project_kind(&container_input, LinuxProjectKind::Auto)
        .with_context(|| {
            format!(
                "detecting Apple project container at {}",
                container_input.display()
            )
        })?;

    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut scheme_testables: Vec<String> = Vec::new();
    let mut local_spm_dirs: Vec<PathBuf> = Vec::new();
    let mut pbx_proj_opt: Option<PbxProject> = None;

    match kind {
        LinuxProjectKind::XcWorkspace => {
            let ws_real =
                fs::canonicalize(&resolved_path).unwrap_or_else(|_| resolved_path.clone());
            let ws = parse_xcworkspace_project_for_platform(
                &ws_real,
                Some(&repo_canon),
                req.scheme.as_deref(),
                &req.configuration,
                req.platform,
                Some("26.0"),
            )?;
            scheme_testables = match (ws.scheme_file, req.scheme.as_deref()) {
                (None, Some(name)) => crate::xcscheme::package_testables(&ws.workspace, name),
                _ => ws.testable_names,
            };
            local_spm_dirs.extend(ws.merged_project.local_spm_packages.iter().cloned());
            for t in &ws.merged_project.targets {
                add_pbx_target_node(
                    t,
                    &ws.merged_project,
                    &req.repo_root,
                    &repo_canon,
                    &mut nodes,
                );
            }
            pbx_proj_opt = Some(ws.merged_project);
        }
        LinuxProjectKind::XcodeProj => {
            let xcodeproj_dir =
                if resolved_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                    resolved_path
                        .parent()
                        .unwrap_or(&resolved_path)
                        .to_path_buf()
                } else {
                    resolved_path.clone()
                };
            let proj = parse_xcodeproj_with_subprojects_graph(
                &resolved_path,
                Some(&repo_canon),
                |xp_dir, confine| {
                    PbxProject::parse_xcodeproj_for_platform_confined(
                        xp_dir,
                        &req.configuration,
                        req.platform,
                        Some("26.0"),
                        &BTreeMap::new(),
                        confine,
                    )
                },
            )?;
            if let Some(ref scheme_name) = req.scheme
                && !scheme_name.trim().is_empty()
            {
                scheme_testables = resolve_scheme_testable_names(
                    &xcodeproj_dir,
                    scheme_name.trim(),
                    Some(&repo_canon),
                );
            }
            local_spm_dirs.extend(proj.local_spm_packages.iter().cloned());
            for t in &proj.targets {
                add_pbx_target_node(t, &proj, &req.repo_root, &repo_canon, &mut nodes);
            }
            pbx_proj_opt = Some(proj);
        }
        LinuxProjectKind::XcodeGen => {
            let proj = parse_xcodegen_file(&resolved_path, &req.configuration, Some("26.0"))?;
            local_spm_dirs.extend(proj.local_spm_packages.iter().cloned());
            for t in &proj.targets {
                add_pbx_target_node(t, &proj, &req.repo_root, &repo_canon, &mut nodes);
            }
            pbx_proj_opt = Some(proj);
        }
        LinuxProjectKind::SwiftPackage => {
            local_spm_dirs.push(resolved_path);
        }
        LinuxProjectKind::Auto => unreachable!(),
    }

    if let Some(ref proj) = pbx_proj_opt {
        for t in &proj.targets {
            for dep in &t.swift_package_products {
                if let Some(ref pkg_dir) = dep.package_dir
                    && !local_spm_dirs.contains(pkg_dir)
                {
                    local_spm_dirs.push(pkg_dir.clone());
                }
            }
        }
    }

    let spm_info = load_local_spm_packages_into_graph(
        &local_spm_dirs,
        &req.repo_root,
        &repo_canon,
        allow_untrusted_plugins,
        &mut nodes,
    );

    // Wire Xcode targets' `swift_package_products` edges into the local SwiftPM target nodes.
    if let Some(ref proj) = pbx_proj_opt {
        for t in &proj.targets {
            let tid = format!("pbx::{}", t.id);
            let Some(node) = nodes.get_mut(&tid) else {
                continue;
            };
            for dep in &t.swift_package_products {
                let pkg_hint = dep
                    .package_identity
                    .as_deref()
                    .or_else(|| {
                        dep.package_dir
                            .as_ref()
                            .and_then(|d| d.file_name())
                            .and_then(|s| s.to_str())
                    })
                    .or(dep.remote_url.as_deref())
                    .map(normalize_spm_identity);
                let resolved = pkg_hint
                    .and_then(|h| spm_info.scoped_products.get(&(h, dep.product_name.clone())))
                    .or_else(|| spm_info.products_by_name.get(&dep.product_name));
                if let Some(tkeys) = resolved {
                    node.deps.extend(tkeys.iter().cloned());
                }
            }
        }
    }

    let testables: BTreeSet<_> = scheme_testables.into_iter().collect();
    // SwiftPM traverses local dependencies for compilation but only runs root tests.
    let standalone = kind == LinuxProjectKind::SwiftPackage;
    let (mut candidates, mut excluded): (Vec<_>, Vec<_>) =
        nodes.values().filter(|n| n.is_test).partition(|n| {
            if let Some(pkg) = &n.test_package {
                if standalone && Some(pkg) == local_spm_dirs.first() {
                    return true;
                }
                packages
                    .entry(n.display_name.clone())
                    .or_default()
                    .push(pkg.clone());
            }
            !standalone && (testables.is_empty() || testables.contains(&n.display_name))
        });
    // A disjoint Xcode scheme can indicate an incomplete graph. A testless package cannot.
    if !standalone && candidates.is_empty() {
        std::mem::swap(&mut candidates, &mut excluded);
    }
    let names = |tests: &[&GraphNode]| {
        let mut names: Vec<_> = tests.iter().map(|n| n.display_name.clone()).collect();
        names.sort();
        names.dedup();
        names
    };
    let all_test_targets = names(&candidates);
    let excluded_test_names = names(&excluded);
    let candidate_test_ids: BTreeSet<_> = candidates.into_iter().map(|n| n.id.clone()).collect();
    let excluded_test_ids: BTreeSet<_> = excluded.into_iter().map(|n| n.id.clone()).collect();

    let normalized_changed: Vec<_> = normalized_changes(req).collect();

    let fail_closed = |reason: String| -> AffectedTestsReport {
        let reasons = all_test_targets
            .iter()
            .map(|t| (t.clone(), vec![reason.clone()]))
            .collect();
        AffectedTestsReport {
            mode: AffectedTestsMode::AllTests,
            fallback_reason: Some(reason),
            affected_targets: all_test_targets.clone(),
            skipped_targets: Vec::new(),
            all_test_targets: all_test_targets.clone(),
            excluded_affected_targets: excluded_test_names.clone(),
            reasons,
            changed_files_analyzed: normalized_changed.len(),
        }
    };

    // Pass 1: Fail closed on any global build-definition file change or unparseable local Package.swift.
    for rel in &normalized_changed {
        if let Some(what) = global_build_config_trigger(rel) {
            return Ok(fail_closed(format!("{what}: {rel}")));
        }
    }
    if !spm_info.unparseable_packages.is_empty() && !normalized_changed.is_empty() {
        return Ok(fail_closed(format!(
            "local SwiftPM manifest could not be parsed: {}",
            spm_info.unparseable_packages.join(", ")
        )));
    }

    // Pass 2: Map each changed file to owning target node(s); fail closed on unmapped build inputs.
    let mut direct_hits: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rel in &normalized_changed {
        let mut matched_any = false;
        for (nid, node) in &nodes {
            if node_owns_changed_file(node, rel) {
                matched_any = true;
                direct_hits
                    .entry(nid.clone())
                    .or_default()
                    .push(rel.clone());
            }
        }
        if !matched_any && !is_pure_non_build_doc_file(rel) {
            return Ok(fail_closed(format!(
                "changed build input '{rel}' could not be mapped to any known target"
            )));
        }
    }

    // Build reverse adjacency edges (`upstream -> downstream dependents`).
    let mut reverse_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (nid, node) in &nodes {
        for dep in &node.deps {
            reverse_edges
                .entry(dep.clone())
                .or_default()
                .insert(nid.clone());
        }
    }

    // Pass 3: Forward BFS from directly modified targets to every reachable test target.
    let mut reasons: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut affected_set: BTreeSet<String> = BTreeSet::new();
    let mut excluded_affected_set: BTreeSet<String> = BTreeSet::new();

    for (start_id, files) in direct_hits {
        let Some(start_node) = nodes.get(&start_id) else {
            continue;
        };
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<(String, Vec<String>)> = VecDeque::new();
        visited.insert(start_id.clone());
        queue.push_back((start_id.clone(), vec![start_node.display_name.clone()]));

        while let Some((cur_id, chain)) = queue.pop_front() {
            if candidate_test_ids.contains(&cur_id) {
                if let Some(t_node) = nodes.get(&cur_id) {
                    affected_set.insert(t_node.display_name.clone());
                    let chain_str = chain.join(" -> ");
                    let entry = reasons.entry(t_node.display_name.clone()).or_default();
                    for f in &files {
                        let line = format!("{f} -> {chain_str}");
                        if !entry.contains(&line) {
                            entry.push(line);
                        }
                    }
                }
            } else if excluded_test_ids.contains(&cur_id)
                && let Some(t_node) = nodes.get(&cur_id)
            {
                excluded_affected_set.insert(t_node.display_name.clone());
            }
            if let Some(dependents) = reverse_edges.get(&cur_id) {
                for next_id in dependents {
                    if visited.insert(next_id.clone()) {
                        let next_name = nodes
                            .get(next_id)
                            .map(|n| n.display_name.clone())
                            .unwrap_or_else(|| next_id.clone());
                        let mut next_chain = chain.clone();
                        next_chain.push(next_name);
                        queue.push_back((next_id.clone(), next_chain));
                    }
                }
            }
        }
    }

    let affected_targets: Vec<String> = affected_set.into_iter().collect();
    let skipped_targets: Vec<String> = all_test_targets
        .iter()
        .filter(|t| !affected_targets.contains(*t))
        .cloned()
        .collect();
    let excluded_affected_targets: Vec<String> = excluded_affected_set
        .into_iter()
        .filter(|t| standalone || !affected_targets.contains(t))
        .collect();

    Ok(AffectedTestsReport {
        mode: AffectedTestsMode::Selected,
        fallback_reason: None,
        affected_targets,
        skipped_targets,
        all_test_targets,
        excluded_affected_targets,
        reasons,
        changed_files_analyzed: normalized_changed.len(),
    })
}

/// Render [`AffectedTestsReport`] as crisp plain-text terminal output.
pub fn render_affected_tests_human(report: &AffectedTestsReport) -> String {
    let mut lines = Vec::new();
    let mode_lbl = match report.mode {
        AffectedTestsMode::Selected => "selected",
        AffectedTestsMode::AllTests => "all_tests",
    };
    lines.push(format!(
        "xcloom affected-tests | mode: {mode_lbl} | affected: {}/{} | changed files: {}",
        report.affected_targets.len(),
        report.all_test_targets.len(),
        report.changed_files_analyzed
    ));
    if let Some(ref reason) = report.fallback_reason {
        lines.push(format!("fallback: {reason}"));
    }
    if report.mode == AffectedTestsMode::AllTests && report.all_test_targets.is_empty() {
        lines.push("test targets determined by the scheme runner".to_string());
    } else if report.affected_targets.is_empty() {
        lines.push("affected targets: (none)".to_string());
    } else {
        lines.push(format!(
            "affected targets: {}",
            report.affected_targets.join(", ")
        ));
    }
    if !report.skipped_targets.is_empty() {
        lines.push(format!(
            "skipped targets: {}",
            report.skipped_targets.join(", ")
        ));
    }
    for (target, why) in &report.reasons {
        for item in why {
            lines.push(format!("  {target}: {item}"));
        }
    }
    lines.join("\n")
}

/// Render [`AffectedTestsReport`] as pretty-printed JSON.
pub fn render_affected_tests_json(report: &AffectedTestsReport) -> Result<String> {
    serde_json::to_string_pretty(report).context("serializing AffectedTestsReport to JSON")
}

#[cfg(test)]
#[path = "affected_tests.rs"]
mod tests;
