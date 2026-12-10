//! Content-addressed Explicit Module Builds via `swift-frontend -scan-dependencies`.
//!
//! Eliminates implicit Clang/Swift module-cache races and cross-worktree SDK rebuilds by:
//! 1. Running `swift-frontend -frontend -scan-dependencies` to obtain Apple's exact JSON
//!    `ModuleDependencyGraph` (Swift `.swiftinterface` modules, prebuilt binary `.swiftmodule`s,
//!    and Clang `.pcm` modules).
//! 2. Topologically sorting the dependency DAG (with cycle detection) and computing
//!    worktree-independent content-addressed CAS keys under `<cas>/explicit-modules/<hash>.{pcm,swiftmodule}`.
//! 3. Compiling missing Clang `.pcm` and Swift `.swiftmodule` nodes once in parallel topological
//!    waves, atomically committing them into CAS, and restoring cached nodes via `clonefile(2)`.
//! 4. Generating `-explicit-swift-module-map-file <path>` and explicit Clang `-Xcc -fmodule-file=`
//!    + `-disable-implicit-swift-modules` + `-Xcc -fno-implicit-modules` arguments for the target.

use super::toolchain::direct_command_with_sandbox;
use super::*;
use crate::depcache::parse_make_depfile;
use crate::pbxproj_build::{finish_checked_output, unique_cache_tmp_path};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use xcloom_core::fs_clone::clone_or_copy_entry;

/// Returns `true` only when `XCLOOM_DIRECT_EXPLICIT_MODULES` is explicitly enabled
/// (`1`/`true`/`yes`/`on`).
///
/// Opt-in by default: shared implicit module-cache + async PCM prewarming avoids cold
/// `-scan-dependencies` and per-module `-emit-pcm` subprocess overhead on large multi-target
/// projects and sidesteps Xcode 26/27 SDK `os_object` explicit-PCM regressions.
pub(super) fn explicit_modules_enabled() -> bool {
    match env::var("XCLOOM_DIRECT_EXPLICIT_MODULES") {
        Ok(val) => matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => false,
    }
}

/// Unique identifier for a module node in Apple's `-scan-dependencies` graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExplicitModuleId {
    Swift(String),
    SwiftPrebuiltExternal(String),
    Clang(String),
}

impl ExplicitModuleId {
    pub fn name(&self) -> &str {
        match self {
            Self::Swift(n) | Self::SwiftPrebuiltExternal(n) | Self::Clang(n) => n.as_str(),
        }
    }

    pub fn kind_tag(&self) -> &'static str {
        match self {
            Self::Swift(_) => "swift",
            Self::SwiftPrebuiltExternal(_) => "swiftPrebuiltExternal",
            Self::Clang(_) => "clang",
        }
    }
}

/// Parsed bridging header precompilation entry emitted inside the main module's `details.swift`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplicitBridgingHeader {
    pub path: String,
    pub source_files: Vec<String>,
    pub module_dependencies: Vec<String>,
    pub command_line: Vec<String>,
}

/// Kind-specific metadata for an [`ExplicitModuleNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplicitModuleDetails {
    Swift {
        module_interface_path: Option<String>,
        compiled_module_candidates: Vec<String>,
        command_line: Vec<String>,
        context_hash: String,
        is_framework: bool,
        bridging_header: Option<ExplicitBridgingHeader>,
        swift_overlay_dependencies: Vec<ExplicitModuleId>,
    },
    SwiftPrebuiltExternal {
        compiled_module_path: String,
        is_framework: bool,
    },
    Clang {
        module_map_path: Option<String>,
        context_hash: String,
        command_line: Vec<String>,
    },
}

/// One node in the scanned Swift/Clang module dependency graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplicitModuleNode {
    pub id: ExplicitModuleId,
    pub module_path: String,
    pub source_files: Vec<String>,
    pub direct_dependencies: Vec<ExplicitModuleId>,
    pub details: ExplicitModuleDetails,
}

/// Deterministic, cycle-checked topological dependency graph produced by
/// `swift-frontend -scan-dependencies`.
#[derive(Debug, Clone)]
pub struct ExplicitModuleGraph {
    #[allow(dead_code)]
    pub main_module_name: String,
    pub main_command_line: Vec<String>,
    pub main_bridging_header: Option<ExplicitBridgingHeader>,
    pub nodes: BTreeMap<ExplicitModuleId, ExplicitModuleNode>,
    /// Topological order of ALL dependency nodes reachable from the main module (dependencies
    /// strictly before dependents; the main module itself is excluded).
    pub topo_order: Vec<ExplicitModuleId>,
}

/// Entry serialized to `-explicit-swift-module-map-file <path>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplicitSwiftModuleMapEntry {
    #[serde(rename = "moduleName")]
    pub module_name: String,
    #[serde(rename = "modulePath")]
    pub module_path: String,
    #[serde(rename = "isFramework")]
    pub is_framework: bool,
}

/// Ready-to-use explicit module arguments and materialized files for one target compilation.
#[derive(Debug, Clone)]
pub(super) struct PreparedExplicitModules {
    /// Arguments for direct `swift-frontend` invocations (`-disable-implicit-swift-modules`,
    /// `-explicit-swift-module-map-file`, `-Xcc -fno-implicit-modules`, `-Xcc -fmodule-file=...`).
    pub(super) frontend_args: Vec<String>,
    /// Optional compiled bridging-header `.pch` path when the target uses `-import-objc-header`.
    pub(super) bridging_pch_path: Option<PathBuf>,
}

impl PreparedExplicitModules {
    /// Convert [`Self::frontend_args`] into `swiftc` driver arguments by wrapping frontend-only
    /// flags with `-Xfrontend` while preserving `-Xcc <arg>` pairs intact.
    pub(super) fn driver_args(&self) -> Vec<String> {
        frontend_explicit_args_to_driver_args(&self.frontend_args)
    }
}

/// Wrap explicit-module frontend flags for `swiftc` driver invocations (`-Xfrontend ...`),
/// leaving `-Xcc <val>` pairs untouched.
pub fn frontend_explicit_args_to_driver_args(frontend_args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(frontend_args.len() * 2);
    let mut i = 0usize;
    while i < frontend_args.len() {
        let a = &frontend_args[i];
        if a == "-Xcc"
            && let Some(next) = frontend_args.get(i + 1)
        {
            out.push("-Xcc".to_string());
            out.push(next.clone());
            i += 2;
            continue;
        }
        out.push("-Xfrontend".to_string());
        out.push(a.clone());
        i += 1;
    }
    out
}

/// Strip implicit module-cache flags (`-module-cache-path <dir>`, `-validate-clang-modules-once`,
/// `-clang-build-session-file <path>`) and optionally rewrite `-import-objc-header <h>` to a
/// precompiled bridging `.pch` when explicit modules are active.
pub fn apply_explicit_modules_to_frontend_args(
    base_fe_args: &[String],
    explicit_fe_args: &[String],
    bridging_pch: Option<&Path>,
) -> Vec<String> {
    let mut out = Vec::with_capacity(base_fe_args.len() + explicit_fe_args.len() + 2);
    let mut i = 0usize;
    while i < base_fe_args.len() {
        let a = base_fe_args[i].as_str();
        if a == "-module-cache-path" || a == "-clang-build-session-file" {
            i += 2;
            continue;
        }
        if a == "-validate-clang-modules-once" {
            i += 1;
            continue;
        }
        if a == "-Xcc"
            && let Some(next) = base_fe_args.get(i + 1)
            && next.starts_with("-fmodules-prune-")
        {
            i += 2;
            continue;
        }
        if a == "-import-objc-header"
            && let Some(pch) = bridging_pch
        {
            out.push("-import-objc-header".to_string());
            out.push(pch.display().to_string());
            i += 2;
            continue;
        }
        out.push(base_fe_args[i].clone());
        i += 1;
    }
    out.extend(explicit_fe_args.iter().cloned());
    out
}

/// Strip implicit module-cache flags from `swiftc` driver args and append driver-wrapped explicit
/// module arguments.
pub fn apply_explicit_modules_to_driver_args(
    base_driver_args: &[String],
    explicit_driver_args: &[String],
    bridging_pch: Option<&Path>,
) -> Vec<String> {
    let mut out = Vec::with_capacity(base_driver_args.len() + explicit_driver_args.len() + 2);
    let mut i = 0usize;
    while i < base_driver_args.len() {
        let a = base_driver_args[i].as_str();
        if a == "-module-cache-path" {
            i += 2;
            continue;
        }
        if a == "-Xfrontend"
            && let Some(next) = base_driver_args.get(i + 1)
        {
            if next == "-validate-clang-modules-once" {
                i += 2;
                continue;
            }
            if next == "-clang-build-session-file" {
                // `-Xfrontend -clang-build-session-file -Xfrontend <path>`
                i += 4;
                continue;
            }
        }
        if a == "-import-objc-header"
            && let Some(pch) = bridging_pch
        {
            out.push("-import-objc-header".to_string());
            out.push(pch.display().to_string());
            i += 2;
            continue;
        }
        out.push(base_driver_args[i].clone());
        i += 1;
    }
    out.extend(explicit_driver_args.iter().cloned());
    out
}

fn parse_module_id_json(val: &JsonValue) -> Result<ExplicitModuleId> {
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow!("module id is not a JSON object"))?;
    if let Some(name) = obj.get("swift").and_then(JsonValue::as_str) {
        return Ok(ExplicitModuleId::Swift(name.to_string()));
    }
    if let Some(name) = obj.get("swiftPrebuiltExternal").and_then(JsonValue::as_str) {
        return Ok(ExplicitModuleId::SwiftPrebuiltExternal(name.to_string()));
    }
    if let Some(name) = obj.get("clang").and_then(JsonValue::as_str) {
        return Ok(ExplicitModuleId::Clang(name.to_string()));
    }
    bail!("unsupported module id kind in -scan-dependencies JSON: {val}")
}

fn json_string_array(val: Option<&JsonValue>) -> Vec<String> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn parse_bridging_header_json(val: &JsonValue) -> Option<ExplicitBridgingHeader> {
    let obj = val.as_object()?;
    let path = obj.get("path")?.as_str()?.to_string();
    let source_files = json_string_array(obj.get("sourceFiles"));
    let module_dependencies = json_string_array(obj.get("moduleDependencies"));
    let command_line = json_string_array(obj.get("commandLine"));
    Some(ExplicitBridgingHeader {
        path,
        source_files,
        module_dependencies,
        command_line,
    })
}

/// Parse Apple's `swift-frontend -scan-dependencies` JSON output into a cycle-checked,
/// topologically sorted [`ExplicitModuleGraph`].
pub fn parse_scan_dependencies_json(raw_json: &str) -> Result<ExplicitModuleGraph> {
    let root: JsonValue =
        serde_json::from_str(raw_json).context("parsing swift-frontend -scan-dependencies JSON")?;
    let main_module_name = root
        .get("mainModuleName")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing mainModuleName in -scan-dependencies JSON"))?
        .to_string();
    let modules_arr = root
        .get("modules")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| anyhow!("missing modules array in -scan-dependencies JSON"))?;
    if !modules_arr.len().is_multiple_of(2) {
        bail!(
            "malformed modules array in -scan-dependencies JSON (odd length {})",
            modules_arr.len()
        );
    }

    let mut nodes: BTreeMap<ExplicitModuleId, ExplicitModuleNode> = BTreeMap::new();
    let mut i = 0usize;
    while i < modules_arr.len() {
        let id = parse_module_id_json(&modules_arr[i])?;
        let info = modules_arr[i + 1]
            .as_object()
            .ok_or_else(|| anyhow!("module entry for {:?} is not a JSON object", id))?;
        let module_path = info
            .get("modulePath")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_string();
        let source_files = json_string_array(info.get("sourceFiles"));
        let mut direct_dependencies = Vec::new();
        if let Some(deps_arr) = info.get("directDependencies").and_then(JsonValue::as_array) {
            for dv in deps_arr {
                direct_dependencies.push(parse_module_id_json(dv)?);
            }
        }
        let details_obj = info
            .get("details")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| anyhow!("missing details object for module {:?}", id))?;

        let details = match &id {
            ExplicitModuleId::Swift(_) => {
                let sw = details_obj
                    .get("swift")
                    .and_then(JsonValue::as_object)
                    .ok_or_else(|| anyhow!("missing details.swift for {:?}", id))?;
                let mut swift_overlay_dependencies = Vec::new();
                if let Some(ov_arr) = sw
                    .get("swiftOverlayDependencies")
                    .and_then(JsonValue::as_array)
                {
                    for ov in ov_arr {
                        if let Ok(ov_id) = parse_module_id_json(ov) {
                            swift_overlay_dependencies.push(ov_id);
                        }
                    }
                }
                ExplicitModuleDetails::Swift {
                    module_interface_path: sw
                        .get("moduleInterfacePath")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string),
                    compiled_module_candidates: json_string_array(
                        sw.get("compiledModuleCandidates"),
                    ),
                    command_line: json_string_array(sw.get("commandLine")),
                    context_hash: sw
                        .get("contextHash")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    is_framework: sw
                        .get("isFramework")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false),
                    bridging_header: sw
                        .get("bridgingHeader")
                        .and_then(parse_bridging_header_json),
                    swift_overlay_dependencies,
                }
            }
            ExplicitModuleId::SwiftPrebuiltExternal(_) => {
                let sp = details_obj
                    .get("swiftPrebuiltExternal")
                    .and_then(JsonValue::as_object)
                    .ok_or_else(|| anyhow!("missing details.swiftPrebuiltExternal for {:?}", id))?;
                let compiled_module_path = sp
                    .get("compiledModulePath")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| module_path.clone());
                ExplicitModuleDetails::SwiftPrebuiltExternal {
                    compiled_module_path,
                    is_framework: sp
                        .get("isFramework")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false),
                }
            }
            ExplicitModuleId::Clang(_) => {
                let cl = details_obj
                    .get("clang")
                    .and_then(JsonValue::as_object)
                    .ok_or_else(|| anyhow!("missing details.clang for {:?}", id))?;
                ExplicitModuleDetails::Clang {
                    module_map_path: cl
                        .get("moduleMapPath")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string),
                    context_hash: cl
                        .get("contextHash")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    command_line: json_string_array(cl.get("commandLine")),
                }
            }
        };

        nodes.insert(
            id.clone(),
            ExplicitModuleNode {
                id,
                module_path,
                source_files,
                direct_dependencies,
                details,
            },
        );
        i += 2;
    }

    let main_id = ExplicitModuleId::Swift(main_module_name.clone());
    let main_node = nodes
        .get(&main_id)
        .ok_or_else(|| anyhow!("main module '{main_module_name}' missing from modules array"))?;

    let (main_command_line, main_bridging_header, main_overlays) = match &main_node.details {
        ExplicitModuleDetails::Swift {
            command_line,
            bridging_header,
            swift_overlay_dependencies,
            ..
        } => (
            command_line.clone(),
            bridging_header.clone(),
            swift_overlay_dependencies.clone(),
        ),
        _ => (Vec::new(), None, Vec::new()),
    };

    // Collect reachable dependency subgraph starting from main module's direct dependencies,
    // bridging header module dependencies, and Swift overlay dependencies.
    let mut root_deps: Vec<ExplicitModuleId> = main_node.direct_dependencies.clone();
    root_deps.extend(main_overlays);
    if let Some(ref bh) = main_bridging_header {
        for dep_name in &bh.module_dependencies {
            let cid = ExplicitModuleId::Clang(dep_name.clone());
            if nodes.contains_key(&cid) {
                root_deps.push(cid);
            }
        }
    }

    let mut reachable: BTreeSet<ExplicitModuleId> = BTreeSet::new();
    let mut queue: VecDeque<ExplicitModuleId> = VecDeque::new();
    for dep in root_deps {
        if dep != main_id && reachable.insert(dep.clone()) {
            queue.push_back(dep);
        }
    }
    while let Some(cur) = queue.pop_front() {
        let Some(node) = nodes.get(&cur) else {
            bail!("explicit module graph references unknown dependency {cur:?}");
        };
        for dep in &node.direct_dependencies {
            if *dep == main_id {
                bail!("cycle detected in explicit module graph involving main module '{main_module_name}'");
            }
            if reachable.insert(dep.clone()) {
                queue.push_back(dep.clone());
            }
        }
        if let ExplicitModuleDetails::Swift {
            swift_overlay_dependencies,
            ..
        } = &node.details
        {
            for ov in swift_overlay_dependencies {
                if *ov != main_id && nodes.contains_key(ov) && reachable.insert(ov.clone()) {
                    queue.push_back(ov.clone());
                }
            }
        }
    }

    // Deterministic Kahn topological sort over `reachable` with explicit cycle detection.
    let mut in_degree: BTreeMap<ExplicitModuleId, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<ExplicitModuleId, Vec<ExplicitModuleId>> = BTreeMap::new();
    for id in &reachable {
        in_degree.insert(id.clone(), 0);
    }
    for id in &reachable {
        let node = &nodes[id];
        let mut unique_deps: BTreeSet<&ExplicitModuleId> =
            node.direct_dependencies.iter().collect();
        if let ExplicitModuleDetails::Swift {
            swift_overlay_dependencies,
            ..
        } = &node.details
        {
            for ov in swift_overlay_dependencies {
                if reachable.contains(ov) {
                    unique_deps.insert(ov);
                }
            }
        }
        for dep in unique_deps {
            if dep == id {
                bail!("self-cycle detected in explicit module graph at {id:?}");
            }
            if reachable.contains(dep) {
                *in_degree.entry(id.clone()).or_insert(0) += 1;
                dependents.entry(dep.clone()).or_default().push(id.clone());
            }
        }
    }

    let mut ready: BTreeSet<ExplicitModuleId> = in_degree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut topo_order = Vec::with_capacity(reachable.len());
    while let Some(next) = ready.pop_first() {
        topo_order.push(next.clone());
        if let Some(children) = dependents.get(&next) {
            for ch in children {
                if let Some(deg) = in_degree.get_mut(ch) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(ch.clone());
                    }
                }
            }
        }
    }
    if topo_order.len() != reachable.len() {
        let stuck: Vec<String> = in_degree
            .iter()
            .filter(|&(_, &deg)| deg > 0)
            .map(|(id, _)| format!("{}:{}", id.kind_tag(), id.name()))
            .collect();
        bail!(
            "cycle detected in explicit module dependency graph among: {}",
            stuck.join(", ")
        );
    }

    Ok(ExplicitModuleGraph {
        main_module_name,
        main_command_line,
        main_bridging_header,
        nodes,
        topo_order,
    })
}

/// Path normalizer for stripping ephemeral worktree/temp/module-cache prefixes when computing
/// content-addressed explicit module CAS keys.
pub struct ExplicitModulePathNormalizer {
    /// Ordered `(prefix_str, replacement_token)` pairs (longest first).
    replacements: Vec<(String, &'static str)>,
    immutable_sdk_prefixes: Vec<String>,
}

impl ExplicitModulePathNormalizer {
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sdk_path: &Path,
        toolchain_usr_dir: &Path,
        developer_dir: &Path,
        source_root: &Path,
        work_root: Option<&Path>,
        cache_dir: &Path,
        global_cache_dir: Option<&Path>,
        scan_mc_dir: &Path,
    ) -> Self {
        Self::new_with_repo_root(
            sdk_path,
            toolchain_usr_dir,
            developer_dir,
            source_root,
            None,
            work_root,
            cache_dir,
            global_cache_dir,
            scan_mc_dir,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_repo_root(
        sdk_path: &Path,
        toolchain_usr_dir: &Path,
        developer_dir: &Path,
        source_root: &Path,
        repo_root: Option<&Path>,
        work_root: Option<&Path>,
        cache_dir: &Path,
        global_cache_dir: Option<&Path>,
        scan_mc_dir: &Path,
    ) -> Self {
        let mut replacements: Vec<(String, &'static str)> = Vec::new();
        let mut immutable_sdk_prefixes: Vec<String> = Vec::new();

        let mut add_root = |p: &Path, tok: &'static str, is_sdk: bool| {
            let mut spellings: Vec<String> = Vec::new();
            let raw = p.to_string_lossy().trim_end_matches('/').to_string();
            if raw.len() > 1 {
                spellings.push(raw.clone());
            }
            if let Ok(canon) = fs::canonicalize(p) {
                let c = canon.to_string_lossy().trim_end_matches('/').to_string();
                if c.len() > 1 && !spellings.contains(&c) {
                    spellings.push(c);
                }
            }
            for s in spellings.clone() {
                for top in ["/var", "/tmp"] {
                    let priv_top = format!("/private{top}");
                    if s.starts_with(&priv_top) {
                        let stripped = s["/private".len()..].to_string();
                        if !spellings.contains(&stripped) {
                            spellings.push(stripped);
                        }
                    } else if s.starts_with(top) {
                        let prefixed = format!("/private{s}");
                        if !spellings.contains(&prefixed) {
                            spellings.push(prefixed);
                        }
                    }
                }
            }
            for s in spellings {
                replacements.push((s.clone(), tok));
                if is_sdk && !immutable_sdk_prefixes.contains(&s) {
                    immutable_sdk_prefixes.push(s);
                }
            }
        };

        add_root(sdk_path, "@sdk", true);
        add_root(toolchain_usr_dir, "@tc", true);
        add_root(developer_dir, "@dev", true);
        add_root(scan_mc_dir, "@scan-mc", false);
        if let Some(wr) = work_root {
            add_root(wr, "@work", false);
        }
        add_root(source_root, "@src", false);
        if let Some(rr) = repo_root {
            add_root(rr, "@repo", false);
        }
        add_root(cache_dir, "@cas", false);
        if let Some(gc) = global_cache_dir {
            add_root(gc, "@gcas", false);
        }

        // Longest prefixes first so specific roots (`@sdk`, `@tc`, `@work`, `@src`) win over parents (`@repo`).
        replacements.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        replacements.dedup_by(|a, b| a.0 == b.0);
        immutable_sdk_prefixes.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

        Self {
            replacements,
            immutable_sdk_prefixes,
        }
    }

    pub fn is_immutable_sdk_path(&self, raw_path: &str) -> bool {
        self.immutable_sdk_prefixes
            .iter()
            .any(|pfx| raw_path == pfx || raw_path.starts_with(&format!("{pfx}/")))
    }

    /// Normalize any absolute path or flag containing an absolute path into a worktree-stable token,
    /// requiring path/flag boundaries so sibling prefixes (`/work/app-kit`) are never mangled.
    pub fn normalize_str(&self, input: &str) -> String {
        let mut s = input.to_string();
        for (pfx, tok) in &self.replacements {
            if !pfx.is_empty() && s.contains(pfx.as_str()) {
                s = replace_path_prefix_bounded(&s, pfx, tok);
            }
        }
        // Normalize residual `/SourcePackages/checkouts/...` or `/direct-build/...` markers.
        for (marker, repl) in [
            ("/direct-build/", "/@direct-build/"),
            ("/SourcePackages/checkouts/", "/@spm-checkouts/"),
            ("/SourcePackages/artifacts/", "/@spm-artifacts/"),
        ] {
            if let Some(pos) = s.find(marker) {
                let prefix_end = s[..pos].rfind(['=', ' ']).map(|idx| idx + 1).unwrap_or(0);
                // Keep short flag prefix like `-I` or `-F` if present right before `/`
                let mut lead = &s[..prefix_end];
                let candidate_abs = &s[prefix_end..pos];
                for short_flag in ["-I", "-F", "-isystem", "-iquote"] {
                    if let Some(rest) = candidate_abs.strip_prefix(short_flag)
                        && rest.starts_with('/')
                    {
                        lead = &s[..prefix_end + short_flag.len()];
                        break;
                    }
                }
                s = format!("{lead}{repl}{}", &s[pos + marker.len()..]);
            }
        }
        s
    }
}

fn replace_path_prefix_bounded(input: &str, pfx: &str, tok: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = input[cursor..].find(pfx) {
        let start = cursor + rel;
        let end = start + pfx.len();
        let before_ok = if start == 0 {
            true
        } else {
            let prev = bytes[start - 1];
            if matches!(
                prev,
                b'=' | b' ' | b'\t' | b':' | b'"' | b'\'' | b',' | b'('
            ) {
                true
            } else {
                let before = &input[..start];
                [
                    "-I",
                    "-F",
                    "-L",
                    "-isystem",
                    "-iquote",
                    "-iframework",
                    "-isysroot",
                ]
                .iter()
                .any(|flag| {
                    before.strip_suffix(flag).is_some_and(|rest| {
                        rest.is_empty()
                            || matches!(
                                rest.as_bytes().last(),
                                Some(b' ' | b'\t' | b'=' | b'"' | b'\'')
                            )
                    })
                })
            }
        };
        let after_ok = end == bytes.len()
            || matches!(
                bytes[end],
                b'/' | b' ' | b'\t' | b':' | b'"' | b'\'' | b',' | b')' | b']'
            );
        if before_ok && after_ok {
            out.push_str(&input[cursor..start]);
            out.push_str(tok);
            cursor = end;
        } else {
            out.push_str(&input[cursor..start + 1]);
            cursor = start + 1;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

/// Toolchain version metadata hashed into every explicit module CAS key.
#[derive(Debug, Clone)]
pub struct ExplicitModuleToolchainKey {
    pub xcode_product_build: String,
    pub sdk_build_version: String,
    pub swift_version: String,
    pub clang_version: String,
}

/// Content-addressed CAS keys (hex SHA-256) and immutable/user classification for every dependency
/// node in [`ExplicitModuleGraph`].
#[derive(Debug, Clone)]
pub struct ExplicitModuleCasKeys {
    /// Node ID -> 64-char hex SHA-256 CAS key (for `Clang` and `Swift` nodes; binary digest for
    /// `SwiftPrebuiltExternal`).
    pub keys: BTreeMap<ExplicitModuleId, String>,
    /// True when EVERY input file of the node lives under immutable SDK/toolchain roots (safe to
    /// share across projects via `global_cache_dir`).
    pub is_sdk_only: BTreeMap<ExplicitModuleId, bool>,
}

/// Normalize a single `commandLine` token for CAS key hashing, rewriting upstream `-fmodule-file=`
/// and `-swift-module-file=` paths to their upstream content-addressed CAS keys and stripping `-o`.
fn normalize_node_command_line_for_key(
    cmd: &[String],
    orig_path_to_key: &BTreeMap<String, String>,
    normalizer: &ExplicitModulePathNormalizer,
) -> Vec<String> {
    let stripped_cmd = strip_xcloom_vfsoverlay_argv(cmd);
    let mut out = Vec::with_capacity(stripped_cmd.len());
    let mut i = 0usize;
    while i < stripped_cmd.len() {
        let a = stripped_cmd[i].as_str();
        if a == "-o" {
            i += 2;
            continue;
        }
        if a == "-explicit-swift-module-map-file" || a == "-module-cache-path" {
            i += 2;
            continue;
        }
        if a == "-Xcc"
            && let Some(next) = stripped_cmd.get(i + 1)
        {
            if next == "-working-directory" {
                i += 4;
                continue;
            }
            if next.starts_with("-fdebug-compilation-dir=")
                || next.starts_with("-fcoverage-compilation-dir=")
            {
                i += 2;
                continue;
            }
            if let Some(rest) = next.strip_prefix("-fmodule-file=")
                && let Some((mname, orig_p)) = rest.split_once('=')
            {
                out.push("-Xcc".to_string());
                if let Some(dep_k) = orig_path_to_key.get(orig_p) {
                    out.push(format!("-fmodule-file={mname}=@dep:{dep_k}"));
                } else {
                    out.push(format!(
                        "-fmodule-file={mname}={}",
                        normalizer.normalize_str(orig_p)
                    ));
                }
                i += 2;
                continue;
            }
        }
        if let Some(rest) = a.strip_prefix("-swift-module-file=")
            && let Some((mname, orig_p)) = rest.split_once('=')
        {
            if let Some(dep_k) = orig_path_to_key.get(orig_p) {
                out.push(format!("-swift-module-file={mname}=@dep:{dep_k}"));
            } else {
                out.push(format!(
                    "-swift-module-file={mname}={}",
                    normalizer.normalize_str(orig_p)
                ));
            }
            i += 1;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-fmodule-file=")
            && let Some((mname, orig_p)) = rest.split_once('=')
        {
            if let Some(dep_k) = orig_path_to_key.get(orig_p) {
                out.push(format!("-fmodule-file={mname}=@dep:{dep_k}"));
            } else {
                out.push(format!(
                    "-fmodule-file={mname}={}",
                    normalizer.normalize_str(orig_p)
                ));
            }
            i += 1;
            continue;
        }
        out.push(normalizer.normalize_str(a));
        i += 1;
    }
    out
}

/// Compute worktree-independent content-addressed CAS keys for every dependency node in `graph`
/// in topological order.
pub fn compute_explicit_module_cas_keys(
    graph: &ExplicitModuleGraph,
    tc_key: &ExplicitModuleToolchainKey,
    normalizer: &ExplicitModulePathNormalizer,
    stat_cache: Option<&StatHashCache>,
) -> Result<ExplicitModuleCasKeys> {
    let mut keys: BTreeMap<ExplicitModuleId, String> = BTreeMap::new();
    let mut is_sdk_only: BTreeMap<ExplicitModuleId, bool> = BTreeMap::new();
    let mut orig_path_to_key: BTreeMap<String, String> = BTreeMap::new();

    let hash_file_bytes = |p: &Path| -> Result<(u64, [u8; 32])> {
        if let Some(sc) = stat_cache {
            sc.hash_file(p)
        } else {
            let bytes = fs::read(p).with_context(|| format!("reading {}", p.display()))?;
            Ok((bytes.len() as u64, Sha256::digest(&bytes).into()))
        }
    };

    for id in &graph.topo_order {
        let node = &graph.nodes[id];
        let mut hasher = Sha256::new();
        let mut node_sdk_only = true;

        match &node.details {
            ExplicitModuleDetails::SwiftPrebuiltExternal {
                compiled_module_path,
                is_framework,
            } => {
                hasher.update(b"xcloom-explicit-prebuilt-v1\0");
                hasher.update(node.id.name().as_bytes());
                hasher.update(b"\0");
                hasher.update([u8::from(*is_framework)]);
                let p = Path::new(compiled_module_path);
                if p.is_file() {
                    let (len, dig) = hash_file_bytes(p)?;
                    hasher.update(len.to_le_bytes());
                    hasher.update(dig);
                } else {
                    hasher.update(normalizer.normalize_str(compiled_module_path).as_bytes());
                }
                node_sdk_only = normalizer.is_immutable_sdk_path(compiled_module_path);
            }
            ExplicitModuleDetails::Clang {
                module_map_path,
                command_line,
                ..
            } => {
                hasher.update(b"xcloom-explicit-clang-pcm-v1\0");
                hasher.update(tc_key.xcode_product_build.as_bytes());
                hasher.update(b"\0");
                hasher.update(tc_key.sdk_build_version.as_bytes());
                hasher.update(b"\0");
                hasher.update(tc_key.swift_version.as_bytes());
                hasher.update(b"\0");
                hasher.update(tc_key.clang_version.as_bytes());
                hasher.update(b"\0");
                hasher.update(node.id.name().as_bytes());
                hasher.update(b"\0");

                let norm_cmd = normalize_node_command_line_for_key(
                    command_line,
                    &orig_path_to_key,
                    normalizer,
                );
                hasher.update((norm_cmd.len() as u64).to_le_bytes());
                for tok in &norm_cmd {
                    hasher.update(tok.as_bytes());
                    hasher.update(b"\0");
                }

                let mut dep_ids: Vec<&ExplicitModuleId> = node.direct_dependencies.iter().collect();
                dep_ids.sort();
                dep_ids.dedup();
                hasher.update(b"DEPS\0");
                hasher.update((dep_ids.len() as u64).to_le_bytes());
                for did in dep_ids {
                    hasher.update(did.kind_tag().as_bytes());
                    hasher.update(b":");
                    hasher.update(did.name().as_bytes());
                    hasher.update(b"=");
                    if let Some(dk) = keys.get(did) {
                        hasher.update(dk.as_bytes());
                    }
                    if !is_sdk_only.get(did).copied().unwrap_or(false) {
                        node_sdk_only = false;
                    }
                    hasher.update(b"\0");
                }

                // Hash modulemap + all declared sourceFiles (SDK files by normalized rel path,
                // non-SDK files by normalized rel path + exact SHA-256 content bytes).
                let mut input_files: BTreeMap<String, String> = BTreeMap::new();
                if let Some(mm) = module_map_path {
                    input_files.insert(normalizer.normalize_str(mm), mm.clone());
                }
                for sf in &node.source_files {
                    input_files.insert(normalizer.normalize_str(sf), sf.clone());
                }
                hasher.update(b"FILES\0");
                hasher.update((input_files.len() as u64).to_le_bytes());
                for (norm_lbl, raw_p) in input_files {
                    hasher.update(norm_lbl.as_bytes());
                    hasher.update(b"\0");
                    if normalizer.is_immutable_sdk_path(&raw_p) {
                        hasher.update(b"SDK\0");
                    } else {
                        node_sdk_only = false;
                        let p = Path::new(&raw_p);
                        let (len, dig) = hash_file_bytes(p).with_context(|| {
                            format!(
                                "hashing Clang module '{}' dependency '{}'",
                                node.id.name(),
                                raw_p
                            )
                        })?;
                        hasher.update(b"USR\0");
                        hasher.update(len.to_le_bytes());
                        hasher.update(dig);
                    }
                }
            }
            ExplicitModuleDetails::Swift {
                module_interface_path,
                command_line,
                is_framework,
                swift_overlay_dependencies,
                ..
            } => {
                hasher.update(b"xcloom-explicit-swift-mod-v1\0");
                hasher.update(tc_key.xcode_product_build.as_bytes());
                hasher.update(b"\0");
                hasher.update(tc_key.sdk_build_version.as_bytes());
                hasher.update(b"\0");
                hasher.update(tc_key.swift_version.as_bytes());
                hasher.update(b"\0");
                hasher.update(tc_key.clang_version.as_bytes());
                hasher.update(b"\0");
                hasher.update(node.id.name().as_bytes());
                hasher.update(b"\0");
                hasher.update([u8::from(*is_framework)]);

                let norm_cmd = normalize_node_command_line_for_key(
                    command_line,
                    &orig_path_to_key,
                    normalizer,
                );
                hasher.update((norm_cmd.len() as u64).to_le_bytes());
                for tok in &norm_cmd {
                    hasher.update(tok.as_bytes());
                    hasher.update(b"\0");
                }

                let mut dep_ids: Vec<&ExplicitModuleId> = node
                    .direct_dependencies
                    .iter()
                    .chain(swift_overlay_dependencies.iter())
                    .collect();
                dep_ids.sort();
                dep_ids.dedup();
                hasher.update(b"DEPS\0");
                hasher.update((dep_ids.len() as u64).to_le_bytes());
                for did in dep_ids {
                    hasher.update(did.kind_tag().as_bytes());
                    hasher.update(b":");
                    hasher.update(did.name().as_bytes());
                    hasher.update(b"=");
                    if let Some(dk) = keys.get(did) {
                        hasher.update(dk.as_bytes());
                    }
                    if !is_sdk_only.get(did).copied().unwrap_or(false) {
                        node_sdk_only = false;
                    }
                    hasher.update(b"\0");
                }

                let mut input_files: BTreeMap<String, String> = BTreeMap::new();
                if let Some(iface) = module_interface_path {
                    input_files.insert(normalizer.normalize_str(iface), iface.clone());
                }
                for sf in &node.source_files {
                    input_files.insert(normalizer.normalize_str(sf), sf.clone());
                }
                hasher.update(b"FILES\0");
                hasher.update((input_files.len() as u64).to_le_bytes());
                for (norm_lbl, raw_p) in input_files {
                    hasher.update(norm_lbl.as_bytes());
                    hasher.update(b"\0");
                    if normalizer.is_immutable_sdk_path(&raw_p) {
                        hasher.update(b"SDK\0");
                    } else {
                        node_sdk_only = false;
                        let p = Path::new(&raw_p);
                        let (len, dig) = hash_file_bytes(p).with_context(|| {
                            format!(
                                "hashing Swift module '{}' dependency '{}'",
                                node.id.name(),
                                raw_p
                            )
                        })?;
                        hasher.update(b"USR\0");
                        hasher.update(len.to_le_bytes());
                        hasher.update(dig);
                    }
                }
            }
        }

        let key_hex = hex::encode(hasher.finalize());
        if !node.module_path.is_empty() {
            orig_path_to_key.insert(node.module_path.clone(), key_hex.clone());
        }
        keys.insert(id.clone(), key_hex);
        is_sdk_only.insert(id.clone(), node_sdk_only);
    }

    Ok(ExplicitModuleCasKeys { keys, is_sdk_only })
}

/// Build the `-explicit-swift-module-map-file` JSON entries for all Swift modules in `graph`
/// (both compiled `.swiftinterface` modules and `swiftPrebuiltExternal` binary modules).
pub fn build_explicit_swift_module_map_entries(
    graph: &ExplicitModuleGraph,
    materialized_paths: &BTreeMap<ExplicitModuleId, PathBuf>,
) -> Vec<ExplicitSwiftModuleMapEntry> {
    let mut entries = Vec::new();
    for id in &graph.topo_order {
        let Some(node) = graph.nodes.get(id) else {
            continue;
        };
        let is_framework = match &node.details {
            ExplicitModuleDetails::Swift { is_framework, .. }
            | ExplicitModuleDetails::SwiftPrebuiltExternal { is_framework, .. } => *is_framework,
            ExplicitModuleDetails::Clang { .. } => continue,
        };
        if let Some(p) = materialized_paths.get(id) {
            entries.push(ExplicitSwiftModuleMapEntry {
                module_name: id.name().to_string(),
                module_path: p.display().to_string(),
                is_framework,
            });
        }
    }
    entries
}

/// Per-CAS-key mutex table preventing duplicate concurrent compilations of the same explicit
/// module key across parallel target threads in one build process.
fn explicit_module_key_lock(lock_key: &str) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<BTreeMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
    let table = LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = table.lock().unwrap();
    Arc::clone(
        guard
            .entry(lock_key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

/// Rewrite a Clang `-emit-pcm` node's `commandLine` so `-o` writes to `stage_out` and all
/// upstream `-fmodule-file=<dep>=<orig>` paths point to our materialized CAS `.pcm`s.
fn rewrite_clang_pcm_command_line(
    node: &ExplicitModuleNode,
    raw_cmd: &[String],
    stage_out: &Path,
    orig_to_mat: &BTreeMap<String, PathBuf>,
    mat_by_id: &BTreeMap<ExplicitModuleId, PathBuf>,
) -> Vec<String> {
    let mut args = Vec::with_capacity(raw_cmd.len() + 4);
    let mut saw_o = false;
    let mut seen_clang_deps: BTreeSet<String> = BTreeSet::new();
    let mut i = 0usize;
    while i < raw_cmd.len() {
        let a = &raw_cmd[i];
        if a == "-o" && i + 1 < raw_cmd.len() {
            args.push("-o".to_string());
            args.push(stage_out.display().to_string());
            saw_o = true;
            i += 2;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-fmodule-file=")
            && let Some((mname, orig_p)) = rest.split_once('=')
        {
            seen_clang_deps.insert(mname.to_string());
            if let Some(mat) = orig_to_mat
                .get(orig_p)
                .or_else(|| mat_by_id.get(&ExplicitModuleId::Clang(mname.to_string())))
            {
                args.push(format!("-fmodule-file={mname}={}", mat.display()));
            } else {
                args.push(a.clone());
            }
            i += 1;
            continue;
        }
        args.push(a.clone());
        i += 1;
    }
    if !saw_o {
        args.push("-o".to_string());
        args.push(stage_out.display().to_string());
    }
    // Ensure every direct Clang dependency has an explicit `-Xcc -fmodule-file=<dep>=<pcm>`.
    for dep in &node.direct_dependencies {
        if let ExplicitModuleId::Clang(dep_name) = dep
            && seen_clang_deps.insert(dep_name.clone())
            && let Some(mat) = mat_by_id.get(dep)
        {
            args.push("-Xcc".to_string());
            args.push(format!("-fmodule-file={dep_name}={}", mat.display()));
        }
    }
    args
}

/// Rewrite a Swift `-compile-module-from-interface` node's `commandLine` so `-o` writes to
/// `stage_out`, Clang `-fmodule-file=` paths point to materialized `.pcm`s, and Swift deps are
/// provided via `-disable-implicit-swift-modules -explicit-swift-module-map-file <node_smap>`.
fn rewrite_swift_interface_command_line(
    raw_cmd: &[String],
    stage_out: &Path,
    node_smap_path: Option<&Path>,
    orig_to_mat: &BTreeMap<String, PathBuf>,
    mat_by_id: &BTreeMap<ExplicitModuleId, PathBuf>,
) -> Vec<String> {
    let mut args = Vec::with_capacity(raw_cmd.len() + 6);
    let mut saw_o = false;
    let mut saw_disable_implicit = false;
    let mut i = 0usize;
    while i < raw_cmd.len() {
        let a = &raw_cmd[i];
        if a == "-o" && i + 1 < raw_cmd.len() {
            args.push("-o".to_string());
            args.push(stage_out.display().to_string());
            saw_o = true;
            i += 2;
            continue;
        }
        if a == "-disable-implicit-swift-modules" {
            saw_disable_implicit = true;
            args.push(a.clone());
            i += 1;
            continue;
        }
        if a == "-explicit-swift-module-map-file" && i + 1 < raw_cmd.len() {
            i += 2;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-swift-module-file=") {
            // Replaced cleanly by `-explicit-swift-module-map-file` below when present.
            if node_smap_path.is_some() {
                i += 1;
                continue;
            }
            if let Some((mname, orig_p)) = rest.split_once('=') {
                if let Some(mat) = orig_to_mat
                    .get(orig_p)
                    .or_else(|| mat_by_id.get(&ExplicitModuleId::Swift(mname.to_string())))
                    .or_else(|| {
                        mat_by_id.get(&ExplicitModuleId::SwiftPrebuiltExternal(mname.to_string()))
                    })
                {
                    args.push(format!("-swift-module-file={mname}={}", mat.display()));
                } else {
                    args.push(a.clone());
                }
                i += 1;
                continue;
            }
        }
        if let Some(rest) = a.strip_prefix("-fmodule-file=")
            && let Some((mname, orig_p)) = rest.split_once('=')
        {
            if let Some(mat) = orig_to_mat
                .get(orig_p)
                .or_else(|| mat_by_id.get(&ExplicitModuleId::Clang(mname.to_string())))
            {
                args.push(format!("-fmodule-file={mname}={}", mat.display()));
            } else {
                args.push(a.clone());
            }
            i += 1;
            continue;
        }
        args.push(a.clone());
        i += 1;
    }
    if !saw_disable_implicit {
        args.push("-disable-implicit-swift-modules".to_string());
    }
    if let Some(smap) = node_smap_path {
        args.push("-explicit-swift-module-map-file".to_string());
        args.push(smap.display().to_string());
    }
    if !saw_o {
        args.push("-o".to_string());
        args.push(stage_out.display().to_string());
    }
    args
}

/// Group `graph.topo_order` into parallel topological waves (every dependency of every node in
/// wave `k` appears in a wave `< k`).
fn partition_topo_waves(graph: &ExplicitModuleGraph) -> Vec<Vec<ExplicitModuleId>> {
    let mut depth_by_id: BTreeMap<ExplicitModuleId, usize> = BTreeMap::new();
    let mut max_depth = 0usize;
    for id in &graph.topo_order {
        let node = &graph.nodes[id];
        let mut d = 0usize;
        for dep in &node.direct_dependencies {
            if let Some(&dd) = depth_by_id.get(dep) {
                d = d.max(dd + 1);
            }
        }
        if let ExplicitModuleDetails::Swift {
            swift_overlay_dependencies,
            ..
        } = &node.details
        {
            for ov in swift_overlay_dependencies {
                if let Some(&dd) = depth_by_id.get(ov) {
                    d = d.max(dd + 1);
                }
            }
        }
        max_depth = max_depth.max(d);
        depth_by_id.insert(id.clone(), d);
    }
    let mut waves = vec![
        Vec::new();
        if graph.topo_order.is_empty() {
            0
        } else {
            max_depth + 1
        }
    ];
    for id in &graph.topo_order {
        let d = depth_by_id[id];
        waves[d].push(id.clone());
    }
    waves
}

fn collect_node_direct_and_overlay_deps(node: &ExplicitModuleNode) -> Vec<ExplicitModuleId> {
    let mut deps = node.direct_dependencies.clone();
    if let ExplicitModuleDetails::Swift {
        swift_overlay_dependencies,
        ..
    } = &node.details
    {
        deps.extend(swift_overlay_dependencies.iter().cloned());
    }
    deps
}

/// Collect transitive Swift (`Swift` + `SwiftPrebuiltExternal`) dependencies of `root_id` to
/// populate `-explicit-swift-module-map-file` for a single `-compile-module-from-interface` node.
fn collect_transitive_swift_map_for_node(
    root_id: &ExplicitModuleId,
    graph: &ExplicitModuleGraph,
    mat_by_id: &BTreeMap<ExplicitModuleId, PathBuf>,
) -> Vec<ExplicitSwiftModuleMapEntry> {
    let mut visited: BTreeSet<ExplicitModuleId> = BTreeSet::new();
    let mut stack: Vec<ExplicitModuleId> = graph
        .nodes
        .get(root_id)
        .map(collect_node_direct_and_overlay_deps)
        .unwrap_or_default();
    while let Some(cur) = stack.pop() {
        if cur == *root_id || !visited.insert(cur.clone()) {
            continue;
        }
        if let Some(node) = graph.nodes.get(&cur) {
            stack.extend(collect_node_direct_and_overlay_deps(node));
        }
    }
    let mut entries = Vec::new();
    for id in visited {
        let Some(node) = graph.nodes.get(&id) else {
            continue;
        };
        let is_framework = match &node.details {
            ExplicitModuleDetails::Swift { is_framework, .. }
            | ExplicitModuleDetails::SwiftPrebuiltExternal { is_framework, .. } => *is_framework,
            ExplicitModuleDetails::Clang { .. } => continue,
        };
        if let Some(p) = mat_by_id.get(&id) {
            entries.push(ExplicitSwiftModuleMapEntry {
                module_name: id.name().to_string(),
                module_path: p.display().to_string(),
                is_framework,
            });
        }
    }
    entries
}

/// Inputs required to run `swift-frontend -scan-dependencies` and materialize explicit modules
/// for one Swift compilation target.
pub(super) struct ExplicitModulesRequest<'a> {
    pub(super) module_name: &'a str,
    pub(super) source_root: &'a Path,
    pub(super) repo_root: Option<&'a Path>,
    pub(super) work_root: Option<&'a Path>,
    /// Per-target working directory outside `inc_dir`/`out_dir` where CAS nodes are restored via
    /// `clonefile(2)` and `explicit-swift-module-map.json` is written.
    pub(super) target_explicit_dir: &'a Path,
    /// `swift-frontend` common arguments (excluding `-frontend`, `-c`/`-emit-module`, `-o`, and
    /// source file paths).
    pub(super) fe_common_args: &'a [String],
    /// Source file paths passed to `swift-frontend` (relative to `compile_cwd` or absolute).
    pub(super) swift_inputs: &'a [String],
    pub(super) compile_cwd: &'a Path,
    /// Optional map from compiler-visible Swift source path to its materialized virtual shadow
    /// path (Rule 1: scan-cache import extraction reads transformed bytes when present).
    pub(super) virtual_source_map: Option<&'a BTreeMap<PathBuf, PathBuf>>,
}

/// Strip frontend flags that are invalid or redundant for `-scan-dependencies` (output flags,
/// debug-info flags, incremental flags, `-vfsoverlay`) while keeping target, SDK, language
/// version, search paths, modulemaps, defines, plugins, and bridging header intact.
fn build_scan_dependencies_args(
    fe_common_args: &[String],
    swift_inputs: &[String],
    scan_mc_dir: &Path,
) -> Vec<String> {
    // Source-tag overlays only rewrite files that already import SwiftUI (which transitively
    // imports UIKit/Foundation/CoreFoundation for the EOF footer), so stripping XCLoom's own
    // `-vfsoverlay` keeps explicit-module dependency graphs shared across variants.
    let cleaned_fe = strip_xcloom_vfsoverlay_argv(fe_common_args);
    let mut args = vec!["-frontend".to_string(), "-scan-dependencies".to_string()];
    let mut i = 0usize;
    while i < cleaned_fe.len() {
        let a = cleaned_fe[i].as_str();
        if matches!(
            a,
            "-o" | "-emit-module-path"
                | "-emit-abi-descriptor-path"
                | "-emit-objc-header-path"
                | "-emit-dependencies-path"
                | "-emit-reference-dependencies-path"
                | "-emit-const-values-path"
                | "-const-gather-protocols-file"
                | "-module-cache-path"
                | "-clang-build-session-file"
        ) {
            i += 2;
            continue;
        }
        if matches!(
            a,
            "-validate-clang-modules-once"
                | "-experimental-skip-non-inlinable-function-bodies-without-types"
                | "-emit-objc-header"
                | "-emit-module"
                | "-c"
        ) {
            i += 1;
            continue;
        }
        args.push(cleaned_fe[i].clone());
        i += 1;
    }
    args.push("-module-cache-path".to_string());
    args.push(scan_mc_dir.display().to_string());
    args.extend(swift_inputs.iter().cloned());
    args
}

/// Run `swift-frontend -scan-dependencies`, compile any missing Clang `.pcm` and Swift
/// `.swiftmodule` nodes into `<cas>/explicit-modules/<hash>.{pcm,swiftmodule}`, restore all nodes
/// via `clonefile(2)` into `req.target_explicit_dir`, and emit the explicit Swift module map JSON
/// plus Clang `-Xcc -fmodule-file=...` flags.
///
/// Callers should treat any `Err` as a structured fallback signal to the implicit module cache
/// path and set `ctx.counters.explicit_module_fallback`.
pub(super) fn prepare_explicit_modules(
    req: &ExplicitModulesRequest<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<PreparedExplicitModules> {
    let Some(ref sf_bin) = ctx.tc.swift_frontend_bin else {
        bail!("swift-frontend binary unavailable");
    };
    if req.swift_inputs.is_empty() {
        bail!("no Swift source inputs for -scan-dependencies");
    }

    fs::create_dir_all(req.target_explicit_dir)?;
    let cas_explicit_dir = ctx.cache_dir.join("explicit-modules");
    fs::create_dir_all(&cas_explicit_dir)?;
    let global_explicit_dir = ctx.global_cache_dir.map(|g| g.join("explicit-modules"));
    if let Some(ref gdir) = global_explicit_dir {
        let _ = fs::create_dir_all(gdir);
    }

    // Ephemeral scratch dir for `-scan-dependencies`'s own module cache path (deleted on drop).
    let scan_tmp = tempfile::Builder::new()
        .prefix("xcloom-scan-mc-")
        .tempdir_in(req.target_explicit_dir)?;
    let scan_mc_dir = scan_tmp.path().to_path_buf();

    let normalizer = ExplicitModulePathNormalizer::new_with_repo_root(
        &ctx.tc.sdk_path,
        &ctx.tc.toolchain_usr_dir,
        &ctx.tc.developer_dir,
        req.source_root,
        req.repo_root,
        req.work_root,
        ctx.cache_dir,
        ctx.global_cache_dir,
        &scan_mc_dir,
    );

    let scan_args =
        build_scan_dependencies_args(req.fe_common_args, req.swift_inputs, &scan_mc_dir);
    let scan_flag_args = &scan_args[..scan_args.len().saturating_sub(req.swift_inputs.len())];
    let scan_cache_key = super::explicit_scan_cache::compute_explicit_scan_cache_key(
        req,
        scan_flag_args,
        &normalizer,
        ctx,
    );
    let cached_graph = scan_cache_key.as_deref().and_then(|k| {
        super::explicit_scan_cache::try_load_cached_scan_graph(
            k,
            req,
            &scan_mc_dir,
            &normalizer,
            ctx,
        )
    });

    let graph = if let Some(hit_graph) = cached_graph {
        ctx.counters
            .explicit_scan_cache_hits
            .fetch_add(1, Ordering::Relaxed);
        hit_graph
    } else {
        let mut scan_cmd = direct_command_with_sandbox(
            sf_bin,
            &scan_args,
            Some(req.compile_cwd),
            ctx.tc,
            ctx.sandbox,
        );
        let scan_out = scan_cmd.output().with_context(|| {
            format!(
                "running swift-frontend -scan-dependencies for '{}'",
                req.module_name
            )
        })?;
        if !scan_out.status.success() {
            let stderr = String::from_utf8_lossy(&scan_out.stderr);
            let first_err = stderr
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("unknown scanner error");
            bail!(
                "swift-frontend -scan-dependencies failed for '{}' ({}): {first_err}",
                req.module_name,
                xcloom_core::process_guard::exit_label(&scan_out.status)
            );
        }
        let scan_stdout = String::from_utf8(scan_out.stdout)
            .context("swift-frontend -scan-dependencies stdout is not UTF-8")?;
        let parsed = parse_scan_dependencies_json(&scan_stdout)?;
        if let Some(ref k) = scan_cache_key {
            super::explicit_scan_cache::store_cached_scan_graph(
                k,
                &scan_stdout,
                &normalizer,
                ctx.cache_dir,
            );
        }
        parsed
    };
    let tc_key = ExplicitModuleToolchainKey {
        xcode_product_build: ctx.tc.xcode_product_build.clone(),
        sdk_build_version: ctx.tc.sdk_build_version.clone(),
        swift_version: ctx.tc.swift_version.clone(),
        clang_version: ctx.tc.clang_version.clone(),
    };
    let cas_keys =
        compute_explicit_module_cas_keys(&graph, &tc_key, &normalizer, Some(ctx.stat_cache))?;

    let waves = partition_topo_waves(&graph);
    let mut mat_by_id: BTreeMap<ExplicitModuleId, PathBuf> = BTreeMap::new();
    let mut orig_to_mat: BTreeMap<String, PathBuf> = BTreeMap::new();

    for wave in &waves {
        let wave_mat_snapshot = mat_by_id.clone();
        let wave_orig_snapshot = orig_to_mat.clone();
        let results: Vec<Result<(ExplicitModuleId, String, PathBuf)>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(wave.len());
            for id in wave {
                let id = id.clone();
                let node = &graph.nodes[&id];
                let key = cas_keys.keys[&id].clone();
                let sdk_only = cas_keys.is_sdk_only.get(&id).copied().unwrap_or(false);
                let mat_snap = &wave_mat_snapshot;
                let orig_snap = &wave_orig_snapshot;
                let cas_dir_ref = &cas_explicit_dir;
                let global_dir_ref = &global_explicit_dir;
                let graph_ref = &graph;
                handles.push(s.spawn(move || -> Result<(ExplicitModuleId, String, PathBuf)> {
                    match &node.details {
                        ExplicitModuleDetails::SwiftPrebuiltExternal {
                            compiled_module_path,
                            ..
                        } => {
                            let p = PathBuf::from(compiled_module_path);
                            if !p.is_file() {
                                bail!(
                                    "prebuilt Swift module '{}' missing at {}",
                                    id.name(),
                                    p.display()
                                );
                            }
                            Ok((id, node.module_path.clone(), p))
                        }
                        ExplicitModuleDetails::Clang { command_line, .. } => {
                            let cas_file_name = format!("{key}.pcm");
                            let cas_local = cas_dir_ref.join(&cas_file_name);
                            let cas_global = global_dir_ref.as_ref().map(|g| g.join(&cas_file_name));
                            let short_k = &key[..16.min(key.len())];
                            let mat_dst = req
                                .target_explicit_dir
                                .join(format!("{}-{short_k}.pcm", id.name()));

                            let key_lock = explicit_module_key_lock(&cas_file_name);
                            let _guard = key_lock.lock().unwrap();

                            if cas_hit_file(&cas_local) {
                                clone_or_copy_entry(&cas_local, &mat_dst)?;
                                ctx.counters
                                    .explicit_module_hits
                                    .fetch_add(1, Ordering::Relaxed);
                                return Ok((id, node.module_path.clone(), mat_dst));
                            }
                            if let Some(ref cg) = cas_global
                                && cg.is_file() {
                                    let _ = replicate_file_to_cas(cg, &cas_local);
                                    let src = if cas_hit_file(&cas_local) { &cas_local } else { cg };
                                    clone_or_copy_entry(src, &mat_dst)?;
                                    ctx.counters
                                        .explicit_module_hits
                                        .fetch_add(1, Ordering::Relaxed);
                                    ctx.counters
                                        .record_global_use("explicit-modules", &cas_file_name);
                                    return Ok((id, node.module_path.clone(), mat_dst));
                                }

                            let _permit = ctx.budget.map(|b| b.acquire_tier(1, 1));
                            let stage_tmp =
                                unique_cache_tmp_path(cas_dir_ref, &format!("pcm-{short_k}"), "pcm");
                            let compile_args = rewrite_clang_pcm_command_line(
                                node,
                                command_line,
                                &stage_tmp,
                                orig_snap,
                                mat_snap,
                            );
                            let cmd = direct_command_with_sandbox(
                                sf_bin,
                                &compile_args,
                                Some(req.compile_cwd),
                                ctx.tc,
                                ctx.sandbox,
                            );
                            let t_produce = std::time::Instant::now();
                            let res = finish_checked_output(
                                cmd,
                                sf_bin,
                                &format!("swift-frontend -emit-pcm ({})", id.name()),
                            );
                            if let Err(e) = res {
                                let _ = fs::remove_file(&stage_tmp);
                                return Err(e);
                            }
                            if !stage_tmp.is_file() {
                                bail!(
                                    "swift-frontend -emit-pcm produced no output for '{}'",
                                    id.name()
                                );
                            }
                            atomic_commit_file_to_cas(
                                &stage_tmp,
                                &cas_local,
                                PublishMeta::measured(t_produce.elapsed().as_millis() as u64, 1),
                            )?;
                            if sdk_only
                                && let Some(ref cg) = cas_global {
                                    let _ = replicate_file_to_cas(&cas_local, cg);
                                }
                            let _ = fs::remove_file(&stage_tmp);
                            clone_or_copy_entry(&cas_local, &mat_dst)?;
                            ctx.counters
                                .explicit_module_misses
                                .fetch_add(1, Ordering::Relaxed);
                            Ok((id, node.module_path.clone(), mat_dst))
                        }
                        ExplicitModuleDetails::Swift { command_line, .. } => {
                            let cas_file_name = format!("{key}.swiftmodule");
                            let cas_local = cas_dir_ref.join(&cas_file_name);
                            let cas_global = global_dir_ref.as_ref().map(|g| g.join(&cas_file_name));
                            let short_k = &key[..16.min(key.len())];
                            let mat_dst = req
                                .target_explicit_dir
                                .join(format!("{}-{short_k}.swiftmodule", id.name()));

                            let key_lock = explicit_module_key_lock(&cas_file_name);
                            let _guard = key_lock.lock().unwrap();

                            if cas_hit_file(&cas_local) {
                                clone_or_copy_entry(&cas_local, &mat_dst)?;
                                ctx.counters
                                    .explicit_module_hits
                                    .fetch_add(1, Ordering::Relaxed);
                                return Ok((id, node.module_path.clone(), mat_dst));
                            }
                            if let Some(ref cg) = cas_global
                                && cg.is_file() {
                                    let _ = replicate_file_to_cas(cg, &cas_local);
                                    let src = if cas_hit_file(&cas_local) { &cas_local } else { cg };
                                    clone_or_copy_entry(src, &mat_dst)?;
                                    ctx.counters
                                        .explicit_module_hits
                                        .fetch_add(1, Ordering::Relaxed);
                                    ctx.counters
                                        .record_global_use("explicit-modules", &cas_file_name);
                                    return Ok((id, node.module_path.clone(), mat_dst));
                                }

                            let _permit = ctx.budget.map(|b| b.acquire_tier(1, 1));
                            let stage_tmp = unique_cache_tmp_path(
                                cas_dir_ref,
                                &format!("smod-{short_k}"),
                                "swiftmodule",
                            );
                            let node_smap_entries =
                                collect_transitive_swift_map_for_node(&id, graph_ref, mat_snap);
                            let node_smap_path = if !node_smap_entries.is_empty() {
                                let p = req
                                    .target_explicit_dir
                                    .join(format!("{}-{short_k}.smap.json", id.name()));
                                fs::write(&p, serde_json::to_vec(&node_smap_entries)?)?;
                                Some(p)
                            } else {
                                None
                            };
                            let compile_args = rewrite_swift_interface_command_line(
                                command_line,
                                &stage_tmp,
                                node_smap_path.as_deref(),
                                orig_snap,
                                mat_snap,
                            );
                            let cmd = direct_command_with_sandbox(
                                sf_bin,
                                &compile_args,
                                Some(req.compile_cwd),
                                ctx.tc,
                                ctx.sandbox,
                            );
                            let t_produce = std::time::Instant::now();
                            let res = finish_checked_output(
                                cmd,
                                sf_bin,
                                &format!(
                                    "swift-frontend -compile-module-from-interface ({})",
                                    id.name()
                                ),
                            );
                            if let Some(ref smap_p) = node_smap_path {
                                let _ = fs::remove_file(smap_p);
                            }
                            if let Err(e) = res {
                                let _ = fs::remove_file(&stage_tmp);
                                return Err(e);
                            }
                            if !stage_tmp.is_file() {
                                bail!(
                                    "swift-frontend -compile-module-from-interface produced no output for '{}'",
                                    id.name()
                                );
                            }
                            atomic_commit_file_to_cas(
                                &stage_tmp,
                                &cas_local,
                                PublishMeta::measured(t_produce.elapsed().as_millis() as u64, 1),
                            )?;
                            if sdk_only
                                && let Some(ref cg) = cas_global {
                                    let _ = replicate_file_to_cas(&cas_local, cg);
                                }
                            let _ = fs::remove_file(&stage_tmp);
                            clone_or_copy_entry(&cas_local, &mat_dst)?;
                            ctx.counters
                                .explicit_module_misses
                                .fetch_add(1, Ordering::Relaxed);
                            Ok((id, node.module_path.clone(), mat_dst))
                        }
                    }
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err(anyhow!("explicit module compile worker panicked")))
                })
                .collect()
        });

        for item in results {
            let (id, orig_path, mat_path) = item?;
            if !orig_path.is_empty() {
                orig_to_mat.insert(orig_path, mat_path.clone());
            }
            mat_by_id.insert(id, mat_path);
        }
    }

    // Optional bridging header precompilation (when the target uses `-import-objc-header`).
    let bridging_pch_path = if let Some(ref bh) = graph.main_bridging_header {
        if bh.command_line.is_empty() {
            None
        } else {
            let pch_out = req.target_explicit_dir.join("bridging.pch");
            let mut pch_args = Vec::with_capacity(bh.command_line.len() + 4);
            let mut i = 0usize;
            let mut saw_o = false;
            while i < bh.command_line.len() {
                let a = &bh.command_line[i];
                if a == "-o" && i + 1 < bh.command_line.len() {
                    pch_args.push("-o".to_string());
                    pch_args.push(pch_out.display().to_string());
                    saw_o = true;
                    i += 2;
                    continue;
                }
                if let Some(rest) = a.strip_prefix("-fmodule-file=")
                    && let Some((mname, orig_p)) = rest.split_once('=')
                    && let Some(mat) = orig_to_mat
                        .get(orig_p)
                        .or_else(|| mat_by_id.get(&ExplicitModuleId::Clang(mname.to_string())))
                {
                    pch_args.push(format!("-fmodule-file={mname}={}", mat.display()));
                    i += 1;
                    continue;
                }
                pch_args.push(a.clone());
                i += 1;
            }
            if !saw_o {
                pch_args.push("-o".to_string());
                pch_args.push(pch_out.display().to_string());
            }
            let bridging_cache_dir = cas_explicit_dir.join("bridging-pch");
            let bh_path = resolve_bridging_header_path(&bh.path, req.compile_cwd);
            let outcome = compile_or_restore_bridging_pch(
                &BridgingPchRequest {
                    bridging_header_path: &bh_path,
                    pch_args: &pch_args,
                    pch_out: &pch_out,
                    compile_cwd: req.compile_cwd,
                    target_explicit_dir: req.target_explicit_dir,
                    bridging_cache_dir: &bridging_cache_dir,
                    tc_key: &tc_key,
                    normalizer: Some(&normalizer),
                },
                |args| {
                    let cmd = direct_command_with_sandbox(
                        sf_bin,
                        args,
                        Some(req.compile_cwd),
                        ctx.tc,
                        ctx.sandbox,
                    );
                    finish_checked_output(
                        cmd,
                        sf_bin,
                        &format!("swift-frontend -emit-pch bridging ({})", req.module_name),
                    )
                },
            )?;
            match outcome {
                BridgingPchOutcome::Hit(p) => {
                    ctx.counters
                        .explicit_module_hits
                        .fetch_add(1, Ordering::Relaxed);
                    Some(p)
                }
                BridgingPchOutcome::Miss(p) => {
                    ctx.counters
                        .explicit_module_misses
                        .fetch_add(1, Ordering::Relaxed);
                    Some(p)
                }
                BridgingPchOutcome::NoOutput => None,
            }
        }
    } else {
        None
    };

    // Emit explicit Swift module map JSON for the target.
    let smap_entries = build_explicit_swift_module_map_entries(&graph, &mat_by_id);
    let smap_path = req
        .target_explicit_dir
        .join("explicit-swift-module-map.json");
    fs::write(&smap_path, serde_json::to_vec_pretty(&smap_entries)?)?;

    // Assemble target frontend args: disable implicit Swift & Clang modules, pass explicit Swift
    // module map and every Clang PCM + modulemap explicitly.
    let mut frontend_args = vec![
        "-disable-implicit-swift-modules".to_string(),
        "-explicit-swift-module-map-file".to_string(),
        smap_path.display().to_string(),
        "-Xcc".to_string(),
        "-fno-implicit-modules".to_string(),
        "-Xcc".to_string(),
        "-fno-implicit-module-maps".to_string(),
    ];
    for extra in &graph.main_command_line {
        if extra == "-disable-cross-import-overlay-search" {
            frontend_args.push(extra.clone());
        }
    }
    let mut seen_modulemaps: BTreeSet<String> = BTreeSet::new();
    for id in &graph.topo_order {
        if let ExplicitModuleId::Clang(cname) = id {
            if let Some(mat_pcm) = mat_by_id.get(id) {
                frontend_args.push("-Xcc".to_string());
                frontend_args.push(format!("-fmodule-file={cname}={}", mat_pcm.display()));
            }
            if let ExplicitModuleDetails::Clang {
                module_map_path: Some(mm),
                ..
            } = &graph.nodes[id].details
                && seen_modulemaps.insert(mm.clone())
            {
                frontend_args.push("-Xcc".to_string());
                frontend_args.push(format!("-fmodule-map-file={mm}"));
            }
        }
    }

    Ok(PreparedExplicitModules {
        frontend_args,
        bridging_pch_path,
    })
}

/// Record a structured explicit-module fallback for `target_name` (the target's name, which the
/// build report shows, not its Swift module name) and mark `explicit_module_fallback = true`.
pub(super) fn record_explicit_module_fallback(
    target_name: &str,
    err: &anyhow::Error,
    counters: &CasCounters,
) {
    counters
        .explicit_module_fallback
        .store(true, Ordering::Relaxed);
    counters.record_fallback(
        target_name,
        crate::perf_audit::DirectFallbackCategory::ExplicitModules,
        format!(
            "explicit module planning failed, compiled with the implicit module cache: {err:#}"
        ),
    );
    if crate::direct_profile_enabled() {
        eprintln!(
            "[direct-explicit-modules] fallback target={} reason={:#}",
            target_name, err
        );
    }
}

struct BridgingPchRequest<'a> {
    bridging_header_path: &'a Path,
    pch_args: &'a [String],
    pch_out: &'a Path,
    compile_cwd: &'a Path,
    target_explicit_dir: &'a Path,
    bridging_cache_dir: &'a Path,
    tc_key: &'a ExplicitModuleToolchainKey,
    normalizer: Option<&'a ExplicitModulePathNormalizer>,
}

#[derive(Debug, PartialEq, Eq)]
enum BridgingPchOutcome {
    Hit(PathBuf),
    Miss(PathBuf),
    NoOutput,
}

fn resolve_bridging_header_path(raw: &str, compile_cwd: &Path) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() || raw.is_empty() {
        p.to_path_buf()
    } else {
        compile_cwd.join(p)
    }
}

/// Derive a content-addressed SHA-256 hex cache key for a precompiled bridging-header `.pch`.
///
/// Includes toolchain/SDK versions, bridging-header content SHA-256, and normalized `pch_args`
/// (excluding `-o <path>` and `-emit-dependencies-path <path>`, and rewriting
/// `-fmodule-file=<m>=<path>` to `-fmodule-file=<m>=<pcm_filename>` so exact materialized Clang
/// PCM identities are bound into the key while staying independent of ephemeral directories).
pub(super) fn compute_bridging_pch_cache_key(
    tc_key: &ExplicitModuleToolchainKey,
    pch_args: &[String],
    bridging_header_sha256: &str,
    normalizer: Option<&ExplicitModulePathNormalizer>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-bridging-pch-v1\0");
    hasher.update(tc_key.xcode_product_build.as_bytes());
    hasher.update(b"\0");
    hasher.update(tc_key.sdk_build_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(tc_key.swift_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(tc_key.clang_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(bridging_header_sha256.as_bytes());
    hasher.update(b"\0");

    let mut i = 0usize;
    while i < pch_args.len() {
        let a = pch_args[i].as_str();
        if a == "-o" || a == "-emit-dependencies-path" {
            i += 2;
            continue;
        }
        if a.starts_with("-emit-dependencies-path=") {
            i += 1;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-fmodule-file=")
            && let Some((mname, p)) = rest.split_once('=')
        {
            let pcm_filename = Path::new(p)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(p);
            let tok = format!("-fmodule-file={mname}={pcm_filename}");
            hasher.update(tok.as_bytes());
            hasher.update(b"\0");
            i += 1;
            continue;
        }
        let tok = if let Some(norm) = normalizer {
            norm.normalize_str(a)
        } else {
            a.to_string()
        };
        hasher.update(tok.as_bytes());
        hasher.update(b"\0");
        i += 1;
    }

    hex::encode(hasher.finalize())
}

fn sha256_file_hex(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn atomic_copy_file(src: &Path, dst: &Path, tmp_dir: &Path, tmp_prefix: &str) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir_all(tmp_dir)?;
    let tmp = unique_cache_tmp_path(tmp_dir, tmp_prefix, "tmp");
    if let Err(e) = fs::copy(src, &tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(e)
            .with_context(|| format!("copying {} to staging {}", src.display(), tmp.display()));
    }
    if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e)
            .with_context(|| format!("committing {} -> {}", tmp.display(), dst.display()));
    }
    Ok(())
}

fn atomic_write_bytes(dst: &Path, bytes: &[u8], tmp_dir: &Path, tmp_prefix: &str) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir_all(tmp_dir)?;
    let tmp = unique_cache_tmp_path(tmp_dir, tmp_prefix, "tmp");
    if let Err(e) = fs::write(&tmp, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing staging {}", tmp.display()));
    }
    if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e)
            .with_context(|| format!("committing {} -> {}", tmp.display(), dst.display()));
    }
    Ok(())
}

fn existing_emit_dependencies_path(args: &[String], compile_cwd: &Path) -> Option<PathBuf> {
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-emit-dependencies-path" {
            if let Some(val) = args.get(i + 1) {
                let p = Path::new(val);
                return Some(if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    compile_cwd.join(p)
                });
            }
        } else if let Some(val) = a.strip_prefix("-emit-dependencies-path=") {
            let p = Path::new(val);
            return Some(if p.is_absolute() {
                p.to_path_buf()
            } else {
                compile_cwd.join(p)
            });
        }
        i += 1;
    }
    None
}

fn verify_cached_bridging_pch_deps(deps_json_path: &Path) -> bool {
    let Ok(raw) = fs::read(deps_json_path) else {
        return false;
    };
    let Ok(deps) = serde_json::from_slice::<Vec<(String, String)>>(&raw) else {
        return false;
    };
    if deps.is_empty() {
        return false;
    }
    for (dep_path, expected_sha) in deps {
        let p = Path::new(&dep_path);
        let Ok(actual_sha) = sha256_file_hex(p) else {
            return false;
        };
        if actual_sha != expected_sha {
            return false;
        }
    }
    true
}

fn collect_bridging_pch_deps(
    depfile_path: &Path,
    bridging_header_path: &Path,
    compile_cwd: &Path,
    target_explicit_dir: &Path,
) -> Option<Vec<(String, String)>> {
    let raw_d = fs::read_to_string(depfile_path).ok()?;
    let mut dep_paths = parse_make_depfile(&raw_d);
    dep_paths.push(bridging_header_path.to_path_buf());

    let target_dir_canon = fs::canonicalize(target_explicit_dir).ok();
    let mut deps_map: BTreeMap<String, String> = BTreeMap::new();
    for raw_p in dep_paths {
        let abs_p = if raw_p.is_absolute() {
            raw_p
        } else {
            compile_cwd.join(raw_p)
        };
        let canon = fs::canonicalize(&abs_p).unwrap_or(abs_p);
        // Ephemeral materialized Clang `.pcm` files in `target_explicit_dir` are already bound
        // by their content-addressed filename inside `cache_key`.
        if canon.extension().and_then(|e| e.to_str()) == Some("pcm") {
            let in_target_dir = canon.starts_with(target_explicit_dir)
                || target_dir_canon
                    .as_ref()
                    .is_some_and(|tdc| canon.starts_with(tdc));
            if in_target_dir {
                continue;
            }
        }
        // Fail closed if any recorded prerequisite cannot be read as a regular file.
        if !canon.is_file() {
            return None;
        }
        let sha = sha256_file_hex(&canon).ok()?;
        deps_map.insert(canon.display().to_string(), sha);
    }
    let vec: Vec<(String, String)> = deps_map.into_iter().collect();
    (!vec.is_empty()).then_some(vec)
}

struct TempFileGuard(Option<PathBuf>);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Content-addressed bridging-header `.pch` lookup/compile/populate helper.
///
/// On cache HIT (both `<key>.pch` and `<key>.deps.json` exist and EVERY recorded header matches
/// its exact SHA-256), atomically copies the cached `.pch` to `req.pch_out` without invoking
/// `runner`. On MISS, runs `runner` with `-emit-dependencies-path <tmp_d>` (unless already
/// present), parses the emitted Make `.d` depfile, hashes every prerequisite + the bridging header
/// itself, and atomically writes `<key>.pch` and `<key>.deps.json`.
fn compile_or_restore_bridging_pch<F>(
    req: &BridgingPchRequest<'_>,
    mut runner: F,
) -> Result<BridgingPchOutcome>
where
    F: FnMut(&[String]) -> Result<()>,
{
    let Ok(bh_sha256) = sha256_file_hex(req.bridging_header_path) else {
        // Bridging header unreadable/missing: bypass cache so compiler reports exact diagnostic.
        runner(req.pch_args)?;
        return Ok(if req.pch_out.is_file() {
            BridgingPchOutcome::Miss(req.pch_out.to_path_buf())
        } else {
            BridgingPchOutcome::NoOutput
        });
    };

    let cache_key =
        compute_bridging_pch_cache_key(req.tc_key, req.pch_args, &bh_sha256, req.normalizer);
    let key_lock = explicit_module_key_lock(&format!("bridging-pch-{cache_key}"));
    let _guard = key_lock.lock().unwrap();

    let cached_pch = req.bridging_cache_dir.join(format!("{cache_key}.pch"));
    let cached_deps = req
        .bridging_cache_dir
        .join(format!("{cache_key}.deps.json"));
    let short_k = &cache_key[..16.min(cache_key.len())];

    if cached_pch.is_file()
        && cached_deps.is_file()
        && verify_cached_bridging_pch_deps(&cached_deps)
    {
        atomic_copy_file(
            &cached_pch,
            req.pch_out,
            req.target_explicit_dir,
            &format!("bridging-hit-{short_k}"),
        )?;
        return Ok(BridgingPchOutcome::Hit(req.pch_out.to_path_buf()));
    }

    fs::create_dir_all(req.target_explicit_dir)?;
    let (compile_args, depfile_path, _tmp_d_guard) =
        if let Some(existing_d) = existing_emit_dependencies_path(req.pch_args, req.compile_cwd) {
            (req.pch_args.to_vec(), existing_d, TempFileGuard(None))
        } else {
            let tmp_d = unique_cache_tmp_path(
                req.target_explicit_dir,
                &format!("bridging-deps-{short_k}"),
                "d",
            );
            let mut args = Vec::with_capacity(req.pch_args.len() + 2);
            args.extend_from_slice(req.pch_args);
            args.push("-emit-dependencies-path".to_string());
            args.push(tmp_d.display().to_string());
            (args, tmp_d.clone(), TempFileGuard(Some(tmp_d)))
        };

    runner(&compile_args)?;
    if !req.pch_out.is_file() {
        return Ok(BridgingPchOutcome::NoOutput);
    }

    if let Some(deps_vec) = collect_bridging_pch_deps(
        &depfile_path,
        req.bridging_header_path,
        req.compile_cwd,
        req.target_explicit_dir,
    ) {
        fs::create_dir_all(req.bridging_cache_dir)?;
        // Invalidate any stale companion deps before replacing `.pch` so a crash mid-write
        // can never pair old deps with a new `.pch` or vice versa.
        let _ = fs::remove_file(&cached_deps);
        atomic_copy_file(
            req.pch_out,
            &cached_pch,
            req.bridging_cache_dir,
            &format!("bridging-pch-{short_k}"),
        )?;
        let deps_bytes = serde_json::to_vec(&deps_vec)?;
        atomic_write_bytes(
            &cached_deps,
            &deps_bytes,
            req.bridging_cache_dir,
            &format!("bridging-deps-{short_k}"),
        )?;
    }

    Ok(BridgingPchOutcome::Miss(req.pch_out.to_path_buf()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_scan_json(work_prefix: &str, sdk_prefix: &str, mc_prefix: &str) -> String {
        serde_json::json!({
            "mainModuleName": "DemoApp",
            "modules": [
                { "swift": "DemoApp" },
                {
                    "modulePath": "DemoApp.swiftmodule",
                    "sourceFiles": [format!("{work_prefix}/Sources/Main.swift")],
                    "directDependencies": [
                        { "swift": "Foundation" },
                        { "swift": "Swift" },
                        { "swiftPrebuiltExternal": "CoreKit" },
                        { "clang": "CHelp" }
                    ],
                    "details": {
                        "swift": {
                            "commandLine": ["-disable-cross-import-overlay-search"],
                            "contextHash": "MAINHASH1",
                            "isFramework": false
                        }
                    }
                },
                { "swift": "Foundation" },
                {
                    "modulePath": format!("{mc_prefix}/Foundation-AAA.swiftmodule"),
                    "sourceFiles": [],
                    "directDependencies": [
                        { "swift": "Swift" },
                        { "clang": "DarwinC" }
                    ],
                    "details": {
                        "swift": {
                            "moduleInterfacePath": format!("{sdk_prefix}/System/Library/Frameworks/Foundation.framework/Modules/Foundation.swiftmodule/arm64e-apple-macos.swiftinterface"),
                            "commandLine": [
                                "-frontend", "-compile-module-from-interface",
                                "-target", "arm64-apple-macosx14.0",
                                "-sdk", sdk_prefix,
                                "-swift-module-file=Swift=".to_string() + &format!("{mc_prefix}/Swift-BBB.swiftmodule"),
                                "-Xcc", format!("-fmodule-file=DarwinC={mc_prefix}/DarwinC-CCC.pcm"),
                                "-o", format!("{mc_prefix}/Foundation-AAA.swiftmodule")
                            ],
                            "contextHash": "AAA",
                            "isFramework": true
                        }
                    }
                },
                { "swift": "Swift" },
                {
                    "modulePath": format!("{mc_prefix}/Swift-BBB.swiftmodule"),
                    "sourceFiles": [],
                    "directDependencies": [{ "clang": "SwiftShims" }],
                    "details": {
                        "swift": {
                            "moduleInterfacePath": format!("{sdk_prefix}/usr/lib/swift/Swift.swiftmodule/arm64e-apple-macos.swiftinterface"),
                            "commandLine": [
                                "-frontend", "-compile-module-from-interface",
                                "-sdk", sdk_prefix,
                                "-Xcc", format!("-fmodule-file=SwiftShims={mc_prefix}/SwiftShims-DDD.pcm"),
                                "-o", format!("{mc_prefix}/Swift-BBB.swiftmodule")
                            ],
                            "contextHash": "BBB",
                            "isFramework": false
                        }
                    }
                },
                { "swiftPrebuiltExternal": "CoreKit" },
                {
                    "modulePath": format!("{work_prefix}/build/CoreKit.swiftmodule"),
                    "sourceFiles": [],
                    "directDependencies": [{ "swift": "Swift" }],
                    "details": {
                        "swiftPrebuiltExternal": {
                            "compiledModulePath": format!("{work_prefix}/build/CoreKit.swiftmodule"),
                            "isFramework": false
                        }
                    }
                },
                { "clang": "DarwinC" },
                {
                    "modulePath": format!("{mc_prefix}/DarwinC-CCC.pcm"),
                    "sourceFiles": [format!("{sdk_prefix}/usr/include/darwin.h")],
                    "directDependencies": [],
                    "details": {
                        "clang": {
                            "moduleMapPath": format!("{sdk_prefix}/usr/include/module.modulemap"),
                            "contextHash": "CCC",
                            "commandLine": [
                                "-frontend", "-emit-pcm", "-module-name", "DarwinC",
                                "-o", format!("{mc_prefix}/DarwinC-CCC.pcm"),
                                "-sdk", sdk_prefix
                            ]
                        }
                    }
                },
                { "clang": "SwiftShims" },
                {
                    "modulePath": format!("{mc_prefix}/SwiftShims-DDD.pcm"),
                    "sourceFiles": [format!("{sdk_prefix}/usr/lib/swift/shims/module.modulemap")],
                    "directDependencies": [],
                    "details": {
                        "clang": {
                            "moduleMapPath": format!("{sdk_prefix}/usr/lib/swift/shims/module.modulemap"),
                            "contextHash": "DDD",
                            "commandLine": [
                                "-frontend", "-emit-pcm", "-module-name", "SwiftShims",
                                "-o", format!("{mc_prefix}/SwiftShims-DDD.pcm"),
                                "-sdk", sdk_prefix
                            ]
                        }
                    }
                },
                { "clang": "CHelp" },
                {
                    "modulePath": format!("{mc_prefix}/CHelp-EEE.pcm"),
                    "sourceFiles": [
                        format!("{work_prefix}/cm/module.modulemap"),
                        format!("{work_prefix}/cm/chelp.h")
                    ],
                    "directDependencies": [{ "clang": "DarwinC" }],
                    "details": {
                        "clang": {
                            "moduleMapPath": format!("{work_prefix}/cm/module.modulemap"),
                            "contextHash": "EEE",
                            "commandLine": [
                                "-frontend", "-emit-pcm", "-module-name", "CHelp",
                                "-o", format!("{mc_prefix}/CHelp-EEE.pcm"),
                                "-Xcc", format!("-fmodule-file=DarwinC={mc_prefix}/DarwinC-CCC.pcm"),
                                "-Xcc", format!("-fmodule-map-file={work_prefix}/cm/module.modulemap")
                            ]
                        }
                    }
                }
            ]
        })
        .to_string()
    }

    #[test]
    fn parses_scan_dependencies_graph_and_topologically_orders_nodes() {
        let json = sample_scan_json("/tmp/wt1", "/Xcode/MacOSX.sdk", "/tmp/scan-mc1");
        let graph = parse_scan_dependencies_json(&json).expect("valid graph must parse");
        assert_eq!(graph.main_module_name, "DemoApp");
        assert_eq!(
            graph.main_command_line,
            vec!["-disable-cross-import-overlay-search".to_string()]
        );
        assert_eq!(graph.topo_order.len(), 6);
        assert!(
            !graph
                .topo_order
                .contains(&ExplicitModuleId::Swift("DemoApp".into())),
            "main module must be excluded from dependency topo_order"
        );
        let pos = |id: ExplicitModuleId| {
            graph
                .topo_order
                .iter()
                .position(|x| x == &id)
                .unwrap_or_else(|| panic!("missing {id:?}"))
        };
        assert!(
            pos(ExplicitModuleId::Clang("SwiftShims".into()))
                < pos(ExplicitModuleId::Swift("Swift".into()))
        );
        assert!(
            pos(ExplicitModuleId::Clang("DarwinC".into()))
                < pos(ExplicitModuleId::Swift("Foundation".into()))
        );
        assert!(
            pos(ExplicitModuleId::Swift("Swift".into()))
                < pos(ExplicitModuleId::Swift("Foundation".into()))
        );
        assert!(
            pos(ExplicitModuleId::Swift("Swift".into()))
                < pos(ExplicitModuleId::SwiftPrebuiltExternal("CoreKit".into()))
        );
        assert!(
            pos(ExplicitModuleId::Clang("DarwinC".into()))
                < pos(ExplicitModuleId::Clang("CHelp".into()))
        );
    }

    #[test]
    fn detects_cycle_in_dependency_graph() {
        let cyclic = serde_json::json!({
            "mainModuleName": "App",
            "modules": [
                { "swift": "App" },
                {
                    "modulePath": "App.swiftmodule",
                    "directDependencies": [{ "swift": "ModA" }],
                    "details": { "swift": { "commandLine": [], "contextHash": "0", "isFramework": false } }
                },
                { "swift": "ModA" },
                {
                    "modulePath": "/mc/ModA.swiftmodule",
                    "directDependencies": [{ "swift": "ModB" }],
                    "details": { "swift": { "commandLine": [], "contextHash": "A", "isFramework": false } }
                },
                { "swift": "ModB" },
                {
                    "modulePath": "/mc/ModB.swiftmodule",
                    "directDependencies": [{ "swift": "ModA" }],
                    "details": { "swift": { "commandLine": [], "contextHash": "B", "isFramework": false } }
                }
            ]
        })
        .to_string();
        let err = parse_scan_dependencies_json(&cyclic)
            .expect_err("cyclic graph must fail cleanly")
            .to_string();
        assert!(err.contains("cycle detected"), "unexpected error: {err}");
    }

    #[test]
    fn cas_keys_are_stable_across_worktrees_and_invalidate_on_header_or_sdk_change() {
        let td = tempfile::tempdir().unwrap();
        let wt1 = td.path().join("worktree-alpha");
        let wt2 = td.path().join("worktree-beta");
        let mc1 = td.path().join("mc-1");
        let mc2 = td.path().join("mc-2");
        let cas = td.path().join("cas");
        for w in [&wt1, &wt2] {
            fs::create_dir_all(w.join("cm")).unwrap();
            fs::create_dir_all(w.join("build")).unwrap();
            fs::write(
                w.join("cm/module.modulemap"),
                "module CHelp { header \"chelp.h\" }\n",
            )
            .unwrap();
            fs::write(w.join("cm/chelp.h"), "int c_magic(void);\n").unwrap();
            fs::write(w.join("build/CoreKit.swiftmodule"), b"COREKIT_BIN_V1").unwrap();
        }
        let sdk = Path::new("/Xcode/MacOSX.sdk");
        let tc_usr = Path::new("/Xcode/Toolchains/XcodeDefault.xctoolchain/usr");
        let dev = Path::new("/Xcode");
        let tc_key = ExplicitModuleToolchainKey {
            xcode_product_build: "17A100".into(),
            sdk_build_version: "26A100".into(),
            swift_version: "Apple Swift version 6.4".into(),
            clang_version: "Apple clang version 21.0".into(),
        };

        let g1 = parse_scan_dependencies_json(&sample_scan_json(
            &wt1.display().to_string(),
            &sdk.display().to_string(),
            &mc1.display().to_string(),
        ))
        .unwrap();
        let n1 = ExplicitModulePathNormalizer::new(sdk, tc_usr, dev, &wt1, None, &cas, None, &mc1);
        let k1 = compute_explicit_module_cas_keys(&g1, &tc_key, &n1, None).unwrap();

        let g2 = parse_scan_dependencies_json(&sample_scan_json(
            &wt2.display().to_string(),
            &sdk.display().to_string(),
            &mc2.display().to_string(),
        ))
        .unwrap();
        let n2 = ExplicitModulePathNormalizer::new(sdk, tc_usr, dev, &wt2, None, &cas, None, &mc2);
        let k2 = compute_explicit_module_cas_keys(&g2, &tc_key, &n2, None).unwrap();

        assert_eq!(
            k1.keys, k2.keys,
            "all explicit module CAS keys must match identically across different worktrees and scan module cache dirs"
        );
        assert_eq!(
            k1.is_sdk_only
                .get(&ExplicitModuleId::Swift("Foundation".into())),
            Some(&true)
        );
        assert_eq!(
            k1.is_sdk_only.get(&ExplicitModuleId::Clang("CHelp".into())),
            Some(&false)
        );

        // Editing a local C header in wt2 MUST invalidate CHelp's key while preserving SDK keys.
        fs::write(wt2.join("cm/chelp.h"), "int c_magic(int x);\n").unwrap();
        let k2_edited = compute_explicit_module_cas_keys(&g2, &tc_key, &n2, None).unwrap();
        assert_ne!(
            k2_edited.keys[&ExplicitModuleId::Clang("CHelp".into())],
            k1.keys[&ExplicitModuleId::Clang("CHelp".into())],
            "editing local header must invalidate Clang PCM CAS key"
        );
        assert_eq!(
            k2_edited.keys[&ExplicitModuleId::Swift("Foundation".into())],
            k1.keys[&ExplicitModuleId::Swift("Foundation".into())],
            "editing unrelated local header must not invalidate SDK Foundation key"
        );

        // Bumping SDK build version MUST invalidate SDK module keys.
        let mut tc_key_new = tc_key.clone();
        tc_key_new.sdk_build_version = "26B200".into();
        let k1_new_sdk = compute_explicit_module_cas_keys(&g1, &tc_key_new, &n1, None).unwrap();
        assert_ne!(
            k1_new_sdk.keys[&ExplicitModuleId::Swift("Foundation".into())],
            k1.keys[&ExplicitModuleId::Swift("Foundation".into())],
            "SDK build version change must invalidate SDK explicit module keys"
        );
    }

    #[test]
    fn generates_explicit_swift_module_map_and_driver_wrapped_args() {
        let json = sample_scan_json("/tmp/wt1", "/Xcode/MacOSX.sdk", "/tmp/mc1");
        let graph = parse_scan_dependencies_json(&json).unwrap();
        let mut mat = BTreeMap::new();
        mat.insert(
            ExplicitModuleId::Swift("Swift".into()),
            PathBuf::from("/cas/Swift-111.swiftmodule"),
        );
        mat.insert(
            ExplicitModuleId::Swift("Foundation".into()),
            PathBuf::from("/cas/Foundation-222.swiftmodule"),
        );
        mat.insert(
            ExplicitModuleId::SwiftPrebuiltExternal("CoreKit".into()),
            PathBuf::from("/tmp/wt1/build/CoreKit.swiftmodule"),
        );
        mat.insert(
            ExplicitModuleId::Clang("DarwinC".into()),
            PathBuf::from("/cas/DarwinC-333.pcm"),
        );

        let entries = build_explicit_swift_module_map_entries(&graph, &mat);
        assert_eq!(
            entries.len(),
            3,
            "only Swift and swiftPrebuiltExternal belong in Swift map"
        );
        let fdn = entries
            .iter()
            .find(|e| e.module_name == "Foundation")
            .unwrap();
        assert!(fdn.is_framework);
        assert_eq!(fdn.module_path, "/cas/Foundation-222.swiftmodule");

        let fe_args = vec![
            "-disable-implicit-swift-modules".to_string(),
            "-explicit-swift-module-map-file".to_string(),
            "/work/map.json".to_string(),
            "-Xcc".to_string(),
            "-fno-implicit-modules".to_string(),
        ];
        let drv = frontend_explicit_args_to_driver_args(&fe_args);
        assert_eq!(
            drv,
            vec![
                "-Xfrontend",
                "-disable-implicit-swift-modules",
                "-Xfrontend",
                "-explicit-swift-module-map-file",
                "-Xfrontend",
                "/work/map.json",
                "-Xcc",
                "-fno-implicit-modules",
            ]
        );
    }

    #[test]
    fn swift_overlay_dependencies_affect_cas_keys_sdk_only_and_transitive_swift_map() {
        let td = tempfile::tempdir().unwrap();
        let wt = td.path().join("wt");
        let mc = td.path().join("mc");
        let cas = td.path().join("cas");
        fs::create_dir_all(wt.join("overlay")).unwrap();
        let ov_iface = wt.join("overlay/_OverlayMod.swiftinterface");
        fs::write(&ov_iface, "public func overlayV1() -> Int\n").unwrap();

        let sdk = Path::new("/Xcode/MacOSX.sdk");
        let tc_usr = Path::new("/Xcode/Toolchains/XcodeDefault.xctoolchain/usr");
        let dev = Path::new("/Xcode");
        let scan = serde_json::json!({
            "mainModuleName": "App",
            "modules": [
                { "swift": "App" },
                {
                    "modulePath": "App.swiftmodule",
                    "directDependencies": [{ "swift": "HostMod" }],
                    "details": { "swift": { "commandLine": [], "contextHash": "0", "isFramework": false } }
                },
                { "swift": "HostMod" },
                {
                    "modulePath": format!("{}/HostMod.swiftmodule", mc.display()),
                    "sourceFiles": [format!("{}/HostMod.swiftinterface", sdk.display())],
                    "directDependencies": [],
                    "details": {
                        "swift": {
                            "moduleInterfacePath": format!("{}/HostMod.swiftinterface", sdk.display()),
                            "commandLine": ["-frontend", "-compile-module-from-interface"],
                            "contextHash": "H",
                            "isFramework": true,
                            "swiftOverlayDependencies": [{ "swift": "_OverlayMod" }]
                        }
                    }
                },
                { "swift": "_OverlayMod" },
                {
                    "modulePath": format!("{}/_OverlayMod.swiftmodule", mc.display()),
                    "sourceFiles": [ov_iface.display().to_string()],
                    "directDependencies": [],
                    "details": {
                        "swift": {
                            "moduleInterfacePath": ov_iface.display().to_string(),
                            "commandLine": ["-frontend", "-compile-module-from-interface"],
                            "contextHash": "O",
                            "isFramework": false
                        }
                    }
                }
            ]
        })
        .to_string();

        let graph = parse_scan_dependencies_json(&scan).unwrap();
        let norm = ExplicitModulePathNormalizer::new(sdk, tc_usr, dev, &wt, None, &cas, None, &mc);
        let tc_key = ExplicitModuleToolchainKey {
            xcode_product_build: "17A100".into(),
            sdk_build_version: "26A100".into(),
            swift_version: "6.4".into(),
            clang_version: "21.0".into(),
        };
        let k1 = compute_explicit_module_cas_keys(&graph, &tc_key, &norm, None).unwrap();
        assert_eq!(
            k1.is_sdk_only.get(&ExplicitModuleId::Swift("HostMod".into())),
            Some(&false),
            "HostMod depending on user overlay via swiftOverlayDependencies must NOT be marked is_sdk_only"
        );

        // Editing the overlay interface MUST change HostMod's CAS key!
        fs::write(&ov_iface, "public func overlayV2() -> Int\n").unwrap();
        let k2 = compute_explicit_module_cas_keys(&graph, &tc_key, &norm, None).unwrap();
        assert_ne!(
            k1.keys[&ExplicitModuleId::Swift("HostMod".into())],
            k2.keys[&ExplicitModuleId::Swift("HostMod".into())],
            "overlay change MUST invalidate dependent Swift node CAS key"
        );

        // Transitive Swift module map for HostMod MUST include `_OverlayMod`!
        let mut mat = BTreeMap::new();
        mat.insert(
            ExplicitModuleId::Swift("HostMod".into()),
            PathBuf::from("/cas/HostMod.swiftmodule"),
        );
        mat.insert(
            ExplicitModuleId::Swift("_OverlayMod".into()),
            PathBuf::from("/cas/_OverlayMod.swiftmodule"),
        );
        let map_entries = collect_transitive_swift_map_for_node(
            &ExplicitModuleId::Swift("HostMod".into()),
            &graph,
            &mat,
        );
        assert!(
            map_entries.iter().any(|e| e.module_name == "_OverlayMod"),
            "collect_transitive_swift_map_for_node must include swiftOverlayDependencies: {map_entries:?}"
        );
    }

    #[test]
    fn normalizer_enforces_path_boundaries_longest_first_and_repo_root() {
        let sdk = Path::new("/Xcode/MacOSX.sdk");
        let tc_usr = Path::new("/Xcode/Toolchains/XcodeDefault.xctoolchain/usr");
        let dev = Path::new("/Xcode");
        let repo = Path::new("/work/monorepo");
        let src = Path::new("/work/monorepo/app");
        let work_inside_src = Path::new("/work/monorepo/app/build");
        let cas = Path::new("/cache/cas");
        let mc = Path::new("/tmp/scan-mc");

        let norm = ExplicitModulePathNormalizer::new_with_repo_root(
            sdk,
            tc_usr,
            dev,
            src,
            Some(repo),
            Some(work_inside_src),
            cas,
            None,
            mc,
        );

        // Sibling prefix `/work/monorepo/app-kit` MUST NOT be mangled to `@src-kit`!
        assert_eq!(
            norm.normalize_str("-I/work/monorepo/app-kit/include"),
            "-I@repo/app-kit/include"
        );
        assert_eq!(
            norm.normalize_str("/work/monorepo/app-kit/Foo.swift"),
            "@repo/app-kit/Foo.swift"
        );
        // Unrelated sibling outside repo `/work/monorepo-other/Bar.h` stays untouched!
        assert_eq!(
            norm.normalize_str("-I/work/monorepo-other/Bar.h"),
            "-I/work/monorepo-other/Bar.h"
        );
        // Nested work_root inside source_root MUST match longest prefix `@work` before `@src`!
        assert_eq!(
            norm.normalize_str("-fmodule-map-file=/work/monorepo/app/build/out/module.modulemap"),
            "-fmodule-map-file=@work/out/module.modulemap"
        );
        // Exact source_root path and subpath match `@src`!
        assert_eq!(
            norm.normalize_str("-I/work/monorepo/app/Sources"),
            "-I@src/Sources"
        );
        // Sibling local SPM package under repo_root normalizes to `@repo/...`!
        assert_eq!(
            norm.normalize_str("/work/monorepo/SharedKit/Sources/Api.swift"),
            "@repo/SharedKit/Sources/Api.swift"
        );
    }

    #[test]
    fn bridging_pch_cache_hits_invalidates_on_transitive_header_and_pcm_filename_change() {
        use std::sync::atomic::AtomicUsize;

        let td = tempfile::tempdir().unwrap();
        let src_dir = td.path().join("src");
        let target_dir = td.path().join("explicit-target");
        let cache_dir = td.path().join("explicit-cache").join("bridging-pch");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&target_dir).unwrap();

        let sub_hdr = src_dir.join("SubTypes.h");
        let bridging_hdr = src_dir.join("App-Bridging-Header.h");
        fs::write(&sub_hdr, "typedef int my_val_t;\n").unwrap();
        fs::write(&bridging_hdr, "#import \"SubTypes.h\"\n").unwrap();

        let tc_key = ExplicitModuleToolchainKey {
            xcode_product_build: "17A100".into(),
            sdk_build_version: "26A100".into(),
            swift_version: "Apple Swift version 6.4".into(),
            clang_version: "Apple clang version 21.0".into(),
        };
        let pch_out = target_dir.join("bridging.pch");
        let make_pch_args = |pcm_name: &str| {
            vec![
                "-frontend".to_string(),
                "-emit-pch".to_string(),
                "-target".to_string(),
                "arm64-apple-ios18.0-simulator".to_string(),
                "-Xcc".to_string(),
                format!("-fmodule-file=Darwin={}/{pcm_name}", target_dir.display()),
                bridging_hdr.display().to_string(),
                "-o".to_string(),
                pch_out.display().to_string(),
            ]
        };

        let invocations = AtomicUsize::new(0);
        let run_mock_emit_pch = |args: &[String]| -> Result<()> {
            let n = invocations.fetch_add(1, Ordering::SeqCst) + 1;
            let mut out_path: Option<PathBuf> = None;
            let mut dep_path: Option<PathBuf> = None;
            let mut i = 0usize;
            while i < args.len() {
                if args[i] == "-o" {
                    out_path = args.get(i + 1).map(PathBuf::from);
                    i += 2;
                    continue;
                }
                if args[i] == "-emit-dependencies-path" {
                    dep_path = args.get(i + 1).map(PathBuf::from);
                    i += 2;
                    continue;
                }
                i += 1;
            }
            let out_p = out_path.expect("missing -o in mock emit-pch args");
            let dep_p = dep_path.expect("missing -emit-dependencies-path in mock emit-pch args");
            fs::write(&out_p, format!("PCH-BYTES-BUILD-{n}")).unwrap();
            let dep_text = format!(
                "{}: \\\n  {} \\\n  {}\n",
                out_p.display(),
                bridging_hdr.display(),
                sub_hdr.display()
            );
            fs::write(&dep_p, dep_text).unwrap();
            Ok(())
        };

        let pcm_v1_args = make_pch_args("Darwin-1111111111111111.pcm");
        let req_v1 = BridgingPchRequest {
            bridging_header_path: &bridging_hdr,
            pch_args: &pcm_v1_args,
            pch_out: &pch_out,
            compile_cwd: &src_dir,
            target_explicit_dir: &target_dir,
            bridging_cache_dir: &cache_dir,
            tc_key: &tc_key,
            normalizer: None,
        };

        // 1. Cold build -> MISS, compiles and populates `<key>.pch` + `<key>.deps.json`.
        let r1 = compile_or_restore_bridging_pch(&req_v1, &run_mock_emit_pch).unwrap();
        assert_eq!(r1, BridgingPchOutcome::Miss(pch_out.clone()));
        assert_eq!(invocations.load(Ordering::SeqCst), 1);
        assert_eq!(fs::read_to_string(&pch_out).unwrap(), "PCH-BYTES-BUILD-1");

        // Temp `.d` file must have been cleaned up.
        let leftover_d: Vec<_> = fs::read_dir(&target_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("d"))
            .collect();
        assert!(leftover_d.is_empty(), "temp .d file must be cleaned up");

        // 2. Second build with unchanged bridging header & transitive header -> HIT (skips compiler!).
        let _ = fs::remove_file(&pch_out);
        let r2 = compile_or_restore_bridging_pch(&req_v1, &run_mock_emit_pch).unwrap();
        assert_eq!(r2, BridgingPchOutcome::Hit(pch_out.clone()));
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            1,
            "unchanged bridging & transitive headers must hit cache without recompiling"
        );
        assert_eq!(fs::read_to_string(&pch_out).unwrap(), "PCH-BYTES-BUILD-1");

        // Mutating output `bridging.pch` MUST NOT mutate the cached `.pch` (copy, not hardlink).
        fs::write(&pch_out, "MUTATED-LOCAL-COPY").unwrap();
        let r2b = compile_or_restore_bridging_pch(&req_v1, &run_mock_emit_pch).unwrap();
        assert_eq!(r2b, BridgingPchOutcome::Hit(pch_out.clone()));
        assert_eq!(fs::read_to_string(&pch_out).unwrap(), "PCH-BYTES-BUILD-1");

        // 3. Editing a transitively `#import`ed header MUST invalidate cached `.pch` & recompile!
        fs::write(&sub_hdr, "typedef long my_val_t;\n").unwrap();
        let r3 = compile_or_restore_bridging_pch(&req_v1, &run_mock_emit_pch).unwrap();
        assert_eq!(r3, BridgingPchOutcome::Miss(pch_out.clone()));
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            2,
            "editing transitive header must invalidate bridging PCH cache"
        );
        assert_eq!(fs::read_to_string(&pch_out).unwrap(), "PCH-BYTES-BUILD-2");

        // Next build after transitive header edit hits the newly updated cache entry!
        let r3b = compile_or_restore_bridging_pch(&req_v1, &run_mock_emit_pch).unwrap();
        assert_eq!(r3b, BridgingPchOutcome::Hit(pch_out.clone()));
        assert_eq!(invocations.load(Ordering::SeqCst), 2);
        assert_eq!(fs::read_to_string(&pch_out).unwrap(), "PCH-BYTES-BUILD-2");

        // 4. Changing a materialized Clang PCM filename in `-fmodule-file=` MUST change the cache
        //    key and trigger re-compilation!
        let pcm_v2_args = make_pch_args("Darwin-2222222222222222.pcm");
        let bh_sha = sha256_file_hex(&bridging_hdr).unwrap();
        let k1 = compute_bridging_pch_cache_key(&tc_key, &pcm_v1_args, &bh_sha, None);
        let k2 = compute_bridging_pch_cache_key(&tc_key, &pcm_v2_args, &bh_sha, None);
        assert_ne!(
            k1, k2,
            "changing materialized PCM filename in -fmodule-file= must change cache key"
        );

        let req_v2 = BridgingPchRequest {
            pch_args: &pcm_v2_args,
            ..req_v1
        };
        let r4 = compile_or_restore_bridging_pch(&req_v2, &run_mock_emit_pch).unwrap();
        assert_eq!(r4, BridgingPchOutcome::Miss(pch_out.clone()));
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            3,
            "PCM filename change must miss cache and trigger recompilation"
        );
        assert_eq!(fs::read_to_string(&pch_out).unwrap(), "PCH-BYTES-BUILD-3");
    }
}
