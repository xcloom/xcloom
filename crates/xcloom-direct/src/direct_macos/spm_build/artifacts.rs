//! SwiftPM build artifact types, CAS metadata verification, transitive interface collection, and header fingerprinting.

use super::{
    fs, BTreeMap, BTreeSet, CompiledHostMacroPlugin, DirectHotTargetEntry, FullSpmGraph, Mutex,
    Path, PathBuf, PbxSwiftPackageProductDep, ResolvedSpmTarget, ResolvedXcFrameworkSlice, Sha256,
    SourceLanguage, SpmTargetType, StatHashCache,
};
use crate::spm_graph::{pbx_spm_dep_pkg_hint, DynamicSpmUnitKey};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::Digest;

#[derive(Debug, Clone, Default)]
pub(in crate::direct_macos) struct SpmTargetProfile {
    pub(in crate::direct_macos) name: String,
    pub(in crate::direct_macos) start_ms: u64,
    pub(in crate::direct_macos) wait_iface_ms: u64,
    pub(in crate::direct_macos) plugin_ms: u64,
    pub(in crate::direct_macos) res_ms: u64,
    pub(in crate::direct_macos) c_ms: u64,
    pub(in crate::direct_macos) emit_wait_ms: u64,
    pub(in crate::direct_macos) emit_ms: u64,
    pub(in crate::direct_macos) codegen_wait_ms: u64,
    pub(in crate::direct_macos) codegen_ms: u64,
    pub(in crate::direct_macos) ar_ms: u64,
    pub(in crate::direct_macos) cas_ms: u64,
    pub(in crate::direct_macos) end_ms: u64,
    pub(in crate::direct_macos) swift_files: usize,
    pub(in crate::direct_macos) c_files: usize,
    pub(in crate::direct_macos) is_leaf: bool,
    pub(in crate::direct_macos) mode: &'static str,
    pub(in crate::direct_macos) slots: usize,
}

#[derive(Debug, Clone, Default)]
pub(in crate::direct_macos) struct BuiltDirectSpmTarget {
    pub(in crate::direct_macos) key: String,
    pub(in crate::direct_macos) module_name: String,
    pub(in crate::direct_macos) archive_path: Option<PathBuf>,
    pub(in crate::direct_macos) archive_digest: Option<[u8; 32]>,
    pub(in crate::direct_macos) swiftmodule_dir: Option<PathBuf>,
    pub(in crate::direct_macos) swiftmodule_digest: Option<[u8; 32]>,
    pub(in crate::direct_macos) abi_pruned: bool,
    pub(in crate::direct_macos) recompiled_this_build: bool,
    pub(in crate::direct_macos) public_headers_dir: Option<PathBuf>,
    pub(in crate::direct_macos) modulemap_path: Option<PathBuf>,
    pub(in crate::direct_macos) resource_bundle: Option<PathBuf>,
    pub(in crate::direct_macos) resource_bundle_digest: String,
    pub(in crate::direct_macos) macro_plugins: Vec<CompiledHostMacroPlugin>,
    pub(in crate::direct_macos) xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(in crate::direct_macos) linker_frameworks: Vec<String>,
    pub(in crate::direct_macos) linker_libraries: Vec<String>,
    pub(in crate::direct_macos) has_cxx: bool,
    pub(in crate::direct_macos) has_objc: bool,
    pub(in crate::direct_macos) hot_entry: Option<DirectHotTargetEntry>,
    /// When linked via an explicit `.library(name: ..., type: .dynamic, ...)` SwiftPM product,
    /// points to `<work_root>/PackageFrameworks/<ProductName>.framework`.
    pub(in crate::direct_macos) dynamic_framework_bundle: Option<PathBuf>,
    pub(in crate::direct_macos) dynamic_framework_product_name: Option<String>,
    pub(in crate::direct_macos) dynamic_framework_digest: Option<[u8; 32]>,
    /// `true` when this dynamic SwiftPM framework is reachable ONLY transitively behind another
    /// dynamic SwiftPM framework (not a direct product dependency of this consumer or of a static
    /// SwiftPM target reached outside any dynamic framework). Still embedded in `Frameworks/` and
    /// kept on `-F`, but not passed as `-framework <Name>` to the linker (matching Xcode 27.2).
    pub(in crate::direct_macos) dynamic_framework_transitive_only: bool,
    /// `true` when this framework was automatically promoted from an `.automatic` product or
    /// internal library module to resolve a same-process diamond (never embedded into `.appex`).
    pub(in crate::direct_macos) dynamic_framework_is_promoted: bool,
    /// For promoted internal library modules (`DynamicSpmUnitKey::Module`), parent directory
    /// containing `<ModuleName>.framework/Modules/<ModuleName>.swiftmodule/<triple>.swiftmodule`
    /// so Swift consumers discover it via `-F` and emit `LC_LINKER_OPTION: -framework <ModuleName>`
    /// identically to Xcode 27.2.
    pub(in crate::direct_macos) compile_framework_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub(in crate::direct_macos) struct PrecompiledPbxTarget {
    pub(in crate::direct_macos) object_files: Vec<PathBuf>,
    pub(in crate::direct_macos) const_values_files: Vec<PathBuf>,
    pub(in crate::direct_macos) swift_source_files: Vec<PathBuf>,
    pub(in crate::direct_macos) swift_compile_cwd: Option<PathBuf>,
    pub(in crate::direct_macos) swiftmodule_dir: Option<PathBuf>,
    pub(in crate::direct_macos) swiftmodule_abi_digest: Option<[u8; 32]>,
    pub(in crate::direct_macos) swiftmodule_abi_pruned: bool,
    pub(in crate::direct_macos) swift_recompiled_this_build: bool,
    pub(in crate::direct_macos) generated_hdr_dir: Option<PathBuf>,
    pub(in crate::direct_macos) compile_framework_dir: Option<PathBuf>,
    pub(in crate::direct_macos) modulemap_path: Option<PathBuf>,
    pub(in crate::direct_macos) swift_base_flags: Option<Vec<String>>,
    pub(in crate::direct_macos) swift_inc_dir: Option<PathBuf>,
    pub(in crate::direct_macos) swift_dep_search_args: Vec<String>,
    pub(in crate::direct_macos) swift_header_and_bridge_args: Vec<String>,
    pub(in crate::direct_macos) extra_generated_swift: Vec<PathBuf>,
    pub(in crate::direct_macos) compile_ms: u64,
    pub(in crate::direct_macos) assets_ms: u64,
    /// Clang module-cache buckets that appeared while the app target compiled (`None` for other
    /// targets). Sibling targets compiling at the same time can add to it.
    pub(in crate::direct_macos) module_cache_buckets_built: Option<usize>,
}

/// A linked dynamic SwiftPM library product or promoted automatic product/module
/// (`PackageFrameworks/<FrameworkName>.framework`), stored on
/// [`CompiledSpmGraphOut::dynamic_frameworks`] rather than mutating member
/// [`BuiltDirectSpmTarget`]s globally so static/test consumers of the same target remain static.
#[derive(Debug, Clone)]
pub(in crate::direct_macos) struct BuiltDynamicSpmFramework {
    pub(in crate::direct_macos) product_name: String,
    pub(in crate::direct_macos) framework_name: String,
    pub(in crate::direct_macos) is_promoted: bool,
    pub(in crate::direct_macos) bundle_dir: PathBuf,
    pub(in crate::direct_macos) digest: [u8; 32],
    pub(in crate::direct_macos) member_keys: Vec<String>,
    /// Non-member SwiftPM targets statically linked inside this dynamic `.framework` binary
    /// (e.g. a same-package target dep `Feature -> "Core"`), used to detect conflicting consumers
    /// that link both this framework and an active dynamic product owning one of these targets.
    pub(in crate::direct_macos) included_static_keys: Vec<String>,
    pub(in crate::direct_macos) dep_dynamic_units: Vec<DynamicSpmUnitKey>,
}

#[derive(Default)]
pub(in crate::direct_macos) struct CompiledSpmGraphOut {
    pub(in crate::direct_macos) graph: FullSpmGraph,
    pub(in crate::direct_macos) built_targets: BTreeMap<String, BuiltDirectSpmTarget>,
    pub(in crate::direct_macos) dynamic_frameworks:
        BTreeMap<DynamicSpmUnitKey, BuiltDynamicSpmFramework>,
    pub(in crate::direct_macos) precompiled_pbx: BTreeMap<String, PrecompiledPbxTarget>,
    pub(in crate::direct_macos) trace_spans: Vec<xcloom_core::trace::BuildTraceSpan>,
    /// Microsecond wall-clock intervals relative to Phase-2 origin for non-overlapping
    /// attribution across `spm_ms`, `scripts_ms`, `assets_ms`, and `compile_ms`.
    pub(in crate::direct_macos) phase2_intervals: Vec<super::super::phase_timing::WallInterval>,
}

fn target_all_product_deps<'a>(
    graph: &'a FullSpmGraph,
    tk: &str,
) -> impl Iterator<Item = &'a (String, String)> {
    graph
        .target_product_deps
        .get(tk)
        .into_iter()
        .flatten()
        .chain(
            graph
                .target_dynamic_product_deps
                .get(tk)
                .into_iter()
                .flatten(),
        )
}

pub(in crate::direct_macos) fn resolve_direct_spm_artifacts(
    requested: &[PbxSwiftPackageProductDep],
    compiled: &CompiledSpmGraphOut,
) -> Result<Vec<BuiltDirectSpmTarget>> {
    struct ResolvedRoot {
        product_name: String,
        dyn_unit: Option<DynamicSpmUnitKey>,
        target_keys: Vec<String>,
    }
    let mut resolved_roots: Vec<ResolvedRoot> = Vec::new();
    for req in requested {
        let pkg_hint = pbx_spm_dep_pkg_hint(req);
        if let Some(prod) = compiled
            .graph
            .resolve_product(&req.product_name, pkg_hint.as_deref())
        {
            let uid = DynamicSpmUnitKey::Product(
                prod.package_identity.to_ascii_lowercase(),
                prod.name.clone(),
            );
            let dyn_unit = compiled
                .dynamic_frameworks
                .contains_key(&uid)
                .then_some(uid);
            resolved_roots.push(ResolvedRoot {
                product_name: prod.name.clone(),
                dyn_unit,
                target_keys: prod.target_keys.clone(),
            });
        } else if let Some(tkeys) = compiled
            .graph
            .resolve_product_targets(&req.product_name, pkg_hint.as_deref())
        {
            resolved_roots.push(ResolvedRoot {
                product_name: req.product_name.clone(),
                dyn_unit: None,
                target_keys: tkeys.to_vec(),
            });
        }
    }

    // Pass 1 (order-independent): discover the complete transitive dynamic unit closure for this
    // consumer (explicit `type: .dynamic` products, promoted `.automatic` products, and promoted
    // internal library modules), attaching every member before Pass 2.
    let mut active_dyn_units: BTreeSet<DynamicSpmUnitKey> = BTreeSet::new();
    let mut dyn_queue: Vec<DynamicSpmUnitKey> = Vec::new();
    let mut attached_dyn_fw: BTreeMap<String, BuiltDynamicSpmFramework> = BTreeMap::new();
    let mut attached_dyn_unit: BTreeMap<String, DynamicSpmUnitKey> = BTreeMap::new();
    let mut scan_seen: BTreeSet<String> = BTreeSet::new();
    let mut scan_stack: Vec<String> = Vec::new();

    for root in &resolved_roots {
        if let Some(uid) = &root.dyn_unit
            && active_dyn_units.insert(uid.clone())
        {
            dyn_queue.push(uid.clone());
        }
        scan_stack.extend(root.target_keys.iter().cloned());
    }
    while !dyn_queue.is_empty() || !scan_stack.is_empty() {
        while let Some(uid) = dyn_queue.pop() {
            if let Some(fw) = compiled.dynamic_frameworks.get(&uid) {
                for mk in &fw.member_keys {
                    attached_dyn_fw
                        .entry(mk.clone())
                        .or_insert_with(|| fw.clone());
                    attached_dyn_unit
                        .entry(mk.clone())
                        .or_insert_with(|| uid.clone());
                    scan_stack.push(mk.clone());
                }
                for dep_uid in &fw.dep_dynamic_units {
                    if compiled.dynamic_frameworks.contains_key(dep_uid)
                        && active_dyn_units.insert(dep_uid.clone())
                    {
                        dyn_queue.push(dep_uid.clone());
                    }
                }
            }
        }
        while let Some(tk) = scan_stack.pop() {
            if !scan_seen.insert(tk.clone()) {
                continue;
            }
            let mod_uid = DynamicSpmUnitKey::Module(tk.clone());
            if compiled.dynamic_frameworks.contains_key(&mod_uid)
                && active_dyn_units.insert(mod_uid.clone())
            {
                dyn_queue.push(mod_uid);
            }
            for (dp_pkg, dp_name) in target_all_product_deps(&compiled.graph, &tk) {
                let dp_uid =
                    DynamicSpmUnitKey::Product(dp_pkg.to_ascii_lowercase(), dp_name.clone());
                if compiled.dynamic_frameworks.contains_key(&dp_uid)
                    && active_dyn_units.insert(dp_uid.clone())
                {
                    dyn_queue.push(dp_uid);
                }
            }
            if let Some(spec) = compiled.graph.targets.get(&tk) {
                scan_stack.extend(spec.dependency_keys.iter().cloned());
            }
        }
    }

    // Fail closed (matching real Xcode 27.2) when the same consumer both statically includes a
    // target `T` (either inside a dynamic product's same-package static closure or via a
    // non-dynamic root) AND links an active dynamic product owning `T` (excluding promoted
    // internal modules, which are intentional dynamic boundaries).
    for uid in &active_dyn_units {
        if let Some(fw) = compiled.dynamic_frameworks.get(uid) {
            for sk in &fw.included_static_keys {
                if let Some(owner_uid) = attached_dyn_unit.get(sk)
                    && owner_uid != uid
                    && let Some(owner_fw) = attached_dyn_fw.get(sk)
                {
                    return Err(anyhow::Error::new(
                        crate::unsupported::DirectUnsupportedError::plain(format!(
                            "SwiftPM target '{}' is statically included in dynamic product '{}' and also linked dynamically via product '{}' in the same consumer",
                            sk, fw.product_name, owner_fw.product_name
                        )),
                    ));
                }
            }
        }
    }
    for root in &resolved_roots {
        if root.dyn_unit.is_some() {
            continue;
        }
        let mut seen_static: BTreeSet<&str> = BTreeSet::new();
        let mut static_stack: Vec<&str> = root.target_keys.iter().map(String::as_str).collect();
        while let Some(tk) = static_stack.pop() {
            if !seen_static.insert(tk) {
                continue;
            }
            if let Some(owner_uid) = attached_dyn_unit.get(tk) {
                if matches!(owner_uid, DynamicSpmUnitKey::Module(_)) {
                    continue;
                }
                if let Some(owner_fw) = attached_dyn_fw.get(tk) {
                    return Err(anyhow::Error::new(
                        crate::unsupported::DirectUnsupportedError::plain(format!(
                            "SwiftPM target '{}' is linked statically via '{}' and also linked dynamically via product '{}' in the same consumer",
                            tk, root.product_name, owner_fw.product_name
                        )),
                    ));
                }
            }
            let mut dyn_dep_members: BTreeSet<&str> = BTreeSet::new();
            for (dp_pkg, dp_name) in target_all_product_deps(&compiled.graph, tk) {
                let dp_uid =
                    DynamicSpmUnitKey::Product(dp_pkg.to_ascii_lowercase(), dp_name.clone());
                if let Some(dfw) = compiled.dynamic_frameworks.get(&dp_uid) {
                    dyn_dep_members.extend(dfw.member_keys.iter().map(String::as_str));
                }
            }
            if let Some(spec) = compiled.graph.targets.get(tk) {
                for dk in &spec.dependency_keys {
                    if !dyn_dep_members.contains(dk.as_str()) {
                        static_stack.push(dk.as_str());
                    }
                }
            }
        }
    }

    // Pass 2 (order-independent): emit targets post-order and mark static targets reachable
    // without crossing any dynamic framework member discovered in Pass 1.
    struct VisitState<'a> {
        compiled: &'a CompiledSpmGraphOut,
        attached_dyn_fw: &'a BTreeMap<String, BuiltDynamicSpmFramework>,
        visited: BTreeSet<String>,
        reached_outside_dynamic: BTreeSet<String>,
        order: Vec<String>,
    }

    fn visit(key: &str, behind_dynamic: bool, st: &mut VisitState<'_>) {
        let is_dyn_member = st.attached_dyn_fw.contains_key(key);
        let newly_outside =
            !behind_dynamic && !is_dyn_member && st.reached_outside_dynamic.insert(key.to_string());
        let child_behind_dynamic = behind_dynamic || is_dyn_member;
        let first_visit = st.visited.insert(key.to_string());
        if !first_visit && !newly_outside {
            return;
        }
        if let Some(fw) = st.attached_dyn_fw.get(key) {
            for dep_uid in &fw.dep_dynamic_units {
                if let Some(dep_fw) = st.compiled.dynamic_frameworks.get(dep_uid) {
                    for mk in &dep_fw.member_keys {
                        visit(mk, true, st);
                    }
                }
            }
        }
        if let Some(spec) = st.compiled.graph.targets.get(key) {
            for dk in &spec.dependency_keys {
                visit(dk, child_behind_dynamic, st);
            }
        }
        if first_visit && st.compiled.built_targets.contains_key(key) {
            st.order.push(key.to_string());
        }
    }

    let mut st = VisitState {
        compiled,
        attached_dyn_fw: &attached_dyn_fw,
        visited: BTreeSet::new(),
        reached_outside_dynamic: BTreeSet::new(),
        order: Vec::new(),
    };
    for root in &resolved_roots {
        for tk in &root.target_keys {
            visit(tk, false, &mut st);
        }
    }
    for uid in &active_dyn_units {
        if let Some(fw) = compiled.dynamic_frameworks.get(uid) {
            for mk in &fw.member_keys {
                visit(mk, true, &mut st);
            }
        }
    }
    let mut direct_link_dyn_units: BTreeSet<DynamicSpmUnitKey> = BTreeSet::new();
    for root in &resolved_roots {
        if let Some(uid) = &root.dyn_unit {
            direct_link_dyn_units.insert(uid.clone());
        }
        for tk in &root.target_keys {
            let mod_uid = DynamicSpmUnitKey::Module(tk.clone());
            if compiled.dynamic_frameworks.contains_key(&mod_uid) {
                direct_link_dyn_units.insert(mod_uid);
            }
        }
    }
    for tk in &st.reached_outside_dynamic {
        for (dp_pkg, dp_name) in target_all_product_deps(&compiled.graph, tk) {
            let dp_uid = DynamicSpmUnitKey::Product(dp_pkg.to_ascii_lowercase(), dp_name.clone());
            if compiled.dynamic_frameworks.contains_key(&dp_uid) {
                direct_link_dyn_units.insert(dp_uid);
            }
        }
        if let Some(spec) = compiled.graph.targets.get(tk) {
            for dk in &spec.dependency_keys {
                let mod_uid = DynamicSpmUnitKey::Module(dk.clone());
                if compiled.dynamic_frameworks.contains_key(&mod_uid) {
                    direct_link_dyn_units.insert(mod_uid);
                }
            }
        }
    }
    Ok(st
        .order
        .into_iter()
        .filter_map(|k| {
            let mut art = compiled.built_targets.get(&k)?.clone();
            if let Some(fw) = attached_dyn_fw.get(&k) {
                art.dynamic_framework_bundle = Some(fw.bundle_dir.clone());
                art.dynamic_framework_product_name = Some(fw.product_name.clone());
                art.dynamic_framework_digest = Some(fw.digest);
                art.dynamic_framework_transitive_only = attached_dyn_unit
                    .get(&k)
                    .is_some_and(|uid| !direct_link_dyn_units.contains(uid));
                art.dynamic_framework_is_promoted = fw.is_promoted;
                art.archive_path = None;
                art.archive_digest = None;
                // Static XCFrameworks inside a dynamic SPM product are already linked into the
                // dynamic framework binary; do not re-link them into the host consumer.
                art.xcframeworks.retain(|x| !x.linkage.is_static());
            } else if !st.reached_outside_dynamic.contains(&k) {
                // Static/automatic SwiftPM targets reached ONLY behind a dynamic SwiftPM product
                // boundary are already force-loaded into that dynamic `.framework`: clear their
                // archive and static XCFrameworks while keeping headers/swiftmodules/resources
                // and dynamic XCFrameworks.
                art.archive_path = None;
                art.archive_digest = None;
                art.xcframeworks.retain(|x| !x.linkage.is_static());
            }
            Some(art)
        })
        .collect())
}

/// Resolve SwiftPM artifacts reachable ONLY through compile-only implicit sibling edges
/// (`FullSpmGraph::implicit_compile_deps`) from `requested`, excluding every target already in
/// the declared link closure ([`resolve_direct_spm_artifacts`]).
///
/// Callers may expose only compile-time search paths (`.swiftmodule`, headers, modulemaps,
/// macros, framework search dirs) from these entries; never link their archives, force-load
/// them, propagate their linker flags, or embed their resource bundles/XCFrameworks.
pub(in crate::direct_macos) fn resolve_direct_spm_compile_only_artifacts(
    requested: &[PbxSwiftPackageProductDep],
    compiled: &CompiledSpmGraphOut,
) -> Vec<BuiltDirectSpmTarget> {
    if compiled.graph.implicit_compile_deps.is_empty() {
        return Vec::new();
    }
    let mut declared_visited = BTreeSet::new();
    fn visit_declared(key: &str, compiled: &CompiledSpmGraphOut, visited: &mut BTreeSet<String>) {
        if !visited.insert(key.to_string()) {
            return;
        }
        if let Some(spec) = compiled.graph.targets.get(key) {
            for dk in &spec.dependency_keys {
                visit_declared(dk, compiled, visited);
            }
        }
    }
    let mut compile_visited = BTreeSet::new();
    let mut compile_order = Vec::new();
    fn visit_compile(
        key: &str,
        compiled: &CompiledSpmGraphOut,
        visited: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) {
        if !visited.insert(key.to_string()) {
            return;
        }
        if let Some(spec) = compiled.graph.targets.get(key)
            && spec.target_type != SpmTargetType::Macro
        {
            for dk in compiled.graph.compile_dep_keys(key) {
                visit_compile(dk, compiled, visited, order);
            }
        }
        if compiled.built_targets.contains_key(key) {
            order.push(key.to_string());
        }
    }
    for req in requested {
        let pkg_hint = pbx_spm_dep_pkg_hint(req);
        if let Some(tkeys) = compiled
            .graph
            .resolve_product_targets(&req.product_name, pkg_hint.as_deref())
        {
            for tk in tkeys {
                visit_declared(tk, compiled, &mut declared_visited);
                visit_compile(tk, compiled, &mut compile_visited, &mut compile_order);
            }
        }
    }
    compile_order
        .into_iter()
        .filter(|k| !declared_visited.contains(k))
        .filter_map(|k| compiled.built_targets.get(&k).cloned())
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::direct_macos) struct CachedSpmTargetMeta {
    pub(in crate::direct_macos) key: String,
    pub(in crate::direct_macos) module_name: String,
    pub(in crate::direct_macos) has_archive: bool,
    pub(in crate::direct_macos) has_swiftmodule: bool,
    pub(in crate::direct_macos) modulemap_rel: Option<String>,
    #[serde(default)]
    pub(in crate::direct_macos) synthesized_modulemap: bool,
    pub(in crate::direct_macos) resource_bundle_name: Option<String>,
    pub(in crate::direct_macos) has_cxx: bool,
    #[serde(default)]
    pub(in crate::direct_macos) has_objc: bool,
    #[serde(default)]
    pub(in crate::direct_macos) archive_digest: Option<[u8; 32]>,
    #[serde(default)]
    pub(in crate::direct_macos) swiftmodule_digest: Option<[u8; 32]>,
    #[serde(default)]
    pub(in crate::direct_macos) abi_pruned: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::direct_macos) diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
}

/// Interface-only dependency metadata published as soon as a C target's `module.modulemap` is
/// synthesized OR a Swift target's `-emit-module` finishes — unblocking downstream Swift targets
/// immediately without waiting for upstream object codegen or archiving.
#[derive(Debug, Clone, Default)]
pub(in crate::direct_macos) struct SpmInterfaceInfo {
    pub(in crate::direct_macos) module_name: String,
    pub(in crate::direct_macos) swiftmodule_dir: Option<PathBuf>,
    pub(in crate::direct_macos) swiftmodule_digest: Option<[u8; 32]>,
    pub(in crate::direct_macos) abi_pruned: bool,
    pub(in crate::direct_macos) recompiled_this_build: bool,
    pub(in crate::direct_macos) public_headers_dir: Option<PathBuf>,
    pub(in crate::direct_macos) modulemap_path: Option<PathBuf>,
    pub(in crate::direct_macos) macro_plugins: Vec<CompiledHostMacroPlugin>,
    pub(in crate::direct_macos) xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(in crate::direct_macos) linker_frameworks: Vec<String>,
    pub(in crate::direct_macos) linker_libraries: Vec<String>,
    pub(in crate::direct_macos) has_cxx: bool,
    pub(in crate::direct_macos) compile_framework_dir: Option<PathBuf>,
}

pub(in crate::direct_macos) struct SpmDepInterfaces {
    /// All transitive compile-time interfaces (declared + implicit sibling edges).
    pub(in crate::direct_macos) compile: Vec<SpmInterfaceInfo>,
    /// Strictly declared transitive interfaces (`spec.dependency_keys` only) used for
    /// link-propagating metadata (`xcframeworks`, `linker_frameworks`, `linker_libraries`,
    /// `has_cxx`, `macro_plugins` published onto `BuiltDirectSpmTarget` / `SpmInterfaceInfo`).
    pub(in crate::direct_macos) declared: Vec<SpmInterfaceInfo>,
}

pub(in crate::direct_macos) fn collect_transitive_spm_interfaces(
    spec: &ResolvedSpmTarget,
    graph: &FullSpmGraph,
    ifaces: &BTreeMap<String, SpmInterfaceInfo>,
) -> SpmDepInterfaces {
    let mut decl_visited = BTreeSet::new();
    let mut declared = Vec::new();
    fn dfs_declared(
        key: &str,
        graph: &FullSpmGraph,
        ifaces: &BTreeMap<String, SpmInterfaceInfo>,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<SpmInterfaceInfo>,
    ) {
        if !visited.insert(key.to_string()) {
            return;
        }
        if let Some(s) = graph.targets.get(key)
            && s.target_type != SpmTargetType::Macro
        {
            for dk in &s.dependency_keys {
                dfs_declared(dk, graph, ifaces, visited, out);
            }
        }
        if let Some(info) = ifaces.get(key) {
            out.push(info.clone());
        }
    }
    for dk in &spec.dependency_keys {
        dfs_declared(dk, graph, ifaces, &mut decl_visited, &mut declared);
    }

    let mut comp_visited = BTreeSet::new();
    let mut compile = Vec::new();
    fn dfs_compile(
        key: &str,
        graph: &FullSpmGraph,
        ifaces: &BTreeMap<String, SpmInterfaceInfo>,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<SpmInterfaceInfo>,
    ) {
        if !visited.insert(key.to_string()) {
            return;
        }
        if let Some(s) = graph.targets.get(key)
            && s.target_type != SpmTargetType::Macro
        {
            for dk in graph.compile_dep_keys(key) {
                dfs_compile(dk, graph, ifaces, visited, out);
            }
        }
        if let Some(info) = ifaces.get(key) {
            out.push(info.clone());
        }
    }
    for dk in graph.compile_dep_keys(&spec.key) {
        dfs_compile(dk, graph, ifaces, &mut comp_visited, &mut compile);
    }
    SpmDepInterfaces { compile, declared }
}

fn strip_root_rel(path: &Path, root: &Path) -> Option<String> {
    if let Ok(rel) = path.strip_prefix(root) {
        return Some(rel.display().to_string());
    }
    if let (Ok(cp), Ok(cr)) = (fs::canonicalize(path), fs::canonicalize(root))
        && let Ok(rel) = cp.strip_prefix(&cr)
    {
        return Some(rel.display().to_string());
    }
    None
}

pub(in crate::direct_macos) fn normalize_header_dir_label(
    dir: &Path,
    primary_root: &Path,
    secondary_root: Option<&Path>,
) -> String {
    if let Some(rel) = strip_root_rel(dir, primary_root) {
        return rel;
    }
    if let Some(sec) = secondary_root
        && let Some(rel) = strip_root_rel(dir, sec)
    {
        return format!("@repo/{rel}");
    }
    let dir_str = dir.display().to_string();
    for (marker, prefix) in [
        ("/direct-build/", "@direct-build/"),
        ("/SourcePackages/checkouts/", "@spm-checkouts/"),
        ("/SourcePackages/artifacts/", "@spm-artifacts/"),
    ] {
        if let Some(pos) = dir_str.find(marker) {
            return format!("{prefix}{}", &dir_str[pos + marker.len()..]);
        }
    }
    dir_str
}

/// Memoized header directory fingerprinter backed by [`StatHashCache`], normalizing own-package,
/// sibling-repo, `direct-build/`, and `SourcePackages/` paths so keys stay identical across
/// worktrees.
pub(in crate::direct_macos) fn fingerprint_header_dirs_memoized_with_repo_root(
    dirs: &[PathBuf],
    primary_root: &Path,
    secondary_root: Option<&Path>,
    cache: &Mutex<BTreeMap<PathBuf, [u8; 32]>>,
    stat_cache: &StatHashCache,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut sorted: Vec<(String, &PathBuf)> = dirs
        .iter()
        .map(|d| {
            (
                normalize_header_dir_label(d, primary_root, secondary_root),
                d,
            )
        })
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    sorted.dedup_by(|a, b| a.0 == b.0);
    for (rel, d) in sorted {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let dir_digest = {
            let guard = cache.lock().unwrap();
            guard.get(d).copied()
        };
        let dhash = match dir_digest {
            Some(v) => v,
            None => {
                let computed = stat_cache.hash_dir_headers(d);
                cache.lock().unwrap().insert(d.clone(), computed);
                computed
            }
        };
        hasher.update(dhash);
    }
    hasher.finalize().into()
}

/// Memoized header directory fingerprinter backed by [`StatHashCache`].
pub(in crate::direct_macos) fn fingerprint_header_dirs_memoized(
    dirs: &[PathBuf],
    package_root: &Path,
    cache: &Mutex<BTreeMap<PathBuf, [u8; 32]>>,
    stat_cache: &StatHashCache,
) -> [u8; 32] {
    fingerprint_header_dirs_memoized_with_repo_root(dirs, package_root, None, cache, stat_cache)
}

pub(in crate::direct_macos) fn verify_spm_out_dir(dir: &Path, meta: &CachedSpmTargetMeta) -> bool {
    if meta.has_archive && !dir.join(format!("lib{}.a", meta.module_name)).is_file() {
        return false;
    }
    if meta.has_swiftmodule
        && !dir
            .join("swiftmod")
            .join(format!("{}.swiftmodule", meta.module_name))
            .is_file()
    {
        return false;
    }
    if !meta.synthesized_modulemap
        && let Some(ref rel) = meta.modulemap_rel
    {
        if !dir.join(rel).is_file() {
            return false;
        }
        if rel == "objc/module.modulemap"
            && !dir
                .join("objc")
                .join(format!("{}-Swift.h", meta.module_name))
                .is_file()
        {
            return false;
        }
    }
    if let Some(ref bname) = meta.resource_bundle_name
        && !dir.join(bname).is_dir()
    {
        return false;
    }
    true
}

pub(in crate::direct_macos) struct SpmArtifactExtras {
    pub(in crate::direct_macos) macro_plugins: Vec<CompiledHostMacroPlugin>,
    pub(in crate::direct_macos) xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(in crate::direct_macos) linker_frameworks: Vec<String>,
    pub(in crate::direct_macos) linker_libraries: Vec<String>,
    pub(in crate::direct_macos) hot_entry: Option<DirectHotTargetEntry>,
}

pub(in crate::direct_macos) fn spm_artifact_from_dir(
    out_dir: &Path,
    cache_dir: &Path,
    meta: &CachedSpmTargetMeta,
    spec: &ResolvedSpmTarget,
    extras: SpmArtifactExtras,
) -> Result<BuiltDirectSpmTarget> {
    let SpmArtifactExtras {
        macro_plugins,
        xcframeworks,
        linker_frameworks,
        linker_libraries,
        hot_entry,
    } = extras;
    let modulemap_path = if meta.synthesized_modulemap
        || meta.modulemap_rel.as_deref() == Some("module.modulemap")
    {
        if let Some(ref pub_hdr) = spec.public_headers_dir {
            let (mm, _) = crate::spm_macros::ensure_or_synthesize_c_modulemap_cached(
                &meta.module_name,
                pub_hdr,
                cache_dir,
            )?;
            Some(mm)
        } else {
            spec.system_modulemap_path.clone()
        }
    } else {
        meta.modulemap_rel
            .as_ref()
            .map(|r| out_dir.join(r))
            .or_else(|| {
                spec.public_headers_dir
                    .as_ref()
                    .map(|ph| ph.join("module.modulemap"))
                    .filter(|p| p.is_file())
            })
            .or_else(|| spec.system_modulemap_path.clone())
    };
    let has_objc = meta.has_objc
        || spec
            .sources
            .iter()
            .any(|s| matches!(s.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp))
        || !spec.core_data_models.is_empty();
    Ok(BuiltDirectSpmTarget {
        key: spec.key.clone(),
        module_name: meta.module_name.clone(),
        archive_path: meta
            .has_archive
            .then(|| out_dir.join(format!("lib{}.a", meta.module_name))),
        archive_digest: meta.archive_digest,
        swiftmodule_dir: meta.has_swiftmodule.then(|| out_dir.join("swiftmod")),
        swiftmodule_digest: meta.swiftmodule_digest,
        abi_pruned: meta.abi_pruned,
        recompiled_this_build: false,
        public_headers_dir: spec.public_headers_dir.clone(),
        modulemap_path,
        resource_bundle: meta.resource_bundle_name.as_ref().map(|b| out_dir.join(b)),
        resource_bundle_digest: meta.key.clone(),
        macro_plugins,
        xcframeworks,
        linker_frameworks,
        linker_libraries,
        has_cxx: meta.has_cxx,
        has_objc,
        hot_entry,
        dynamic_framework_bundle: None,
        dynamic_framework_product_name: None,
        dynamic_framework_digest: None,
        dynamic_framework_transitive_only: false,
        dynamic_framework_is_promoted: false,
        compile_framework_dir: None,
    })
}
