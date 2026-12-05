use super::*;
use crate::pbxproj_build::{
    compute_object_cache_toolchain_digest, parse_spm_package_manifest_confined, split_shell_words,
    validate_compiler_flags, PbxResourceItem, PbxSourceFile, PbxSwiftPackageProductDep,
    ResolvedPbxTarget, SourceLanguage,
};
use crate::spm_graph::{
    load_full_spm_graph, normalize_spm_identity, FullSpmGraph, ResolvedSpmTarget, SpmTargetType,
    StatHashCache,
};
use crate::spm_macros::{check_custom_macros_allowed, CompiledHostMacroPlugin, SpmMacroTargetSpec};
use crate::unsupported::is_supported_product_type;
use crate::xcframework::{resolve_xcframework_slice, ResolvedXcFrameworkSlice};
use anyhow::{bail, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;
use xcloom_core::config::ApplePlatform;

use crate::direct_profile_enabled;

#[derive(Debug, Clone)]
pub(super) struct SpmTargetProfile {
    pub(super) name: String,
    pub(super) start_ms: u64,
    pub(super) wait_iface_ms: u64,
    pub(super) plugin_ms: u64,
    pub(super) res_ms: u64,
    pub(super) c_ms: u64,
    pub(super) emit_wait_ms: u64,
    pub(super) emit_ms: u64,
    pub(super) codegen_wait_ms: u64,
    pub(super) codegen_ms: u64,
    pub(super) ar_ms: u64,
    pub(super) cas_ms: u64,
    pub(super) end_ms: u64,
    pub(super) swift_files: usize,
    pub(super) c_files: usize,
    pub(super) is_leaf: bool,
    pub(super) mode: &'static str,
    pub(super) slots: usize,
}

#[derive(Debug, Clone)]
pub(super) struct BuiltDirectSpmTarget {
    #[allow(dead_code)]
    pub(super) key: String,
    pub(super) module_name: String,
    pub(super) archive_path: Option<PathBuf>,
    pub(super) archive_digest: Option<[u8; 32]>,
    pub(super) swiftmodule_dir: Option<PathBuf>,
    pub(super) swiftmodule_digest: Option<[u8; 32]>,
    pub(super) abi_pruned: bool,
    pub(super) recompiled_this_build: bool,
    pub(super) public_headers_dir: Option<PathBuf>,
    pub(super) modulemap_path: Option<PathBuf>,
    pub(super) resource_bundle: Option<PathBuf>,
    pub(super) resource_bundle_digest: String,
    pub(super) macro_plugins: Vec<CompiledHostMacroPlugin>,
    pub(super) xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(super) linker_frameworks: Vec<String>,
    pub(super) linker_libraries: Vec<String>,
    pub(super) has_cxx: bool,
    pub(super) has_objc: bool,
    pub(super) hot_entry: Option<DirectHotTargetEntry>,
}

#[derive(Debug, Clone)]
pub(super) struct PrecompiledPbxTarget {
    pub(super) object_files: Vec<PathBuf>,
    pub(super) const_values_files: Vec<PathBuf>,
    pub(super) swift_source_files: Vec<PathBuf>,
    pub(super) swift_compile_cwd: Option<PathBuf>,
    pub(super) swiftmodule_dir: Option<PathBuf>,
    pub(super) swiftmodule_abi_digest: Option<[u8; 32]>,
    pub(super) swiftmodule_abi_pruned: bool,
    pub(super) swift_recompiled_this_build: bool,
    pub(super) generated_hdr_dir: Option<PathBuf>,
    pub(super) compile_framework_dir: Option<PathBuf>,
    pub(super) modulemap_path: Option<PathBuf>,
    pub(super) swift_base_flags: Option<Vec<String>>,
    pub(super) swift_inc_dir: Option<PathBuf>,
    pub(super) swift_dep_search_args: Vec<String>,
    pub(super) swift_header_and_bridge_args: Vec<String>,
    pub(super) extra_generated_swift: Vec<PathBuf>,
    pub(super) compile_ms: u64,
    pub(super) assets_ms: u64,
    /// Clang module-cache buckets that appeared while the app target compiled (`None` for other
    /// targets). Sibling targets compiling at the same time can add to it.
    pub(super) module_cache_buckets_built: Option<usize>,
}

#[derive(Default)]
pub(super) struct CompiledSpmGraphOut {
    pub(super) graph: FullSpmGraph,
    pub(super) built_targets: BTreeMap<String, BuiltDirectSpmTarget>,
    pub(super) precompiled_pbx: BTreeMap<String, PrecompiledPbxTarget>,
    pub(super) trace_spans: Vec<xcloom_core::trace::BuildTraceSpan>,
    /// Wall-clock duration (ms) of actual SwiftPM target & host-macro work inside Phase 2,
    /// excluding overlapped Xcode (`precompiled_pbx`) target compilation.
    pub(super) spm_only_ms: u64,
}

fn spm_platform_min_floor(platform: ApplePlatform) -> &'static str {
    match platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator | ApplePlatform::TvOs => "12.0",
        ApplePlatform::MacOs => "10.13",
        ApplePlatform::WatchOs => "4.0",
        ApplePlatform::VisionOs => "1.0",
    }
}

fn parse_os_version_tuple(v: &str) -> (u32, u32) {
    let mut it = v.trim().split('.');
    let maj = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let min = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    (maj, min)
}

/// Resolve a SwiftPM target's effective deployment target:
/// - If the package declares `platforms:` for `platform`, clamp up to the toolchain platform floor
///   (so legacy `.iOS(.v9)` compiles on arm64 simulator while `.iOS(.v13)` is preserved instead of
///   raising to an iOS 18+ app's `IPHONEOS_DEPLOYMENT_TARGET`).
/// - If an external package omits `platforms:` (e.g. `swift-log`, `swift-protobuf`), use SwiftPM's
///   platform floor (`12.0` for iOS) so downstream `.iOS(.v13)` / `.iOS(.v15)` packages can import
///   its `.swiftmodule` without a deployment-target mismatch error.
/// - Local packages without `platforms:` inherit `fallback_min_os`.
pub(super) fn resolve_spm_target_min_os(
    spec: &ResolvedSpmTarget,
    fallback_min_os: &str,
    platform: ApplePlatform,
    is_external_pkg: bool,
) -> String {
    let floor = spm_platform_min_floor(platform);
    let Some(raw) = spec
        .deployment_target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return if is_external_pkg {
            floor.to_string()
        } else {
            fallback_min_os.to_string()
        };
    };
    if parse_os_version_tuple(raw) < parse_os_version_tuple(floor) {
        floor.to_string()
    } else {
        raw.to_string()
    }
}

fn compute_effective_spm_min_os_map(
    needed: &BTreeSet<String>,
    graph: &FullSpmGraph,
    canon_source_root: &Path,
    fallback_min_os: &str,
    platform: ApplePlatform,
) -> BTreeMap<String, String> {
    struct MinOsCtx<'a> {
        needed: &'a BTreeSet<String>,
        graph: &'a FullSpmGraph,
        canon_source_root: &'a Path,
        fallback_min_os: &'a str,
        platform: ApplePlatform,
    }
    fn visit(
        tk: &str,
        ctx: &MinOsCtx<'_>,
        memo: &mut BTreeMap<String, String>,
        visiting: &mut BTreeSet<String>,
    ) -> String {
        if let Some(v) = memo.get(tk) {
            return v.clone();
        }
        let Some(spec) = ctx.graph.targets.get(tk) else {
            return ctx.fallback_min_os.to_string();
        };
        let is_ext = !spec.package_root.starts_with(ctx.canon_source_root);
        let mut best = resolve_spm_target_min_os(spec, ctx.fallback_min_os, ctx.platform, is_ext);
        if visiting.insert(tk.to_string()) {
            for dk in &spec.dependency_keys {
                if ctx.needed.contains(dk) {
                    let dep_ver = visit(dk, ctx, memo, visiting);
                    if parse_os_version_tuple(&dep_ver) > parse_os_version_tuple(&best) {
                        best = dep_ver;
                    }
                }
            }
            visiting.remove(tk);
        }
        memo.insert(tk.to_string(), best.clone());
        best
    }
    let ctx = MinOsCtx {
        needed,
        graph,
        canon_source_root,
        fallback_min_os,
        platform,
    };
    let mut memo: BTreeMap<String, String> = BTreeMap::new();
    let mut visiting = BTreeSet::new();
    for tk in needed {
        visit(tk, &ctx, &mut memo, &mut visiting);
    }
    memo
}

pub(super) fn resolve_direct_spm_artifacts(
    requested: &[PbxSwiftPackageProductDep],
    compiled: &CompiledSpmGraphOut,
) -> Result<Vec<BuiltDirectSpmTarget>> {
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    fn visit(
        key: &str,
        compiled: &CompiledSpmGraphOut,
        visited: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) {
        if !visited.insert(key.to_string()) {
            return;
        }
        if let Some(spec) = compiled.graph.targets.get(key) {
            for dk in &spec.dependency_keys {
                visit(dk, compiled, visited, order);
            }
        }
        if compiled.built_targets.contains_key(key) {
            order.push(key.to_string());
        }
    }
    for req in requested {
        let pkg_hint = req
            .package_identity
            .as_deref()
            .or_else(|| {
                req.package_dir
                    .as_ref()
                    .and_then(|d| d.file_name())
                    .and_then(|s| s.to_str())
            })
            .or(req.remote_url.as_deref())
            .map(normalize_spm_identity);
        if let Some(tkeys) = compiled
            .graph
            .resolve_product_targets(&req.product_name, pkg_hint.as_deref())
        {
            for tk in tkeys {
                visit(tk, compiled, &mut visited, &mut order);
            }
        }
    }
    Ok(order
        .into_iter()
        .filter_map(|k| compiled.built_targets.get(&k).cloned())
        .collect())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct CachedSpmTargetMeta {
    pub(super) key: String,
    pub(super) module_name: String,
    pub(super) has_archive: bool,
    pub(super) has_swiftmodule: bool,
    pub(super) modulemap_rel: Option<String>,
    #[serde(default)]
    pub(super) synthesized_modulemap: bool,
    pub(super) resource_bundle_name: Option<String>,
    pub(super) has_cxx: bool,
    #[serde(default)]
    pub(super) has_objc: bool,
    #[serde(default)]
    pub(super) archive_digest: Option<[u8; 32]>,
    #[serde(default)]
    pub(super) swiftmodule_digest: Option<[u8; 32]>,
    #[serde(default)]
    pub(super) abi_pruned: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
}

pub(super) struct SpmGraphCompileSpec<'a> {
    pub(super) pbx_targets: &'a [&'a ResolvedPbxTarget],
    pub(super) delegated_target_ids: &'a BTreeSet<String>,
    pub(super) extra_spm_roots: &'a [String],
    pub(super) app_target_id: &'a str,
    pub(super) source_root: &'a Path,
    pub(super) work_root: &'a Path,
    pub(super) min_os: &'a str,
    pub(super) repo_min_dt: Option<&'a str>,
    pub(super) is_debug: bool,
    pub(super) tuning: &'a SpmBuildTuning,
    pub(super) allow_untrusted_plugins: bool,
    pub(super) trusted_scripts: bool,
    pub(super) configuration: &'a str,
    pub(super) generate_dsyms: bool,
    pub(super) script_env: &'a BTreeMap<String, String>,
    pub(super) host_plugin_flags: &'a [String],
}

/// Collect the transitive target-platform SPM target closure reachable from `roots`.
///
/// Host `.macro(...)` targets are compiled for the host by `compile_host_macro_target` and are
/// never linked into the target-platform binary, so macro-only dependencies (such as all 15
/// `swift-syntax` targets) are NOT pulled into the target-platform compile graph unless a regular
/// non-macro target also depends on them.
fn collect_needed_spm_targets(graph: &FullSpmGraph, roots: Vec<String>) -> BTreeSet<String> {
    let mut needed: BTreeSet<String> = BTreeSet::new();
    let mut stack = roots;
    while let Some(tk) = stack.pop() {
        if !graph.targets.contains_key(&tk) || !needed.insert(tk.clone()) {
            continue;
        }
        let spec = &graph.targets[&tk];
        if spec.target_type != SpmTargetType::Macro {
            for dk in &spec.dependency_keys {
                if graph.targets.contains_key(dk) {
                    stack.push(dk.clone());
                }
            }
        }
    }
    needed
}

pub(super) fn compile_full_spm_graph_direct(
    graph: FullSpmGraph,
    spec: &SpmGraphCompileSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<CompiledSpmGraphOut> {
    let SpmGraphCompileSpec {
        pbx_targets,
        delegated_target_ids,
        extra_spm_roots,
        app_target_id,
        source_root,
        work_root,
        min_os,
        repo_min_dt,
        is_debug,
        tuning,
        allow_untrusted_plugins,
        trusted_scripts,
        configuration,
        generate_dsyms,
        script_env,
        host_plugin_flags,
    } = *spec;
    let cache_dir = ctx.cache_dir;
    let global_cache_dir = ctx.global_cache_dir;
    let shared_module_cache = ctx.shared_module_cache;
    let session_file = ctx.session_file;
    let sandbox = ctx.sandbox;
    let flag_policy = ctx.flag_policy;
    let pcm_gate = ctx.pcm_gate;
    let hdr_dir_cache = ctx.hdr_dir_cache;
    let stat_cache = ctx.stat_cache;
    let tc = ctx.tc;
    let counters = ctx.counters;
    let mut roots: Vec<String> = extra_spm_roots.to_vec();
    for pt in pbx_targets {
        for req in &pt.swift_package_products {
            let pkg_hint = req
                .package_identity
                .as_deref()
                .or_else(|| {
                    req.package_dir
                        .as_ref()
                        .and_then(|d| d.file_name())
                        .and_then(|s| s.to_str())
                })
                .or(req.remote_url.as_deref())
                .map(normalize_spm_identity);
            if let Some(tkeys) =
                graph.resolve_product_targets(&req.product_name, pkg_hint.as_deref())
            {
                for tk in tkeys {
                    if !roots.contains(tk) {
                        roots.push(tk.clone());
                    }
                }
            } else {
                bail!(
                    "SwiftPM product '{}' referenced by target '{}' not found in local or pre-seeded packages (pass --cloned-source-packages-dir <SourcePackages>)",
                req.product_name,
                pt.name
            );
            }
        }
    }

    let needed = collect_needed_spm_targets(&graph, roots);

    if needed.is_empty() {
        return Ok(CompiledSpmGraphOut {
            graph,
            built_targets: BTreeMap::new(),
            precompiled_pbx: BTreeMap::new(),
            trace_spans: Vec::new(),
            spm_only_ms: 0,
        });
    }

    // Fail-closed security check for any needed `.macro(...)` targets up front before spawning.
    // Compilation itself runs inside the unified DAG below so non-macro SPM targets start at t=0.
    let macro_targets: Vec<(String, SpmMacroTargetSpec)> = needed
        .iter()
        .filter_map(|k| graph.targets.get(k).map(|t| (k.clone(), t)))
        .filter(|(_, t)| t.target_type == SpmTargetType::Macro)
        .map(|(k, t)| {
            (
                k,
                SpmMacroTargetSpec {
                    package_name: t.package_name.clone(),
                    package_dir: t.package_root.clone(),
                    target_name: t.name.clone(),
                    module_name: t.module_name.clone(),
                    custom_path: t
                        .target_dir
                        .strip_prefix(&t.package_root)
                        .ok()
                        .map(|p| p.to_string_lossy().replace('\\', "/")),
                    dependencies: t
                        .dependency_keys
                        .iter()
                        .filter_map(|dk| dk.split_once("::").map(|(_, n)| n.to_string()))
                        .collect(),
                },
            )
        })
        .collect();
    let macro_specs_only: Vec<SpmMacroTargetSpec> =
        macro_targets.iter().map(|(_, ms)| ms.clone()).collect();
    check_custom_macros_allowed(&macro_specs_only, allow_untrusted_plugins)?;
    let macro_cache_root = global_cache_dir.unwrap_or(cache_dir);

    let triple = macos_direct_target_triple_for_arch(tc.platform, &tuning.arch, min_os);
    let tc_domain = compute_object_cache_toolchain_digest(
        &tc.swift_version,
        &tc.clang_version,
        &tc.sdk_version,
        &tc.sdk_build_version,
        &triple,
    );

    let p_jobs = perf_core_jobs();
    let e_bonus = effective_jobs().saturating_sub(p_jobs);
    let budget = CoreBudget::new_with_e_bonus(p_jobs, e_bonus);
    let canon_source_root =
        fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let effective_min_os_by_target =
        compute_effective_spm_min_os_map(&needed, &graph, &canon_source_root, min_os, tc.platform);

    // Identify SwiftPM targets that have downstream dependents (another SPM target, a non-app
    // Xcode library such as `SignalServiceKit`/`WMF`, or a heavy >=40-file target depended on by
    // any overlapped Xcode target such as `JellyfinAPI` -> `Swiftfin`). Those targets run
    // pipelined Stage-1 `-emit-module` first so downstream compilation unlocks in ~1–2s instead
    // of waiting for full `.o` codegen.
    let mut has_spm_dependents: BTreeSet<String> = BTreeSet::new();
    for tk in &needed {
        if let Some(s) = graph.targets.get(tk) {
            if s.target_type == SpmTargetType::Macro {
                continue;
            }
            for dk in &s.dependency_keys {
                if needed.contains(dk) {
                    has_spm_dependents.insert(dk.clone());
                }
            }
        }
    }
    let mut pbx_lib_spm_priority: BTreeSet<String> = BTreeSet::new();
    {
        fn mark_transitive_spm_deps(
            key: &str,
            graph: &FullSpmGraph,
            needed: &BTreeSet<String>,
            out: &mut BTreeSet<String>,
        ) {
            if !needed.contains(key) || !out.insert(key.to_string()) {
                return;
            }
            if let Some(s) = graph.targets.get(key)
                && s.target_type != SpmTargetType::Macro
            {
                for dk in &s.dependency_keys {
                    mark_transitive_spm_deps(dk, graph, needed, out);
                }
            }
        }
        for pt in pbx_targets {
            let is_non_app_lib = pt.id != app_target_id
                && !pt.is_app_extension()
                && is_supported_product_type(&pt.product_type);
            let is_main_app = pt.id == app_target_id;
            if !is_non_app_lib && !is_main_app {
                continue;
            }
            for req in &pt.swift_package_products {
                let pkg_hint = req
                    .package_identity
                    .as_deref()
                    .or_else(|| {
                        req.package_dir
                            .as_ref()
                            .and_then(|d| d.file_name())
                            .and_then(|s| s.to_str())
                    })
                    .or(req.remote_url.as_deref())
                    .map(normalize_spm_identity);
                if let Some(tkeys) =
                    graph.resolve_product_targets(&req.product_name, pkg_hint.as_deref())
                {
                    for tk in tkeys {
                        if is_non_app_lib {
                            mark_transitive_spm_deps(
                                tk,
                                &graph,
                                &needed,
                                &mut pbx_lib_spm_priority,
                            );
                            has_spm_dependents.insert(tk.clone());
                        } else if is_main_app && let Some(sp) = graph.targets.get(tk) {
                            let sw_n = sp
                                .sources
                                .iter()
                                .filter(|s| s.language == SourceLanguage::Swift)
                                .count();
                            if sw_n >= 24 {
                                has_spm_dependents.insert(tk.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    // Pre-verify acyclic graph before launching dynamic DAG workers
    {
        let mut check_rem = needed.clone();
        let mut check_done: BTreeSet<String> = BTreeSet::new();
        while !check_rem.is_empty() {
            let ready: Vec<String> = check_rem
                .iter()
                .filter(|tk| {
                    let s = &graph.targets[*tk];
                    s.target_type == SpmTargetType::Macro
                        || s.dependency_keys
                            .iter()
                            .all(|dk| !needed.contains(dk) || check_done.contains(dk))
                })
                .cloned()
                .collect();
            if ready.is_empty() {
                bail!("cyclic dependency in SwiftPM targets: {:?}", check_rem);
            }
            for r in ready {
                check_rem.remove(&r);
                check_done.insert(r);
            }
        }
    }

    let spm_phase_start = Instant::now();
    let prof_records: Mutex<Vec<SpmTargetProfile>> = Mutex::new(Vec::new());
    let extra_trace_spans: Mutex<Vec<xcloom_core::trace::BuildTraceSpan>> = Mutex::new(Vec::new());
    let interfaces: Mutex<BTreeMap<String, SpmInterfaceInfo>> = Mutex::new(BTreeMap::new());
    let iface_cv = Condvar::new();
    let built: Mutex<BTreeMap<String, BuiltDirectSpmTarget>> = Mutex::new(BTreeMap::new());
    let failed = AtomicBool::new(false);
    let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);

    let publish_iface = |tk: &str, info: SpmInterfaceInfo| {
        let mut guard = interfaces.lock().unwrap();
        guard.insert(tk.to_string(), info);
        iface_cv.notify_all();
    };
    let record_err = |e: anyhow::Error| {
        failed.store(true, Ordering::Release);
        let mut eg = first_err.lock().unwrap();
        if eg.is_none() {
            *eg = Some(e);
        }
        iface_cv.notify_all();
    };

    // Pre-populate non-compiling target types immediately (System / Binary / Macro / Plugin / Test)
    let mut compile_targets: Vec<String> = Vec::new();
    for tk in &needed {
        let spec = &graph.targets[tk];
        match spec.target_type {
            SpmTargetType::System => {
                let pub_h = spec.target_dir.is_dir().then(|| spec.target_dir.clone());
                let art = BuiltDirectSpmTarget {
                    key: spec.key.clone(),
                    module_name: spec.module_name.clone(),
                    archive_path: None,
                    archive_digest: None,
                    swiftmodule_dir: None,
                    swiftmodule_digest: None,
                    abi_pruned: false,
                    recompiled_this_build: false,
                    public_headers_dir: pub_h.clone(),
                    modulemap_path: spec.system_modulemap_path.clone(),
                    resource_bundle: None,
                    resource_bundle_digest: String::new(),
                    macro_plugins: Vec::new(),
                    xcframeworks: Vec::new(),
                    linker_frameworks: spec.linker_frameworks.clone(),
                    linker_libraries: spec.linker_libraries.clone(),
                    has_cxx: false,
                    has_objc: false,
                    hot_entry: None,
                };
                publish_iface(
                    tk,
                    SpmInterfaceInfo {
                        module_name: spec.module_name.clone(),
                        swiftmodule_dir: None,
                        swiftmodule_digest: None,
                        abi_pruned: false,
                        recompiled_this_build: false,
                        public_headers_dir: pub_h,
                        modulemap_path: spec.system_modulemap_path.clone(),
                        macro_plugins: Vec::new(),
                        xcframeworks: Vec::new(),
                        linker_frameworks: spec.linker_frameworks.clone(),
                        linker_libraries: spec.linker_libraries.clone(),
                        has_cxx: false,
                    },
                );
                built.lock().unwrap().insert(tk.clone(), art);
            }
            SpmTargetType::Binary => {
                let Some(ref xcf_p) = spec.binary_xcframework_path else {
                    bail!(
                    "XCLOOM-DIRECT-UNSUPPORTED: SwiftPM binary target '{}' in package '{}' has no local or pre-seeded .xcframework artifact",
                    spec.name,
                    spec.package_name
                );
                };
                let xcfs = vec![resolve_xcframework_slice(xcf_p, tc.platform, &tuning.arch)?];
                let art = BuiltDirectSpmTarget {
                    key: spec.key.clone(),
                    module_name: spec.module_name.clone(),
                    archive_path: None,
                    archive_digest: None,
                    swiftmodule_dir: None,
                    swiftmodule_digest: None,
                    abi_pruned: false,
                    recompiled_this_build: false,
                    public_headers_dir: None,
                    modulemap_path: None,
                    resource_bundle: None,
                    resource_bundle_digest: String::new(),
                    macro_plugins: Vec::new(),
                    xcframeworks: xcfs.clone(),
                    linker_frameworks: spec.linker_frameworks.clone(),
                    linker_libraries: spec.linker_libraries.clone(),
                    has_cxx: false,
                    has_objc: false,
                    hot_entry: None,
                };
                publish_iface(
                    tk,
                    SpmInterfaceInfo {
                        module_name: spec.module_name.clone(),
                        swiftmodule_dir: None,
                        swiftmodule_digest: None,
                        abi_pruned: false,
                        recompiled_this_build: false,
                        public_headers_dir: None,
                        modulemap_path: None,
                        macro_plugins: Vec::new(),
                        xcframeworks: xcfs,
                        linker_frameworks: spec.linker_frameworks.clone(),
                        linker_libraries: spec.linker_libraries.clone(),
                        has_cxx: false,
                    },
                );
                built.lock().unwrap().insert(tk.clone(), art);
            }
            SpmTargetType::Macro => {
                // Compiled concurrently inside the unified DAG below so non-macro SPM targets
                // begin compiling immediately at t=0 without waiting on host `swift-syntax`.
            }
            SpmTargetType::Plugin | SpmTargetType::Test => {
                let art = BuiltDirectSpmTarget {
                    key: spec.key.clone(),
                    module_name: spec.module_name.clone(),
                    archive_path: None,
                    archive_digest: None,
                    swiftmodule_dir: None,
                    swiftmodule_digest: None,
                    abi_pruned: false,
                    recompiled_this_build: false,
                    public_headers_dir: None,
                    modulemap_path: None,
                    resource_bundle: None,
                    resource_bundle_digest: String::new(),
                    macro_plugins: Vec::new(),
                    xcframeworks: Vec::new(),
                    linker_frameworks: Vec::new(),
                    linker_libraries: Vec::new(),
                    has_cxx: false,
                    has_objc: false,
                    hot_entry: None,
                };
                publish_iface(
                    tk,
                    SpmInterfaceInfo {
                        module_name: spec.module_name.clone(),
                        swiftmodule_dir: None,
                        swiftmodule_digest: None,
                        abi_pruned: false,
                        recompiled_this_build: false,
                        public_headers_dir: None,
                        modulemap_path: None,
                        macro_plugins: Vec::new(),
                        xcframeworks: Vec::new(),
                        linker_frameworks: Vec::new(),
                        linker_libraries: Vec::new(),
                        has_cxx: false,
                    },
                );
                built.lock().unwrap().insert(tk.clone(), art);
            }
            SpmTargetType::Regular | SpmTargetType::Executable => {
                compile_targets.push(tk.clone());
            }
        }
    }

    // Unified DAG: launch SwiftPM target workers AND Xcode target (`actool` + Swift/C `.o`)
    // workers in the same thread scope! Each Xcode target runs its `actool` immediately at t=0
    // and starts compiling its `.o` files the instant its upstream SwiftPM `SpmInterfaceInfo`s
    // (Stage-1 `.swiftmodule` / C `module.modulemap`) publish — completely hiding Xcode target
    // compilation and asset compilation behind tail SwiftPM Stage-2 codegen!
    let precompiled_pbx: Mutex<BTreeMap<String, PrecompiledPbxTarget>> =
        Mutex::new(BTreeMap::new());
    let spm_targets_end_ms = std::sync::atomic::AtomicU64::new(0);
    #[derive(Clone)]
    struct PbxCompileInterface {
        module_name: String,
        swiftmodule_dir: Option<PathBuf>,
        swiftmodule_abi_digest: Option<[u8; 32]>,
        swiftmodule_abi_pruned: bool,
        recompiled_this_build: bool,
        compile_framework_dir: Option<PathBuf>,
        modulemap_path: Option<PathBuf>,
        #[allow(dead_code)]
        generated_header_dir: Option<PathBuf>,
        public_header_dirs: Vec<PathBuf>,
    }
    let pbx_swiftmods: Mutex<BTreeMap<String, PbxCompileInterface>> = Mutex::new(BTreeMap::new());
    let deferred_pbx_ids =
        compute_deferred_overlapped_pbx_ids(pbx_targets, delegated_target_ids, trusted_scripts);
    let pbx_compile_targets: Vec<&ResolvedPbxTarget> = pbx_targets
        .iter()
        .copied()
        .filter(|t| {
            (t.id == app_target_id || is_supported_product_type(&t.product_type))
                && !deferred_pbx_ids.contains(t.id.as_str())
        })
        .collect();
    let pbx_non_appex_ids: BTreeSet<&str> = pbx_compile_targets
        .iter()
        .filter(|t| t.id != app_target_id && !t.is_app_extension())
        .map(|t| t.id.as_str())
        .collect();

    counters.add_targets_total(u32::try_from(compile_targets.len()).unwrap_or(u32::MAX));

    std::thread::scope(|s| {
        if !macro_targets.is_empty() {
            let macro_targets_ref = &macro_targets;
            let graph_ref = &graph;
            let built_ref = &built;
            let failed_ref = &failed;
            let publish_ref = &publish_iface;
            let err_ref = &record_err;
            let extra_spans_ref = &extra_trace_spans;
            let budget_ref = &budget;
            let spm_end_ref = &spm_targets_end_ms;
            s.spawn(move || {
                if failed_ref.load(Ordering::Acquire) {
                    return;
                }
                let batch_req = HostMacroBatchRequest {
                    macro_targets: macro_targets_ref,
                    graph: graph_ref,
                    target_tc: tc,
                    macro_cache_root,
                    source_root,
                    work_root,
                    allow_untrusted_plugins,
                    budget: budget_ref,
                    ctx,
                    spm_phase_start,
                };
                let res = build_host_macros_unified(
                    &batch_req,
                    |mtk, compiled, macro_start_ms, macro_dur_ms| {
                        let spec = &graph_ref.targets[mtk];
                        extra_spans_ref
                            .lock()
                            .unwrap()
                            .push(xcloom_core::trace::BuildTraceSpan {
                                id: String::new(),
                                name: format!("Host macro {}", spec.name),
                                category: "compile-swift".to_string(),
                                target: spec.module_name.clone(),
                                file: None,
                                start_ms: macro_start_ms,
                                duration_ms: macro_dur_ms.max(0.1),
                                cached: macro_dur_ms < 20.0,
                                lane: 0,
                                max_rss_bytes: None,
                                cpu_time_ms: None,
                            });
                        let macro_end = spm_phase_start.elapsed().as_millis() as u64;
                        spm_end_ref.fetch_max(macro_end, Ordering::AcqRel);
                        if direct_profile_enabled() {
                            eprintln!(
                                "[direct-profile] host_macro target={} ms={} end={}ms",
                                spec.name, macro_dur_ms as u64, macro_end
                            );
                        }
                        let mps = vec![compiled];
                        let art = BuiltDirectSpmTarget {
                            key: spec.key.clone(),
                            module_name: spec.module_name.clone(),
                            archive_path: None,
                            archive_digest: None,
                            swiftmodule_dir: None,
                            swiftmodule_digest: None,
                            abi_pruned: false,
                            recompiled_this_build: false,
                            public_headers_dir: None,
                            modulemap_path: None,
                            resource_bundle: None,
                            resource_bundle_digest: String::new(),
                            macro_plugins: mps.clone(),
                            xcframeworks: Vec::new(),
                            linker_frameworks: Vec::new(),
                            linker_libraries: Vec::new(),
                            has_cxx: false,
                            has_objc: false,
                            hot_entry: None,
                        };
                        built_ref.lock().unwrap().insert(mtk.to_string(), art);
                        publish_ref(
                            mtk,
                            SpmInterfaceInfo {
                                module_name: spec.module_name.clone(),
                                swiftmodule_dir: None,
                                swiftmodule_digest: None,
                                abi_pruned: false,
                                recompiled_this_build: false,
                                public_headers_dir: None,
                                modulemap_path: None,
                                macro_plugins: mps,
                                xcframeworks: Vec::new(),
                                linker_frameworks: Vec::new(),
                                linker_libraries: Vec::new(),
                                has_cxx: false,
                            },
                        );
                    },
                );
                if let Err(e) = res {
                    err_ref(e);
                }
            });
        }

        for tk in &compile_targets {
            let tk = tk.clone();
            let spec = &graph.targets[&tk];
            let is_spm_leaf = !has_spm_dependents.contains(&tk);
            let is_pbx_lib_dep = pbx_lib_spm_priority.contains(&tk);
            let canon_pkg_root =
                fs::canonicalize(&spec.package_root).unwrap_or_else(|_| spec.package_root.clone());
            let is_in_checkout = graph.checkouts_by_identity.values().any(|co| {
                let cco = fs::canonicalize(co).unwrap_or_else(|_| co.clone());
                canon_pkg_root == cco || canon_pkg_root.starts_with(&cco)
            });
            let is_under_repo = spec.package_root.starts_with(source_root)
                || spec.package_root.starts_with(&canon_source_root)
                || canon_pkg_root.starts_with(&canon_source_root);
            let is_external_pkg = is_in_checkout
                || (!is_under_repo
                    && graph
                        .checkouts_by_identity
                        .keys()
                        .any(|k| k.eq_ignore_ascii_case(&spec.package_identity)));
            let graph_ref = &graph;
            let needed_ref = &needed;
            let interfaces_ref = &interfaces;
            let target_min_os_for_spawn = effective_min_os_by_target
                .get(&tk)
                .cloned()
                .unwrap_or_else(|| min_os.to_string());
            let iface_cv_ref = &iface_cv;
            let built_ref = &built;
            let failed_ref = &failed;
            let budget_ref = &budget;
            let triple_ref = &triple;
            let tc_domain_ref = &tc_domain;
            let publish_ref = &publish_iface;
            let err_ref = &record_err;
            let prof_ref = &prof_records;
            s.spawn(move || {
                let t_spawn = Instant::now();
                let start_ms = spm_phase_start.elapsed().as_millis() as u64;
                let target_min_os = target_min_os_for_spawn;
                let target_triple = if target_min_os == min_os {
                    triple_ref.clone()
                } else {
                    macos_direct_target_triple_for_arch(tc.platform, &tuning.arch, &target_min_os)
                };
                let target_tc_domain = if target_triple == *triple_ref {
                    *tc_domain_ref
                } else {
                    compute_object_cache_toolchain_digest(
                        &tc.swift_version,
                        &tc.clang_version,
                        &tc.sdk_version,
                        &tc.sdk_build_version,
                        &target_triple,
                    )
                };
                let spm_ctx = DirectBuildCtx {
                    tc,
                    tc_domain: Some(&target_tc_domain),
                    cache_dir,
                    global_cache_dir,
                    shared_module_cache,
                    session_file,
                    sandbox,
                    flag_policy,
                    stat_cache,
                    hdr_dir_cache,
                    budget: Some(budget_ref),
                    pcm_gate,
                    counters,
                    cocoapods_state_digest: ctx.cocoapods_state_digest,
                    source_packages_dirs: ctx.source_packages_dirs,
                    index_store_path: ctx.index_store_path,
                    mat_dir: ctx.mat_dir,
                };
                // Pre-warm `.xcassets` (`actool`) at t=0 BEFORE blocking on upstream Swift
                // interfaces (`wait_dep`) so heavy SPM asset catalogs (e.g. WMFComponents 6 s)
                // compile concurrently with upstream packages instead of adding to the critical path!
                if !spec.dependency_keys.is_empty() && spec.plugin_usages.is_empty() {
                    let xcassets: Vec<PathBuf> = spec
                        .resources
                        .iter()
                        .filter_map(|r| match r {
                            PbxResourceItem::XcAssets(p) if p.is_dir() => Some(p.clone()),
                            _ => None,
                        })
                        .collect();
                    if !xcassets.is_empty() {
                        let device_families = resolve_target_devices(tc.platform, None);
                        let _ = compile_xcassets_actool_cached(
                            &ActoolRequest {
                                catalogs: &xcassets,
                                source_root: &spec.package_root,
                                dest_bundle_dir: None,
                                min_os: &target_min_os,
                                app_icon_name: None,
                                accent_color_name: None,
                                widget_bg_color_name: None,
                                device_families: &device_families,
                                dev_lang: "en",
                                generate_swift_asset_symbols: false,
                                asset_optimization: None,
                            },
                            &spm_ctx,
                        );
                    }
                }
                // Wait ONLY for direct upstream interfaces (0 CPU, 0 CoreBudget slots!)
                let dep_arts = {
                    let mut guard = interfaces_ref.lock().unwrap();
                    loop {
                        if failed_ref.load(Ordering::Acquire) {
                            return;
                        }
                        let all_ready = spec
                            .dependency_keys
                            .iter()
                            .all(|dk| !needed_ref.contains(dk) || guard.contains_key(dk));
                        if all_ready {
                            break collect_transitive_spm_interfaces(spec, graph_ref, &guard);
                        }
                        guard = iface_cv_ref.wait(guard).unwrap();
                    }
                };
                let wait_iface_ms = t_spawn.elapsed().as_millis() as u64;
                if failed_ref.load(Ordering::Acquire) {
                    return;
                }
                let mut prof = SpmTargetProfile {
                    name: spec.module_name.clone(),
                    start_ms,
                    wait_iface_ms,
                    plugin_ms: 0,
                    res_ms: 0,
                    c_ms: 0,
                    emit_wait_ms: 0,
                    emit_ms: 0,
                    codegen_wait_ms: 0,
                    codegen_ms: 0,
                    ar_ms: 0,
                    cas_ms: 0,
                    end_ms: 0,
                    swift_files: 0,
                    c_files: 0,
                    is_leaf: is_spm_leaf,
                    mode: "hit",
                    slots: 0,
                };
                match compile_single_spm_target_pipelined(
                    &SpmSingleTargetSpec {
                        spec,
                        graph: graph_ref,
                        dep_arts: &dep_arts,
                        source_root,
                        work_root,
                        min_os: &target_min_os,
                        triple: &target_triple,
                        is_debug,
                        tuning,
                        is_spm_leaf,
                        is_external_pkg,
                        allow_untrusted_plugins,
                        host_plugin_flags,
                        priority_boost: is_pbx_lib_dep,
                    },
                    &spm_ctx,
                    &mut prof,
                    |info| publish_ref(&tk, info),
                ) {
                    Ok(art) => {
                        prof.end_ms = spm_phase_start.elapsed().as_millis() as u64;
                        prof_ref.lock().unwrap().push(prof);
                        built_ref.lock().unwrap().insert(tk, art);
                    }
                    Err(e) => {
                        err_ref(e);
                    }
                }
            });
        }

        for &pt in &pbx_compile_targets {
            let graph_ref = &graph;
            let needed_ref = &needed;
            let interfaces_ref = &interfaces;
            let iface_cv_ref = &iface_cv;
            let pbx_smods_ref = &pbx_swiftmods;
            let precomp_ref = &precompiled_pbx;
            let failed_ref = &failed;
            let budget_ref = &budget;
            let err_ref = &record_err;
            let non_appex_ids_ref = &pbx_non_appex_ids;
            let extra_spans_ref = &extra_trace_spans;
            s.spawn(move || {
                let res = (|| -> Result<PrecompiledPbxTarget> {
                    let is_app_main = pt.id == app_target_id;
                    let is_appex = !is_app_main && pt.is_app_extension();
                    let is_lib = !is_app_main && !is_appex;

                    let target_min_os = resolve_target_min_os(pt, tc, repo_min_dt)?;
                    let target_triple =
                        macos_direct_target_triple_for_arch(tc.platform, &tuning.arch, &target_min_os);
                    let target_tc_domain = compute_object_cache_toolchain_digest(
                        &tc.swift_version,
                        &tc.clang_version,
                        &tc.sdk_version,
                        &tc.sdk_build_version,
                        &target_triple,
                    );
                    let target_work_dir = work_root
                        .join("targets")
                        .join(tc.platform.products_dir_name(configuration))
                        .join(&pt.module_name);
                    fs::create_dir_all(&target_work_dir)?;

                    // Step A (t=0, zero SPM wait!): run PreCompile shell scripts (when trusted),
                    // `actool`, and Core Data `momc --action generate` immediately in parallel with SPM!
                    let mut extra_generated_swift: Vec<PathBuf> = Vec::new();
                    let mut extra_generated_objc: Vec<PbxSourceFile> = Vec::new();
                    let mut extra_generated_hdr_dirs: Vec<PathBuf> = Vec::new();
                    let products_dir = work_root
                        .join("Products")
                        .join(tc.platform.products_dir_name(configuration));
                    let script_bundle_rel = if is_app_main {
                        format!("{}.app", pt.product_name)
                    } else if is_appex {
                        format!("{}.appex", pt.product_name)
                    } else if pt.product_type == "com.apple.product-type.framework" {
                        format!("{}.framework", pt.product_name)
                    } else {
                        String::new()
                    };
                    let script_bundle_dir = if is_app_main {
                        products_dir.join(&script_bundle_rel)
                    } else if script_bundle_rel.is_empty() {
                        target_work_dir.clone()
                    } else {
                        target_work_dir.join(&script_bundle_rel)
                    };
                    let script_bundle_id = pt.bundle_id.trim().to_string();
                    let pbx_actool_ctx = DirectBuildCtx {
                        tc,
                        tc_domain: Some(&target_tc_domain),
                        cache_dir: global_cache_dir.unwrap_or(cache_dir),
                        global_cache_dir,
                        shared_module_cache,
                        session_file,
                        sandbox,
                        flag_policy,
                        stat_cache,
                        hdr_dir_cache,
                        budget: Some(budget_ref),
                        pcm_gate,
                        counters,
                        cocoapods_state_digest: ctx.cocoapods_state_digest,
                        source_packages_dirs: ctx.source_packages_dirs,
                        index_store_path: ctx.index_store_path,
                        mat_dir: ctx.mat_dir,
                    };
                    let assets_start_ms = spm_phase_start.elapsed().as_secs_f64() * 1000.0;
                    let catalogs = target_asset_catalogs(pt);
                    let dev_lang = pt
                        .build_settings
                        .get("DEVELOPMENT_LANGUAGE")
                        .cloned()
                        .unwrap_or_else(|| "en".to_string());
                    let device_families = resolve_target_devices(
                        tc.platform,
                        pt.build_settings
                            .get("TARGETED_DEVICE_FAMILY")
                            .map(String::as_str),
                    );
                    let has_pre_scripts = trusted_scripts
                        && pt
                            .shell_script_phases
                            .iter()
                            .any(|p| p.stage == crate::pbxproj_build::PbxScriptStage::PreCompile);
                    let xcstrings_paths: Vec<PathBuf> = pt
                        .resources
                        .iter()
                        .filter_map(|r| match r {
                            PbxResourceItem::XcStrings(p) if p.is_file() => Some(p.clone()),
                            _ => None,
                        })
                        .collect();
                    let has_bundle_res_prewarm = !pt.interface_builder_files.is_empty()
                        || !pt.core_data_models.is_empty()
                        || !xcstrings_paths.is_empty();

                    // Run PreCompile scripts, actool/momc codegen, and ibtool/momc/xcstrings
                    // bundle-resource CAS pre-warming concurrently at t=0 so Phase 3/5 hits CAS!
                    type PreScriptOut = (Option<(f64, u64)>, Vec<PathBuf>);
                    type ActoolStepOut = (Vec<PathBuf>, Vec<PbxSourceFile>, Vec<PathBuf>, u64);
                    let (pre_res, act_res, prewarm_res_ms): (
                        Result<PreScriptOut>,
                        Result<ActoolStepOut>,
                        u64,
                    ) = std::thread::scope(|step_a| {
                        let h_pre = step_a.spawn(|| -> Result<PreScriptOut> {
                            if !has_pre_scripts {
                                return Ok((None, Vec::new()));
                            }
                            fs::create_dir_all(&products_dir)?;
                            fs::create_dir_all(&script_bundle_dir)?;
                            let s_start_ms = spm_phase_start.elapsed().as_secs_f64() * 1000.0;
                            let t_sc = Instant::now();
                            let pre_out = run_trusted_shell_script_phases(
                                &pt.shell_script_phases,
                                crate::pbxproj_build::PbxScriptStage::PreCompile,
                                &ScriptPhaseEnv {
                                    target: pt,
                                    source_root,
                                    target_work_dir: &target_work_dir,
                                    products_dir: &products_dir,
                                    bundle_dir: &script_bundle_dir,
                                    bundle_rel_name: &script_bundle_rel,
                                    bundle_id: &script_bundle_id,
                                    configuration,
                                    is_archive: generate_dsyms,
                                    tc,
                                    script_env,
                                },
                                &pbx_actool_ctx,
                            )?;
                            let s_ms = t_sc.elapsed().as_millis() as u64;
                            let span = (pre_out.any_executed && s_ms > 5).then_some((s_start_ms, s_ms));
                            Ok((span, pre_out.output_swift_files))
                        });

                        let h_res_prewarm = step_a.spawn(|| -> u64 {
                            if !has_bundle_res_prewarm {
                                return 0;
                            }
                            let t_pw = Instant::now();
                            let res_ctx = if is_lib {
                                pbx_actool_ctx.with_cache_dir(cache_dir)
                            } else {
                                pbx_actool_ctx
                            };
                            if !pt.interface_builder_files.is_empty() {
                                let _ = compile_ibtool_to_cas(
                                    &pt.interface_builder_files,
                                    source_root,
                                    &pt.module_name,
                                    &target_min_os,
                                    &device_families,
                                    &res_ctx,
                                );
                            }
                            if !pt.core_data_models.is_empty() {
                                let _ = compile_momc_to_cas(
                                    &pt.core_data_models,
                                    source_root,
                                    &pt.module_name,
                                    &target_min_os,
                                    &res_ctx,
                                );
                            }
                            if !xcstrings_paths.is_empty() {
                                xcstrings_paths.par_iter().for_each(|xs| {
                                    let _ = compile_xcstrings_to_cas_entry(xs, source_root, &res_ctx);
                                });
                            }
                            t_pw.elapsed().as_millis() as u64
                        });

                        let mut gen_sw = Vec::new();
                        let mut gen_ob = Vec::new();
                        let mut gen_hd = Vec::new();
                        let mut a_ms = 0u64;
                        let act_r = (|| -> Result<()> {
                            if !catalogs.is_empty() {
                                let t_assets = Instant::now();
                                let app_icon = resolve_target_app_icon_name(pt, &catalogs);
                                let accent = pt
                                    .build_settings
                                    .get("ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME")
                                    .map(String::as_str)
                                    .filter(|s| !s.is_empty());
                                let widget_bg = pt
                                    .build_settings
                                    .get("ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME")
                                    .map(String::as_str)
                                    .filter(|s| !s.is_empty());
                                let asset_optimization =
                                    resolve_asset_catalog_optimization(&pt.build_settings);
                                let act = compile_xcassets_actool_cached(
                                    &ActoolRequest {
                                        catalogs: &catalogs,
                                        source_root,
                                        dest_bundle_dir: None,
                                        min_os: &target_min_os,
                                        app_icon_name: app_icon.as_deref(),
                                        accent_color_name: accent,
                                        widget_bg_color_name: widget_bg,
                                        device_families: &device_families,
                                        dev_lang: &dev_lang,
                                        generate_swift_asset_symbols:
                                            target_generates_swift_asset_symbols(pt),
                                        asset_optimization,
                                    },
                                    &pbx_actool_ctx,
                                )?;
                                if let Some(sym) = act.generated_symbols_swift {
                                    gen_sw.push(sym);
                                }
                                a_ms = t_assets.elapsed().as_millis() as u64;
                            }
                            if target_generates_string_catalog_symbols(pt)
                                && !xcstrings_paths.is_empty()
                            {
                                let t_xs = Instant::now();
                                for sym in generate_xcstrings_swift_symbols_cached(
                                    &xcstrings_paths,
                                    source_root,
                                    &pbx_actool_ctx,
                                )? {
                                    if !gen_sw.contains(&sym) {
                                        gen_sw.push(sym);
                                    }
                                }
                                a_ms += t_xs.elapsed().as_millis() as u64;
                            }
                            if !pt.core_data_models.is_empty() {
                                let t_cd = Instant::now();
                                let sw_ver = target_effective_swift_version_for_codegen(pt);
                                let cd_gen = generate_momc_sources_cached(
                                    &pt.core_data_models,
                                    source_root,
                                    &pt.module_name,
                                    &target_min_os,
                                    sw_ver.as_deref(),
                                    &pbx_actool_ctx,
                                )?;
                                let objc_srcs = cd_gen.objc_pbx_sources();
                                for sf in cd_gen.swift_files {
                                    if !gen_sw.contains(&sf) {
                                        gen_sw.push(sf);
                                    }
                                }
                                gen_hd.extend(cd_gen.objc_header_dirs);
                                gen_ob.extend(objc_srcs);
                                a_ms += t_cd.elapsed().as_millis() as u64;
                            }
                            Ok(())
                        })();
                        let pre_r = h_pre
                            .join()
                            .unwrap_or_else(|_| Err(anyhow::anyhow!("PreCompile script panicked")));
                        let pw_ms = h_res_prewarm.join().unwrap_or(0);
                        (pre_r, act_r.map(|()| (gen_sw, gen_ob, gen_hd, a_ms)), pw_ms)
                    });
                    let (pre_script_span, pre_swifts) = pre_res?;
                    for gen_sf in pre_swifts {
                        if !pt.sources.iter().any(|s| s.path == gen_sf)
                            && !extra_generated_swift.contains(&gen_sf)
                        {
                            extra_generated_swift.push(gen_sf);
                        }
                    }
                    let (act_sw, act_ob, act_hd, act_ms) = act_res?;
                    for sf in act_sw {
                        if !extra_generated_swift.contains(&sf) {
                            extra_generated_swift.push(sf);
                        }
                    }
                    extra_generated_objc.extend(act_ob);
                    extra_generated_hdr_dirs.extend(act_hd);
                    let assets_ms = act_ms.max(prewarm_res_ms);

                    // Collect transitive non-appex Xcode dependency target IDs (mirroring
                    // `collect_target_compile_inputs` in `non_app.rs`) so frameworks, static libs,
                    // extensions, and the main app see transitive SwiftPM products, headers,
                    // `.swiftmodule`s, modulemaps, and framework search dirs.
                    let mut req_xcode_lib_deps: Vec<&str> = Vec::new();
                    {
                        let mut x_seen: BTreeSet<&str> = BTreeSet::new();
                        let mut x_stack: Vec<&str> = pt
                            .dependency_target_ids
                            .iter()
                            .map(String::as_str)
                            .collect();
                        while let Some(did) = x_stack.pop() {
                            if !x_seen.insert(did) {
                                continue;
                            }
                            if let Some(dep_pt) = pbx_targets.iter().find(|x| x.id == did) {
                                if dep_pt.is_app_extension()
                                    || dep_pt.product_type
                                        == "com.apple.product-type.application"
                                {
                                    continue;
                                }
                                if non_appex_ids_ref.contains(did) {
                                    req_xcode_lib_deps.push(did);
                                }
                                for next_id in &dep_pt.dependency_target_ids {
                                    x_stack.push(next_id.as_str());
                                }
                            }
                        }
                    }

                    // Compute transitive SPM target keys needed by this target AND its transitive
                    // non-appex Xcode dependencies.
                    let mut req_spm_order: Vec<String> = Vec::new();
                    let mut req_spm_seen: BTreeSet<String> = BTreeSet::new();
                    fn visit_spm_req(
                        key: &str,
                        graph: &FullSpmGraph,
                        needed: &BTreeSet<String>,
                        seen: &mut BTreeSet<String>,
                        order: &mut Vec<String>,
                    ) {
                        if !needed.contains(key) || !seen.insert(key.to_string()) {
                            return;
                        }
                        if let Some(sp) = graph.targets.get(key)
                            && sp.target_type != SpmTargetType::Macro {
                                for dk in &sp.dependency_keys {
                                    visit_spm_req(dk, graph, needed, seen, order);
                                }
                            }
                        order.push(key.to_string());
                    }
                    let mut all_spm_prods: Vec<&crate::pbxproj_build::PbxSwiftPackageProductDep> =
                        pt.swift_package_products.iter().collect();
                    for did in &req_xcode_lib_deps {
                        if let Some(dep_pt) = pbx_targets.iter().find(|x| x.id == *did) {
                            for req in &dep_pt.swift_package_products {
                                if !all_spm_prods.contains(&req) {
                                    all_spm_prods.push(req);
                                }
                            }
                        }
                    }
                    for req in all_spm_prods {
                        let pkg_hint = req
                            .package_identity
                            .as_deref()
                            .or_else(|| {
                                req.package_dir
                                    .as_ref()
                                    .and_then(|d| d.file_name())
                                    .and_then(|s| s.to_str())
                            })
                            .or(req.remote_url.as_deref())
                            .map(normalize_spm_identity);
                        if let Some(tkeys) = graph_ref
                            .resolve_product_targets(&req.product_name, pkg_hint.as_deref())
                        {
                            for tk in tkeys {
                                visit_spm_req(
                                    tk,
                                    graph_ref,
                                    needed_ref,
                                    &mut req_spm_seen,
                                    &mut req_spm_order,
                                );
                            }
                        }
                    }

                    // Step B: wait ONLY on upstream SPM `SpmInterfaceInfo` + non-appex Xcode
                    // Stage-1 interfaces (published immediately after `-emit-module`, BEFORE
                    // upstream Stage-2 `.o` codegen or linking!).
                    let t_wait = Instant::now();
                    let (spm_ifaces, xcode_dep_ifaces): (
                        Vec<SpmInterfaceInfo>,
                        Vec<PbxCompileInterface>,
                    ) = {
                        let mut guard = interfaces_ref.lock().unwrap();
                        loop {
                            if failed_ref.load(Ordering::Acquire) {
                                return Err(anyhow::anyhow!("upstream build failed"));
                            }
                            let spm_ok = req_spm_order.iter().all(|k| guard.contains_key(k));
                            let x_ok = if req_xcode_lib_deps.is_empty() {
                                true
                            } else {
                                let xg = pbx_smods_ref.lock().unwrap();
                                req_xcode_lib_deps.iter().all(|did| xg.contains_key(*did))
                            };
                            if spm_ok && x_ok {
                                let ifaces: Vec<SpmInterfaceInfo> = req_spm_order
                                    .iter()
                                    .filter_map(|k| guard.get(k).cloned())
                                    .collect();
                                let mut xs = Vec::new();
                                if !req_xcode_lib_deps.is_empty() {
                                    let xg = pbx_smods_ref.lock().unwrap();
                                    for did in &req_xcode_lib_deps {
                                        if let Some(xi) = xg.get(*did) {
                                            xs.push(xi.clone());
                                        }
                                    }
                                }
                                break (ifaces, xs);
                            }
                            guard = iface_cv_ref.wait(guard).unwrap();
                        }
                    };
                    let wait_ms = t_wait.elapsed().as_millis() as u64;

                    let mut resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice> = Vec::new();
                    for xcf_path in &pt.xcframeworks {
                        resolved_xcframeworks.push(resolve_xcframework_slice(
                            xcf_path,
                            tc.platform,
                            &tuning.arch,
                        )?);
                    }
                    for si in &spm_ifaces {
                        for xcf_slice in &si.xcframeworks {
                            if !resolved_xcframeworks
                                .iter()
                                .any(|x| x.xcframework_dir == xcf_slice.xcframework_dir)
                            {
                                resolved_xcframeworks.push(xcf_slice.clone());
                            }
                        }
                    }

                    let mut target_macro_plugins: Vec<CompiledHostMacroPlugin> = Vec::new();
                    for si in &spm_ifaces {
                        for mp in &si.macro_plugins {
                            if !target_macro_plugins
                                .iter()
                                .any(|x| x.module_name == mp.module_name)
                            {
                                target_macro_plugins.push(mp.clone());
                            }
                        }
                    }

                    let mut effective_header_dirs: Vec<PathBuf> = pt
                        .header_search_dirs
                        .iter()
                        .map(|hd| {
                            if crate::pbxproj_build::is_safe_sdk_usr_include_path(hd) {
                                hd.strip_prefix("/")
                                    .map(|rel| tc.sdk_path.join(rel))
                                    .unwrap_or_else(|_| hd.clone())
                            } else {
                                hd.clone()
                            }
                        })
                        .collect();
                    for hd in &extra_generated_hdr_dirs {
                        if !effective_header_dirs.contains(hd) {
                            effective_header_dirs.push(hd.clone());
                        }
                    }
                    for si in &spm_ifaces {
                        if let Some(ref pub_hdr) = si.public_headers_dir
                            && !effective_header_dirs.contains(pub_hdr) {
                                effective_header_dirs.push(pub_hdr.clone());
                            }
                    }

                    let mut dep_swiftmodules: Vec<(String, PathBuf, Option<[u8; 32]>)> = Vec::new();
                    let mut dep_modulemaps: Vec<PathBuf> = Vec::new();
                    let mut dep_framework_dirs: Vec<PathBuf> = Vec::new();
                    let mut has_recompiled_abi_pruned_dep = false;
                    for xi in &xcode_dep_ifaces {
                        if xi.recompiled_this_build && xi.swiftmodule_abi_pruned {
                            has_recompiled_abi_pruned_dep = true;
                        }
                        if let Some(ref sm) = xi.swiftmodule_dir {
                            dep_swiftmodules.push((
                                xi.module_name.clone(),
                                sm.clone(),
                                xi.swiftmodule_abi_digest,
                            ));
                        }
                        if let Some(ref mm) = xi.modulemap_path
                            && !dep_modulemaps.contains(mm) {
                                dep_modulemaps.push(mm.clone());
                            }
                        if let Some(ref fwd) = xi.compile_framework_dir
                            && !dep_framework_dirs.contains(fwd) {
                                dep_framework_dirs.push(fwd.clone());
                            }
                        for hd in &xi.public_header_dirs {
                            if !effective_header_dirs.contains(hd) {
                                effective_header_dirs.push(hd.clone());
                            }
                        }
                    }
                    for si in &spm_ifaces {
                        if let Some(ref sm) = si.swiftmodule_dir {
                            if si.recompiled_this_build && si.abi_pruned {
                                has_recompiled_abi_pruned_dep = true;
                            }
                            dep_swiftmodules.push((
                                si.module_name.clone(),
                                sm.clone(),
                                si.swiftmodule_digest,
                            ));
                        }
                        if let Some(ref mm) = si.modulemap_path
                            && !dep_modulemaps.contains(mm) {
                                dep_modulemaps.push(mm.clone());
                            }
                    }

                    if let Some(own_proj_hdr_dir) =
                        stage_own_project_headers(pt, &target_work_dir, &extra_generated_hdr_dirs)?
                        && !effective_header_dirs.contains(&own_proj_hdr_dir) {
                            effective_header_dirs.insert(0, own_proj_hdr_dir);
                        }

                    let extra_c_defs: Vec<String> = pt
                        .build_settings
                        .get("GCC_PREPROCESSOR_DEFINITIONS")
                        .map(|s| split_shell_words(s))
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|t| !t.is_empty() && t != "$(inherited)")
                        .map(|d| if d.starts_with("-D") { d } else { format!("-D{d}") })
                        .collect();
                    let extra_cflags: Vec<String> = pt
                        .build_settings
                        .get("OTHER_CFLAGS")
                        .map(|s| split_shell_words(s))
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|t| !t.is_empty() && t != "$(inherited)")
                        .collect();
                    validate_compiler_flags(&extra_cflags)?;
                    validate_direct_flags_with_policy(
                        &extra_cflags,
                        crate::flag_policy::FlagDialect::Clang,
                        source_root,
                        ctx.flag_policy,
                        "OTHER_CFLAGS",
                    )?;
                    let extra_cxxflags: Vec<String> = pt
                        .build_settings
                        .get("OTHER_CPLUSPLUSFLAGS")
                        .map(|s| split_shell_words(s))
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|t| !t.is_empty() && t != "$(inherited)")
                        .collect();
                    validate_compiler_flags(&extra_cxxflags)?;
                    validate_direct_flags_with_policy(
                        &extra_cxxflags,
                        crate::flag_policy::FlagDialect::Clang,
                        source_root,
                        ctx.flag_policy,
                        "OTHER_CPLUSPLUSFLAGS",
                    )?;

                    let (emit_debug_info, _want_dsym) =
                        crate::pbxproj_build::debug_info_mode(pt, is_debug);
                    let objc_header_name = resolve_swift_objc_header_name(
                        pt,
                        pt.product_type == "com.apple.product-type.framework",
                    )?;
                    let needs_fw_staging = target_needs_framework_module_staging(pt);
                    let staged_underlying = if needs_fw_staging {
                        Some(stage_framework_underlying(pt, &target_work_dir)?)
                    } else {
                        None
                    };
                    let underlying_fw_dir = staged_underlying
                        .as_ref()
                        .filter(|s| s.has_modulemap)
                        .map(|s| s.fw_parent_dir.as_path());

                    // Step C: Compile Swift + C/ObjC `.o` files overlapped with SPM & sibling targets!
                    let buckets_before_app =
                        is_app_main.then(|| module_cache_bucket_names(shared_module_cache));
                    let t_compile = Instant::now();
                    let mut object_files: Vec<PathBuf> = Vec::new();
                    let mut const_values_files: Vec<PathBuf> = Vec::new();
                    let mut swift_source_files: Vec<PathBuf> = Vec::new();
                    let mut swift_compile_cwd: Option<PathBuf> = None;
                    let mut swiftmodule_dir: Option<PathBuf> = None;
                    let mut swiftmodule_abi_digest: Option<[u8; 32]> = None;
                    let mut swiftmodule_abi_pruned = false;
                    let mut swift_recompiled_this_build = false;
                    let mut generated_header_dir: Option<PathBuf> = None;
                    let mut compile_framework_dir: Option<PathBuf> = None;
                    let mut modulemap_path: Option<PathBuf> = None;
                    let mut staged_export: Option<StagedFrameworkStage> = None;
                    let mut swift_base_flags: Option<Vec<String>> = None;
                    let mut swift_inc_dir: Option<PathBuf> = None;
                    let mut swift_dep_search_args: Vec<String> = Vec::new();
                    let mut swift_header_and_bridge_args: Vec<String> = Vec::new();

                    type Stage1ExportPack = (
                        Option<StagedFrameworkStage>,
                        Option<PathBuf>,
                        Option<PathBuf>,
                    );
                    let pbx_iface_published = Arc::new(AtomicBool::new(false));
                    let stage_and_publish_pbx_iface =
                        |s1: SwiftStage1Interface, export_slot: &Mutex<Option<Stage1ExportPack>>| {
                            if !is_lib || pbx_iface_published.swap(true, Ordering::AcqRel) {
                                return;
                            }
                            let mut cf_dir: Option<PathBuf> = None;
                            let mut mm_path: Option<PathBuf> = None;
                            let mut st_opt: Option<StagedFrameworkStage> = None;
                            if needs_fw_staging {
                                if let Ok(st) = stage_framework_export(
                                    pt,
                                    &target_work_dir,
                                    s1.generated_header_dir.as_deref(),
                                    objc_header_name.as_deref(),
                                ) {
                                    cf_dir = Some(st.fw_parent_dir.clone());
                                    st_opt = Some(st);
                                }
                            } else if target_needs_static_module_staging(pt)
                                && let Ok(mm) = stage_static_library_module(
                                    pt,
                                    &target_work_dir,
                                    s1.generated_header_dir.as_deref(),
                                    objc_header_name.as_deref(),
                                ) {
                                    mm_path = mm;
                                }
                            let mut pub_hdrs = effective_header_dirs.clone();
                            if let Some(ref gh) = s1.generated_header_dir
                                && !pub_hdrs.contains(gh) {
                                    pub_hdrs.push(gh.clone());
                                }
                            *export_slot.lock().unwrap() =
                                Some((st_opt, cf_dir.clone(), mm_path.clone()));
                            let _ig = interfaces_ref.lock().unwrap();
                            pbx_smods_ref.lock().unwrap().insert(
                                pt.id.clone(),
                                PbxCompileInterface {
                                    module_name: pt.module_name.clone(),
                                    swiftmodule_dir: s1.swiftmodule_dir,
                                    swiftmodule_abi_digest: s1.swiftmodule_abi_digest,
                                    swiftmodule_abi_pruned: s1.swiftmodule_abi_pruned,
                                    recompiled_this_build: s1.recompiled_this_build,
                                    compile_framework_dir: cf_dir,
                                    modulemap_path: mm_path,
                                    generated_header_dir: s1.generated_header_dir,
                                    public_header_dirs: pub_hdrs,
                                },
                            );
                            iface_cv_ref.notify_all();
                        };

                    let stage1_export_slot: Mutex<Option<Stage1ExportPack>> = Mutex::new(None);
                    let mut c_family: Vec<&PbxSourceFile> = pt
                        .sources
                        .iter()
                        .filter(|s| s.language != SourceLanguage::Swift)
                        .collect();
                    c_family.extend(extra_generated_objc.iter());

                    let swift_files: Vec<&PbxSourceFile> = pt
                        .sources
                        .iter()
                        .filter(|s| s.language == SourceLanguage::Swift)
                        .collect();
                    let has_swift_work =
                        !swift_files.is_empty() || !extra_generated_swift.is_empty();
                    let overlap_c_with_swift = has_swift_work && !c_family.is_empty();

                    // When a target has both Swift and ObjC/C/C++ sources (e.g. `SignalServiceKit`,
                    // `WMF`, `Wikipedia`), start `c_family` on E-cores + spare P-cores the instant
                    // Swift Stage 1 publishes `<Target>-Swift.h` (or immediately at t=0 if no
                    // generated Swift header / framework export is needed) instead of waiting for
                    // all of Swift Stage 2 to finish.
                    type CStage1Gate = (Option<PathBuf>, Option<PathBuf>, Option<String>);
                    let initial_c_gate = if overlap_c_with_swift
                        && !is_lib
                        && objc_header_name.is_none()
                    {
                        Some(Some((None, None, None)))
                    } else {
                        None
                    };
                    let c_gate: (Mutex<Option<Option<CStage1Gate>>>, Condvar) =
                        (Mutex::new(initial_c_gate), Condvar::new());
                    let signal_c_gate = |payload: Option<CStage1Gate>| {
                        let mut g = c_gate.0.lock().unwrap();
                        if g.is_none() {
                            *g = Some(payload);
                            c_gate.1.notify_all();
                        }
                    };

                    let run_c_family_with_stage1 =
                        |c_gen_hdr: Option<PathBuf>,
                         c_cf_dir: Option<PathBuf>,
                         c_own_fw_mod: Option<String>|
                         -> Result<Vec<PathBuf>> {
                            if c_family.is_empty() {
                                return Ok(Vec::new());
                            }
                            let mut c_framework_dirs = Vec::new();
                            if let Some(own_fw_export) = c_cf_dir {
                                c_framework_dirs.push(own_fw_export);
                            }
                            for fw_dir in &dep_framework_dirs {
                                if !c_framework_dirs.contains(fw_dir) {
                                    c_framework_dirs.push(fw_dir.clone());
                                }
                            }
                            let hdr_fps = compute_c_target_hdr_fingerprints(
                                &effective_header_dirs,
                                c_gen_hdr.as_deref(),
                                &c_framework_dirs,
                                &dep_modulemaps,
                                &resolved_xcframeworks,
                                pt.prefix_header.as_deref(),
                                source_root,
                                hdr_dir_cache,
                                stat_cache,
                            )?;
                            let mut xcf_clang_flags = Vec::new();
                            for xcf in &resolved_xcframeworks {
                                xcf_clang_flags.extend(xcf.compiler_flags_clang());
                            }
                            let pbx_c_ctx = pbx_actool_ctx
                                .with_cache_dir(cache_dir)
                                .with_global_cache_dir(None);
                            let shared_c_norm = build_shared_c_dep_normalizer(
                                source_root,
                                Some(work_root),
                                &pbx_c_ctx,
                            );
                            c_family
                                .par_iter()
                                .map(|src| -> Result<PathBuf> {
                                    if !src.compiler_flags.is_empty() {
                                        validate_direct_flags_with_policy(
                                            &src.compiler_flags,
                                            crate::flag_policy::FlagDialect::Clang,
                                            source_root,
                                            pbx_c_ctx.flag_policy,
                                            "COMPILER_FLAGS",
                                        )?;
                                    }
                                    let (flags, unhashed, hdr_fp) = build_c_source_compile_args(
                                        &CSourceCompileArgsSpec {
                                            target: pt,
                                            src,
                                            triple: &target_triple,
                                            sdk_path: &tc.sdk_path,
                                            is_debug,
                                            is_appex,
                                            emit_debug_info,
                                            source_root,
                                            shared_module_cache,
                                            generated_hdr_dir: c_gen_hdr.as_deref(),
                                            effective_header_dirs: &effective_header_dirs,
                                            framework_dirs: &c_framework_dirs,
                                            dep_modulemaps: &dep_modulemaps,
                                            own_framework_module_name: c_own_fw_mod.as_deref(),
                                            extra_c_defs: &extra_c_defs,
                                            extra_cflags: &extra_cflags,
                                            extra_cxxflags: &extra_cxxflags,
                                            xcf_clang_flags: &xcf_clang_flags,
                                            extra_pre_flags: &[],
                                            hdr_fps: &hdr_fps,
                                        },
                                    );
                                    let _permit = if is_app_main {
                                        budget_ref.acquire_tier(1, 1)
                                    } else {
                                        budget_ref.acquire_c_slot()
                                    };
                                    compile_c_file_cached_direct(
                                        &CCompileSpec {
                                            src: &src.path,
                                            source_root,
                                            work_root: Some(work_root),
                                            flags: &flags,
                                            unhashed_flags: &unhashed,
                                            hdr_fingerprint: &hdr_fp,
                                            use_global_cache: false,
                                            normalizer: shared_c_norm.clone(),
                                        },
                                        &pbx_c_ctx,
                                    )
                                })
                                .collect::<Result<Vec<_>>>()
                        };

                    let c_objs_overlapped: Result<Vec<PathBuf>> = std::thread::scope(|c_scope| {
                        let c_handle = overlap_c_with_swift.then(|| {
                            c_scope.spawn(|| -> Result<Vec<PathBuf>> {
                                let ready_payload = {
                                    let mut g = c_gate.0.lock().unwrap();
                                    loop {
                                        if let Some(val) = g.take() {
                                            break val;
                                        }
                                        g = c_gate.1.wait(g).unwrap();
                                    }
                                };
                                let Some((c_gen_hdr, c_cf_dir, c_own_fw_mod)) = ready_payload
                                else {
                                    return Ok(Vec::new());
                                };
                                run_c_family_with_stage1(c_gen_hdr, c_cf_dir, c_own_fw_mod)
                            })
                        });

                        let swift_phase_res: Result<()> = (|| -> Result<()> {
                            if has_swift_work {
                                let btier = if is_app_main { 0usize } else { 1usize };
                                let max_j = effective_jobs();
                                let need_s1_cb = is_lib || overlap_c_with_swift;
                                let swift_out = compile_swift_target_direct_with_callback(
                                    &SwiftTargetCompileSpec {
                                        target: pt,
                                        swift_files: &swift_files,
                                        extra_generated_swift: &extra_generated_swift,
                                        source_root,
                                        target_work_dir: &target_work_dir,
                                        triple: &target_triple,
                                        is_debug,
                                        is_appex,
                                        emit_debug_info,
                                        emit_module: is_lib,
                                        objc_header_name: objc_header_name.as_deref(),
                                        effective_header_dirs: &effective_header_dirs,
                                        dep_swiftmodules: &dep_swiftmodules,
                                        dep_modulemaps: &dep_modulemaps,
                                        dep_framework_dirs: &dep_framework_dirs,
                                        underlying_framework_dir: underlying_fw_dir,
                                        resolved_xcframeworks: &resolved_xcframeworks,
                                        host_plugin_flags,
                                        target_macro_plugins: &target_macro_plugins,
                                        extra_c_defs: &extra_c_defs,
                                        jobs_override: Some(max_j),
                                        budget_tier: btier,
                                        has_recompiled_abi_pruned_dep,
                                    },
                                    &pbx_actool_ctx,
                                    need_s1_cb.then_some(|s1: SwiftStage1Interface| {
                                        let gen_hdr_for_c = s1.generated_header_dir.clone();
                                        if is_lib {
                                            stage_and_publish_pbx_iface(s1, &stage1_export_slot);
                                        }
                                        if overlap_c_with_swift {
                                            let (cf_for_c, own_mod_for_c) = {
                                                let g = stage1_export_slot.lock().unwrap();
                                                if let Some((ref st_opt, ref cf_dir, _)) = *g {
                                                    let own_m = st_opt
                                                        .as_ref()
                                                        .filter(|s| s.has_modulemap)
                                                        .map(|_| pt.module_name.clone());
                                                    (cf_dir.clone(), own_m)
                                                } else {
                                                    (None, None)
                                                }
                                            };
                                            signal_c_gate(Some((
                                                gen_hdr_for_c,
                                                cf_for_c,
                                                own_mod_for_c,
                                            )));
                                        }
                                    }),
                                )?;
                                object_files.extend(swift_out.object_files);
                                const_values_files = swift_out.const_values_files;
                                swift_source_files = swift_out.swift_source_files;
                                swift_compile_cwd = Some(swift_out.compile_cwd);
                                swiftmodule_dir = swift_out.swiftmodule_dir;
                                swiftmodule_abi_digest = swift_out.swiftmodule_abi_digest;
                                swiftmodule_abi_pruned = swift_out.swiftmodule_abi_pruned;
                                swift_recompiled_this_build = swift_out.recompiled_this_build;
                                generated_header_dir = swift_out.generated_header_dir;
                                swift_base_flags = Some(swift_out.base_flags);
                                swift_inc_dir = Some(swift_out.inc_dir);
                                swift_dep_search_args = swift_out.dep_search_args;
                                swift_header_and_bridge_args = swift_out.header_and_bridge_args;
                            }

                            if let Some((st_opt, cf_dir, mm_path)) =
                                stage1_export_slot.lock().unwrap().take()
                            {
                                staged_export = st_opt;
                                compile_framework_dir = cf_dir;
                                modulemap_path = mm_path;
                            } else if is_lib && !pbx_iface_published.swap(true, Ordering::AcqRel) {
                                if needs_fw_staging {
                                    let st = stage_framework_export(
                                        pt,
                                        &target_work_dir,
                                        generated_header_dir.as_deref(),
                                        objc_header_name.as_deref(),
                                    )?;
                                    compile_framework_dir = Some(st.fw_parent_dir.clone());
                                    staged_export = Some(st);
                                } else if target_needs_static_module_staging(pt) {
                                    modulemap_path = stage_static_library_module(
                                        pt,
                                        &target_work_dir,
                                        generated_header_dir.as_deref(),
                                        objc_header_name.as_deref(),
                                    )?;
                                }
                                let mut pub_hdrs = effective_header_dirs.clone();
                                if let Some(ref gh) = generated_header_dir
                                    && !pub_hdrs.contains(gh) {
                                        pub_hdrs.push(gh.clone());
                                    }
                                let _ig = interfaces_ref.lock().unwrap();
                                pbx_smods_ref.lock().unwrap().insert(
                                    pt.id.clone(),
                                    PbxCompileInterface {
                                        module_name: pt.module_name.clone(),
                                        swiftmodule_dir: swiftmodule_dir.clone(),
                                        swiftmodule_abi_digest,
                                        swiftmodule_abi_pruned,
                                        recompiled_this_build: swift_recompiled_this_build,
                                        compile_framework_dir: compile_framework_dir.clone(),
                                        modulemap_path: modulemap_path.clone(),
                                        generated_header_dir: generated_header_dir.clone(),
                                        public_header_dirs: pub_hdrs,
                                    },
                                );
                                iface_cv_ref.notify_all();
                            }
                            Ok(())
                        })();

                        if overlap_c_with_swift {
                            if swift_phase_res.is_ok() {
                                let own_m = staged_export
                                    .as_ref()
                                    .filter(|s| s.has_modulemap)
                                    .map(|_| pt.module_name.clone());
                                signal_c_gate(Some((
                                    generated_header_dir.clone(),
                                    compile_framework_dir.clone(),
                                    own_m,
                                )));
                            } else {
                                signal_c_gate(None);
                            }
                        }

                        let c_res = if let Some(ch) = c_handle {
                            ch.join().unwrap_or_else(|_| {
                                Err(anyhow::anyhow!("ObjC/C compile thread panicked"))
                            })
                        } else if !c_family.is_empty() && swift_phase_res.is_ok() {
                            let own_m = staged_export
                                .as_ref()
                                .filter(|s| s.has_modulemap)
                                .map(|_| pt.module_name.clone());
                            run_c_family_with_stage1(
                                generated_header_dir.clone(),
                                compile_framework_dir.clone(),
                                own_m,
                            )
                        } else {
                            Ok(Vec::new())
                        };
                        swift_phase_res?;
                        c_res
                    });
                    object_files.extend(c_objs_overlapped?);
                    if !has_swift_work {
                        counters.record_target_completed(Some(&pt.name));
                    }
                    let compile_ms = t_compile.elapsed().as_millis() as u64;
                    let module_cache_buckets_built = buckets_before_app.map(|before| {
                        module_cache_bucket_names(shared_module_cache)
                            .difference(&before)
                            .count()
                    });
                    let compile_end_ms = spm_phase_start.elapsed().as_secs_f64() * 1000.0;
                    let compile_start_ms = (compile_end_ms - compile_ms as f64).max(0.0);
                    let mut post_script_span: Option<(f64, u64)> = None;
                    if trusted_scripts
                        && pt
                            .shell_script_phases
                            .iter()
                            .any(|p| p.stage == crate::pbxproj_build::PbxScriptStage::PostCompile)
                    {
                        fs::create_dir_all(&products_dir)?;
                        fs::create_dir_all(&script_bundle_dir)?;
                        let s_start_ms = spm_phase_start.elapsed().as_secs_f64() * 1000.0;
                        let t_sc = Instant::now();
                        let post_out = run_trusted_shell_script_phases(
                            &pt.shell_script_phases,
                            crate::pbxproj_build::PbxScriptStage::PostCompile,
                            &ScriptPhaseEnv {
                                target: pt,
                                source_root,
                                target_work_dir: &target_work_dir,
                                products_dir: &products_dir,
                                bundle_dir: &script_bundle_dir,
                                bundle_rel_name: &script_bundle_rel,
                                bundle_id: &script_bundle_id,
                                configuration,
                                is_archive: generate_dsyms,
                                tc,
                                script_env,
                            },
                            &pbx_actool_ctx,
                        )?;
                        let s_ms = t_sc.elapsed().as_millis() as u64;
                        if post_out.any_executed && s_ms > 5 {
                            post_script_span = Some((s_start_ms, s_ms));
                        }
                    }
                    {
                        let mut spans_g = extra_spans_ref.lock().unwrap();
                        if let Some((s_start, s_ms)) = pre_script_span {
                            spans_g.push(xcloom_core::trace::BuildTraceSpan {
                                id: String::new(),
                                name: format!("Script (pre-compile) {}", pt.module_name),
                                category: "other".to_string(),
                                target: pt.module_name.clone(),
                                file: None,
                                start_ms: s_start,
                                duration_ms: s_ms as f64,
                                cached: false,
                                lane: 0,
                                max_rss_bytes: None,
                                cpu_time_ms: None,
                            });
                        }
                        if assets_ms > 0 {
                            spans_g.push(xcloom_core::trace::BuildTraceSpan {
                                id: String::new(),
                                name: format!("Compile assets {}", pt.module_name),
                                category: "resource".to_string(),
                                target: pt.module_name.clone(),
                                file: None,
                                start_ms: assets_start_ms,
                                duration_ms: assets_ms as f64,
                                cached: false,
                                lane: 0,
                                max_rss_bytes: None,
                                cpu_time_ms: None,
                            });
                        }
                        let is_cached_compile =
                            !swift_recompiled_this_build && !swift_source_files.is_empty();
                        if compile_ms > 0 || is_cached_compile {
                            spans_g.push(xcloom_core::trace::BuildTraceSpan {
                                id: String::new(),
                                name: if is_cached_compile {
                                    format!("Cached {}", pt.module_name)
                                } else {
                                    format!("Compile {}", pt.module_name)
                                },
                                category: "compile-swift".to_string(),
                                target: pt.module_name.clone(),
                                file: None,
                                start_ms: compile_start_ms,
                                duration_ms: (compile_ms as f64).max(0.1),
                                cached: is_cached_compile,
                                lane: 0,
                                max_rss_bytes: None,
                                cpu_time_ms: None,
                            });
                        }
                        if let Some((s_start, s_ms)) = post_script_span {
                            spans_g.push(xcloom_core::trace::BuildTraceSpan {
                                id: String::new(),
                                name: format!("Script (post-compile) {}", pt.module_name),
                                category: "other".to_string(),
                                target: pt.module_name.clone(),
                                file: None,
                                start_ms: s_start,
                                duration_ms: s_ms as f64,
                                cached: false,
                                lane: 0,
                                max_rss_bytes: None,
                                cpu_time_ms: None,
                            });
                        }
                    }
                    if direct_profile_enabled() {
                        eprintln!(
                            "[direct-profile] xcode_overlapped target={} wait_iface={}ms assets={}ms compile={}ms end={}ms",
                            pt.module_name,
                            wait_ms,
                            assets_ms,
                            compile_ms,
                            spm_phase_start.elapsed().as_millis()
                        );
                    }

                    Ok(PrecompiledPbxTarget {
                        object_files,
                        const_values_files,
                        swift_source_files,
                        swift_compile_cwd,
                        swiftmodule_dir,
                        swiftmodule_abi_digest,
                        swiftmodule_abi_pruned,
                        swift_recompiled_this_build,
                        generated_hdr_dir: generated_header_dir,
                        compile_framework_dir,
                        modulemap_path,
                        swift_base_flags,
                        swift_inc_dir,
                        swift_dep_search_args,
                        swift_header_and_bridge_args,
                        extra_generated_swift,
                        compile_ms,
                        assets_ms,
                        module_cache_buckets_built,
                    })
                })();
                match res {
                    Ok(pc) => {
                        let sm = pc.swiftmodule_dir.clone();
                        let abi_dig = pc.swiftmodule_abi_digest;
                        let abi_pruned = pc.swiftmodule_abi_pruned;
                        let recomp = pc.swift_recompiled_this_build;
                        let cf_dir = pc.compile_framework_dir.clone();
                        let mm_path = pc.modulemap_path.clone();
                        let gen_hdr = pc.generated_hdr_dir.clone();
                        precomp_ref.lock().unwrap().insert(pt.id.clone(), pc);
                        {
                            let _ig = interfaces_ref.lock().unwrap();
                            let mut xg = pbx_smods_ref.lock().unwrap();
                            xg.entry(pt.id.clone()).or_insert(PbxCompileInterface {
                                module_name: pt.module_name.clone(),
                                swiftmodule_dir: sm,
                                swiftmodule_abi_digest: abi_dig,
                                swiftmodule_abi_pruned: abi_pruned,
                                recompiled_this_build: recomp,
                                compile_framework_dir: cf_dir,
                                modulemap_path: mm_path,
                                generated_header_dir: gen_hdr,
                                public_header_dirs: pt.header_search_dirs.clone(),
                            });
                            iface_cv_ref.notify_all();
                        }
                    }
                Err(e) => {
                    if !failed_ref.load(Ordering::Acquire) {
                        err_ref(e);
                    }
                }
            }
        });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }

    let mut recs = prof_records.into_inner().unwrap();
    let max_spm_rec_end = recs.iter().map(|r| r.end_ms).max().unwrap_or(0);
    let spm_only_ms = spm_targets_end_ms
        .load(Ordering::Acquire)
        .max(max_spm_rec_end);
    let extra_spans = extra_trace_spans.into_inner().unwrap();
    let trace_spans = build_spm_trace_spans(&recs, extra_spans);

    if direct_profile_enabled() {
        let total_spm_ms = spm_phase_start.elapsed().as_millis() as u64;
        let sum_plugin: u64 = recs.iter().map(|r| r.plugin_ms).sum();
        let sum_res: u64 = recs.iter().map(|r| r.res_ms).sum();
        let sum_c: u64 = recs.iter().map(|r| r.c_ms).sum();
        let sum_emit: u64 = recs.iter().map(|r| r.emit_ms).sum();
        let sum_codegen: u64 = recs.iter().map(|r| r.codegen_ms).sum();
        let sum_ar: u64 = recs.iter().map(|r| r.ar_ms).sum();
        let sum_cas: u64 = recs.iter().map(|r| r.cas_ms).sum();
        eprintln!(
        "[direct-profile] spm_summary wall_ms={total_spm_ms} targets={} sum_plugin={sum_plugin} sum_res={sum_res} sum_c={sum_c} sum_emit={sum_emit} sum_codegen={sum_codegen} sum_ar={sum_ar} sum_cas={sum_cas}",
        recs.len()
    );
        recs.sort_by(|a, b| {
            let da = a.end_ms.saturating_sub(a.start_ms + a.wait_iface_ms);
            let db = b.end_ms.saturating_sub(b.start_ms + b.wait_iface_ms);
            db.cmp(&da)
        });
        let show_all = std::env::var_os("XCLOOM_DIRECT_PROFILE_ALL").is_some();
        let active_limit = if show_all { recs.len() } else { 25 };
        eprintln!("[direct-profile] spm_top25_active:");
        for r in recs.iter().take(active_limit) {
            let active = r.end_ms.saturating_sub(r.start_ms + r.wait_iface_ms);
            eprintln!(
            "  {:<28} active={:6}ms end={:6}ms wait_dep={:5}ms emit_w={:5}ms emit={:5}ms cg_w={:5}ms cg={:6}ms c={:6}ms res={:4}ms plug={:4}ms ar={:4}ms cas={:4}ms sw={:3} cf={:3} leaf={} mode={} slots={}",
            r.name, active, r.end_ms, r.wait_iface_ms, r.emit_wait_ms, r.emit_ms,
            r.codegen_wait_ms, r.codegen_ms, r.c_ms, r.res_ms, r.plugin_ms, r.ar_ms, r.cas_ms,
            r.swift_files, r.c_files, r.is_leaf, r.mode, r.slots
        );
        }
        recs.sort_by_key(|a| std::cmp::Reverse(a.end_ms));
        let tail_limit = if show_all { recs.len() } else { 20 };
        eprintln!("[direct-profile] spm_top20_tail_end_ms:");
        for r in recs.iter().take(tail_limit) {
            let active = r.end_ms.saturating_sub(r.start_ms + r.wait_iface_ms);
            eprintln!(
            "  {:<28} end={:6}ms start={:5}ms wait_dep={:5}ms active={:6}ms emit={:5}ms cg={:6}ms c={:6}ms sw={:3} cf={:3} leaf={} mode={} slots={}",
                r.name, r.end_ms, r.start_ms, r.wait_iface_ms, active, r.emit_ms, r.codegen_ms, r.c_ms,
                r.swift_files, r.c_files, r.is_leaf, r.mode, r.slots
            );
        }
    }

    Ok(CompiledSpmGraphOut {
        graph,
        built_targets: built.into_inner().unwrap(),
        precompiled_pbx: precompiled_pbx.into_inner().unwrap(),
        trace_spans,
        spm_only_ms,
    })
}

fn build_spm_trace_spans(
    recs: &[SpmTargetProfile],
    mut extra: Vec<xcloom_core::trace::BuildTraceSpan>,
) -> Vec<xcloom_core::trace::BuildTraceSpan> {
    let mut spans = Vec::with_capacity(recs.len() * 2 + extra.len());
    spans.append(&mut extra);
    for r in recs {
        let active_start = (r.start_ms + r.wait_iface_ms) as f64;
        let end_ms = (r.end_ms as f64).max(active_start + 0.1);
        if r.mode == "hit" || r.mode == "abi-pruned" {
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: if r.mode == "abi-pruned" {
                    format!("ABI-pruned {}", r.name)
                } else {
                    format!("Cached {}", r.name)
                },
                category: "compile-swift".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: active_start,
                duration_ms: (end_ms - active_start).max(0.1),
                cached: true,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            continue;
        }
        let mut cursor = active_start;
        let before_count = spans.len();
        if r.plugin_ms > 0 {
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Plugin {}", r.name),
                category: "script".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: cursor,
                duration_ms: r.plugin_ms as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            cursor += r.plugin_ms as f64;
        }
        if r.res_ms > 0 {
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Resources {}", r.name),
                category: "resource".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: cursor,
                duration_ms: r.res_ms as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            cursor += r.res_ms as f64;
        }
        if r.c_ms > 0 {
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Compile C/ObjC {}", r.name),
                category: "compile-c".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: cursor,
                duration_ms: r.c_ms as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            cursor += r.c_ms as f64;
        }
        cursor += r.emit_wait_ms as f64;
        if r.emit_ms > 0 {
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Emit module {}", r.name),
                category: "compile-swift".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: cursor,
                duration_ms: r.emit_ms as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            cursor += r.emit_ms as f64;
        }
        let ar_cas = r.ar_ms + r.cas_ms;
        let codegen_budget_end = (end_ms - ar_cas as f64).max(active_start);
        cursor += r.codegen_wait_ms as f64;
        if r.codegen_ms > 0 {
            let cg_dur = (r.codegen_ms as f64).min((codegen_budget_end - active_start).max(0.1));
            let cg_start = cursor
                .min((codegen_budget_end - cg_dur).max(active_start))
                .max(active_start);
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Compile Swift {}", r.name),
                category: "compile-swift".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: cg_start,
                duration_ms: cg_dur,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
            cursor = (cg_start + cg_dur).min(codegen_budget_end);
        }
        if ar_cas > 0 {
            let ar_start = cursor.min((end_ms - ar_cas as f64).max(active_start));
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Archive & CAS {}", r.name),
                category: "link".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: ar_start,
                duration_ms: ar_cas as f64,
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
        }
        if spans.len() == before_count {
            spans.push(xcloom_core::trace::BuildTraceSpan {
                id: String::new(),
                name: format!("Build {}", r.name),
                category: "compile-swift".to_string(),
                target: r.name.clone(),
                file: None,
                start_ms: active_start,
                duration_ms: (end_ms - active_start).max(0.1),
                cached: false,
                lane: 0,
                max_rss_bytes: None,
                cpu_time_ms: None,
            });
        }
    }
    spans
}

/// Interface-only dependency metadata published as soon as a C target's `module.modulemap` is
/// synthesized OR a Swift target's `-emit-module` finishes — unblocking downstream Swift targets
/// immediately without waiting for upstream object codegen or archiving.
#[derive(Debug, Clone)]
pub(super) struct SpmInterfaceInfo {
    pub(super) module_name: String,
    pub(super) swiftmodule_dir: Option<PathBuf>,
    pub(super) swiftmodule_digest: Option<[u8; 32]>,
    pub(super) abi_pruned: bool,
    pub(super) recompiled_this_build: bool,
    pub(super) public_headers_dir: Option<PathBuf>,
    pub(super) modulemap_path: Option<PathBuf>,
    pub(super) macro_plugins: Vec<CompiledHostMacroPlugin>,
    pub(super) xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(super) linker_frameworks: Vec<String>,
    pub(super) linker_libraries: Vec<String>,
    pub(super) has_cxx: bool,
}

pub(super) fn collect_transitive_spm_interfaces(
    spec: &ResolvedSpmTarget,
    graph: &FullSpmGraph,
    ifaces: &BTreeMap<String, SpmInterfaceInfo>,
) -> Vec<SpmInterfaceInfo> {
    let mut visited = BTreeSet::new();
    let mut out = Vec::new();
    fn dfs(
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
                dfs(dk, graph, ifaces, visited, out);
            }
        }
        if let Some(info) = ifaces.get(key) {
            out.push(info.clone());
        }
    }
    for dk in &spec.dependency_keys {
        dfs(dk, graph, ifaces, &mut visited, &mut out);
    }
    out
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

pub(super) fn normalize_header_dir_label(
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
pub(super) fn fingerprint_header_dirs_memoized_with_repo_root(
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
pub(super) fn fingerprint_header_dirs_memoized(
    dirs: &[PathBuf],
    package_root: &Path,
    cache: &Mutex<BTreeMap<PathBuf, [u8; 32]>>,
    stat_cache: &StatHashCache,
) -> [u8; 32] {
    fingerprint_header_dirs_memoized_with_repo_root(dirs, package_root, None, cache, stat_cache)
}

pub(super) fn verify_spm_out_dir(dir: &Path, meta: &CachedSpmTargetMeta) -> bool {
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

pub(super) struct SpmArtifactExtras {
    pub(super) macro_plugins: Vec<CompiledHostMacroPlugin>,
    pub(super) xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(super) linker_frameworks: Vec<String>,
    pub(super) linker_libraries: Vec<String>,
    pub(super) hot_entry: Option<DirectHotTargetEntry>,
}

pub(super) fn spm_artifact_from_dir(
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
    })
}

/// Load the transitive SwiftPM dependency graph (disk-cached `dump-package` when trusted, or
/// confined pure-Rust local manifest parsing when untrusted).
pub(super) fn load_app_spm_graph(
    tc: &MacosDirectToolchain,
    opts: &MacosDirectBuildOptions,
    source_root: &Path,
    spm_seed_locals: &[PathBuf],
    spm_seed_remotes: &[String],
    spm_seed_products: &[(Option<String>, String)],
    is_debug: bool,
) -> Result<FullSpmGraph> {
    if opts.allow_untrusted_plugins {
        return load_full_spm_graph(
            &tc.swift_bin,
            &tc.developer_dir,
            &tc.swift_version,
            &opts.cache_dir,
            opts.global_cache_dir.as_deref(),
            source_root,
            spm_seed_locals,
            spm_seed_remotes,
            spm_seed_products,
            &opts.cloned_source_packages_dirs,
            opts.platform,
            is_debug,
            opts.allow_untrusted_plugins,
        );
    }
    let mut g = FullSpmGraph::default();
    for ldir in spm_seed_locals {
        let parsed = parse_spm_package_manifest_confined(ldir, source_root, None)?;
        let id = normalize_spm_identity(&parsed.package_name);
        for prod in &parsed.products {
            let tkeys: Vec<String> = prod
                .targets
                .iter()
                .map(|tn| format!("{id}::{tn}"))
                .collect();
            g.scoped_products
                .insert((id.clone(), prod.name.clone()), tkeys.clone());
            g.products_by_name.insert(prod.name.clone(), tkeys);
        }
        for t in parsed.targets {
            let k = format!("{id}::{}", t.name);
            let dep_keys: Vec<String> = t
                .dependencies
                .iter()
                .map(|d| format!("{id}::{d}"))
                .collect();
            g.targets.insert(
                k.clone(),
                ResolvedSpmTarget {
                    key: k,
                    package_identity: id.clone(),
                    package_name: parsed.package_name.clone(),
                    package_root: parsed.root_dir.clone(),
                    name: t.name.clone(),
                    module_name: t.module_name.clone(),
                    target_type: SpmTargetType::Regular,
                    target_dir: t.target_dir,
                    public_headers_dir: t.public_headers_dir,
                    sources: t.sources,
                    resources: t.resources,
                    copy_resources: Vec::new(),
                    core_data_models: Vec::new(),
                    core_data_mapping_models: Vec::new(),
                    dependency_keys: dep_keys,
                    plugin_usages: Vec::new(),
                    swift_language_mode: "5".into(),
                    deployment_target: None,
                    package_access: true,
                    swift_flags: Vec::new(),
                    c_flags: Vec::new(),
                    cxx_flags: Vec::new(),
                    c_language_standard: None,
                    cxx_language_standard: None,
                    linker_frameworks: Vec::new(),
                    linker_libraries: Vec::new(),
                    binary_xcframework_path: None,
                    system_modulemap_path: None,
                    header_search_dirs: t.header_search_dirs,
                },
            );
        }
    }
    Ok(g)
}

/// Identify Xcode targets that must skip overlapped Phase-2 precompilation and run strictly in
/// topological order during Phase 3 (plus all non-appex downstream targets transitively depending
/// on them).
///
/// Frameworks, static libraries, project headers, and transitive SwiftPM product consumers ARE
/// compiled overlapped inside Phase 2 with Stage-1 interface pipelining (`PbxCompileInterface`).
/// Deferral propagates only across compile-time non-appex dependencies (an app never imports an
/// embedded `.appex` at compile time).
pub(super) fn compute_deferred_overlapped_pbx_ids<'a>(
    pbx_targets: &[&'a ResolvedPbxTarget],
    delegated_target_ids: &BTreeSet<String>,
    trusted_scripts: bool,
) -> BTreeSet<&'a str> {
    let pbx_by_id: BTreeMap<&str, &ResolvedPbxTarget> =
        pbx_targets.iter().map(|t| (t.id.as_str(), *t)).collect();
    let script_needs_linked_dep_products = |t: &ResolvedPbxTarget| -> bool {
        let has_non_appex_dep = t.dependency_target_ids.iter().any(|did| {
            pbx_by_id
                .get(did.as_str())
                .is_some_and(|dep| !dep.is_app_extension())
        });
        if !has_non_appex_dep {
            return false;
        }
        t.shell_script_phases.iter().any(|p| {
            if !matches!(
                p.stage,
                crate::pbxproj_build::PbxScriptStage::PreCompile
                    | crate::pbxproj_build::PbxScriptStage::PostCompile
            ) {
                return false;
            }
            let touches_products = |s: &str| {
                s.contains("BUILT_PRODUCTS_DIR")
                    || s.contains("TARGET_BUILD_DIR")
                    || s.contains("CONFIGURATION_BUILD_DIR")
                    || s.contains("FRAMEWORKS_FOLDER_PATH")
            };
            touches_products(&p.shell_script)
                || p.input_paths.iter().any(|s| touches_products(s))
                || p.output_paths.iter().any(|s| touches_products(s))
        })
    };
    let mut deferred_pbx_ids: BTreeSet<&str> = pbx_targets
        .iter()
        .filter(|t| {
            t.product_type == crate::unsupported::PRODUCT_TYPE_AGGREGATE
                || t.product_type == crate::pbxproj_build::PRODUCT_TYPE_LEGACY
                || delegated_target_ids.contains(&t.id)
                || !t.intent_definitions.is_empty()
                || !t.ml_models.is_empty()
                || !t.build_rules.is_empty()
                || (trusted_scripts && script_needs_linked_dep_products(t))
        })
        .map(|t| t.id.as_str())
        .collect();
    loop {
        let mut grew = false;
        for t in pbx_targets {
            if !deferred_pbx_ids.contains(t.id.as_str())
                && t.dependency_target_ids.iter().any(|did| {
                    deferred_pbx_ids.contains(did.as_str())
                        && pbx_by_id
                            .get(did.as_str())
                            .is_none_or(|dep| !dep.is_app_extension())
                })
            {
                deferred_pbx_ids.insert(t.id.as_str());
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    deferred_pbx_ids
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pbxproj_build::PbxSwiftPackageProductDep;

    fn bare_pbx_target(id: &str, product_type: &str) -> ResolvedPbxTarget {
        ResolvedPbxTarget {
            id: id.into(),
            name: id.into(),
            product_name: id.into(),
            module_name: id.into(),
            bundle_id: format!("io.xcloom.{id}"),
            product_type: product_type.into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: None,
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            infoplist_file: None,
            info_plist_properties: plist::Dictionary::new(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            prefix_header: None,
            modulemap_file: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            build_settings: BTreeMap::new(),
            sources: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: Vec::new(),
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            header_search_dirs: Vec::new(),
            system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            xcframeworks: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: Vec::new(),
            shell_script_phases: Vec::new(),
            settings_diagnostics: Vec::new(),
        }
    }

    #[test]
    fn overlapped_precompile_defers_layer1_delegated_legacy_project_headers_and_transitive_spm_deps(
    ) {
        let plain = bare_pbx_target("PLAIN", "com.apple.product-type.framework");
        let mut with_intents = bare_pbx_target("INTENTS", "com.apple.product-type.framework");
        with_intents
            .intent_definitions
            .push(PathBuf::from("App.intentdefinition"));
        let mut with_ml = bare_pbx_target("ML", "com.apple.product-type.framework");
        with_ml.ml_models.push(PathBuf::from("Model.mlmodel"));
        let mut with_proj_hdr = bare_pbx_target("PROJHDR", "com.apple.product-type.framework");
        with_proj_hdr
            .project_headers
            .push(PathBuf::from("Internal.h"));
        let legacy = bare_pbx_target("LEGACY", crate::pbxproj_build::PRODUCT_TYPE_LEGACY);
        let delegated = bare_pbx_target("DELEGATED", "com.apple.product-type.framework");
        let mut spm_owner = bare_pbx_target("SPM_OWNER", "com.apple.product-type.framework");
        spm_owner
            .swift_package_products
            .push(PbxSwiftPackageProductDep {
                product_name: "Kit".into(),
                package_identity: Some("kit".into()),
                package_dir: None,
                remote_url: None,
            });
        let mut spm_consumer =
            bare_pbx_target("SPM_CONSUMER", "com.apple.product-type.application");
        spm_consumer.dependency_target_ids.push("SPM_OWNER".into());
        let mut downstream_of_delegated =
            bare_pbx_target("DOWNSTREAM", "com.apple.product-type.application");
        downstream_of_delegated
            .dependency_target_ids
            .push("DELEGATED".into());

        let mut safe_script_app =
            bare_pbx_target("SAFE_SCRIPT_APP", "com.apple.product-type.application");
        safe_script_app
            .shell_script_phases
            .push(crate::pbxproj_build::PbxShellScriptPhase {
                name: "Generate Strings".into(),
                shell_path: "/bin/sh".into(),
                shell_script: "echo gen".into(),
                input_paths: Vec::new(),
                output_paths: Vec::new(),
                input_file_list_paths: Vec::new(),
                output_file_list_paths: Vec::new(),
                stage: crate::pbxproj_build::PbxScriptStage::PreCompile,
                based_on_dependency_analysis: false,
                run_only_for_deployment_postprocessing: false,
            });
        let mut prod_script_app =
            bare_pbx_target("PROD_SCRIPT_APP", "com.apple.product-type.application");
        prod_script_app
            .dependency_target_ids
            .push("SPM_OWNER".into());
        prod_script_app
            .shell_script_phases
            .push(crate::pbxproj_build::PbxShellScriptPhase {
                name: "Inspect Dep Product".into(),
                shell_path: "/bin/sh".into(),
                shell_script: "ls \"$BUILT_PRODUCTS_DIR\"".into(),
                input_paths: Vec::new(),
                output_paths: Vec::new(),
                input_file_list_paths: Vec::new(),
                output_file_list_paths: Vec::new(),
                stage: crate::pbxproj_build::PbxScriptStage::PreCompile,
                based_on_dependency_analysis: false,
                run_only_for_deployment_postprocessing: false,
            });

        let all = vec![
            &plain,
            &with_intents,
            &with_ml,
            &with_proj_hdr,
            &legacy,
            &delegated,
            &spm_owner,
            &spm_consumer,
            &downstream_of_delegated,
            &safe_script_app,
            &prod_script_app,
        ];
        let mut delegated_ids = BTreeSet::new();
        delegated_ids.insert("DELEGATED".to_string());

        let deferred = compute_deferred_overlapped_pbx_ids(&all, &delegated_ids, true);
        assert!(!deferred.contains("PLAIN"));
        assert!(!deferred.contains("PROJHDR"));
        assert!(!deferred.contains("SPM_OWNER"));
        assert!(!deferred.contains("SPM_CONSUMER"));
        assert!(!deferred.contains("SAFE_SCRIPT_APP"));
        for expected in [
            "INTENTS",
            "ML",
            "LEGACY",
            "DELEGATED",
            "DOWNSTREAM",
            "PROD_SCRIPT_APP",
        ] {
            assert!(
                deferred.contains(expected),
                "expected {expected} to be deferred from overlapped precompile; got {deferred:?}"
            );
        }
    }

    #[test]
    fn collect_needed_spm_targets_skips_host_only_macro_dependencies_unless_regular_target_uses_them(
    ) {
        let mk_target = |key: &str, ty: SpmTargetType, deps: &[&str]| ResolvedSpmTarget {
            key: key.into(),
            package_identity: "pkg".into(),
            package_name: "Pkg".into(),
            package_root: PathBuf::from("/tmp/pkg"),
            name: key.into(),
            module_name: key.into(),
            target_type: ty,
            target_dir: PathBuf::from("/tmp/pkg/Sources"),
            public_headers_dir: None,
            sources: Vec::new(),
            resources: Vec::new(),
            copy_resources: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            dependency_keys: deps.iter().map(|s| (*s).to_string()).collect(),
            plugin_usages: Vec::new(),
            swift_language_mode: "5".into(),
            deployment_target: None,
            package_access: false,
            swift_flags: Vec::new(),
            c_flags: Vec::new(),
            cxx_flags: Vec::new(),
            c_language_standard: None,
            cxx_language_standard: None,
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
            binary_xcframework_path: None,
            system_modulemap_path: None,
            header_search_dirs: Vec::new(),
        };

        let mut graph = FullSpmGraph::default();
        graph.targets.insert(
            "pkg::AppLib".into(),
            mk_target(
                "pkg::AppLib",
                SpmTargetType::Regular,
                &["pkg::MyMacro", "pkg::SharedUtil"],
            ),
        );
        graph.targets.insert(
            "pkg::MyMacro".into(),
            mk_target(
                "pkg::MyMacro",
                SpmTargetType::Macro,
                &["swift-syntax::SwiftSyntax", "pkg::SharedUtil"],
            ),
        );
        graph.targets.insert(
            "swift-syntax::SwiftSyntax".into(),
            mk_target("swift-syntax::SwiftSyntax", SpmTargetType::Regular, &[]),
        );
        graph.targets.insert(
            "pkg::SharedUtil".into(),
            mk_target("pkg::SharedUtil", SpmTargetType::Regular, &[]),
        );

        let needed = collect_needed_spm_targets(&graph, vec!["pkg::AppLib".into()]);
        assert!(needed.contains("pkg::AppLib"));
        assert!(needed.contains("pkg::MyMacro"));
        assert!(needed.contains("pkg::SharedUtil"));
        assert!(
            !needed.contains("swift-syntax::SwiftSyntax"),
            "host-only macro dependency SwiftSyntax must not be compiled for the target platform"
        );
    }

    #[test]
    fn build_spm_trace_spans_emits_measured_subphases_and_cached_entries() {
        let recs = vec![
            SpmTargetProfile {
                name: "CoreKit".into(),
                start_ms: 0,
                wait_iface_ms: 100,
                plugin_ms: 0,
                res_ms: 50,
                c_ms: 0,
                emit_wait_ms: 20,
                emit_ms: 400,
                codegen_wait_ms: 30,
                codegen_ms: 900,
                ar_ms: 40,
                cas_ms: 10,
                end_ms: 1550,
                swift_files: 12,
                c_files: 0,
                is_leaf: false,
                mode: "pipe",
                slots: 4,
            },
            SpmTargetProfile {
                name: "CachedLeaf".into(),
                start_ms: 0,
                wait_iface_ms: 520,
                plugin_ms: 0,
                res_ms: 0,
                c_ms: 0,
                emit_wait_ms: 0,
                emit_ms: 0,
                codegen_wait_ms: 0,
                codegen_ms: 0,
                ar_ms: 0,
                cas_ms: 0,
                end_ms: 525,
                swift_files: 4,
                c_files: 0,
                is_leaf: true,
                mode: "hit",
                slots: 0,
            },
        ];
        let spans = build_spm_trace_spans(&recs, Vec::new());
        let emit = spans
            .iter()
            .find(|s| s.name == "Emit module CoreKit")
            .expect("emit span");
        assert_eq!(emit.start_ms, 170.0);
        assert_eq!(emit.duration_ms, 400.0);
        assert!(!emit.cached);

        let cg = spans
            .iter()
            .find(|s| s.name == "Compile Swift CoreKit")
            .expect("codegen span");
        assert_eq!(cg.start_ms, 600.0);
        assert_eq!(cg.duration_ms, 900.0);

        let cached = spans
            .iter()
            .find(|s| s.target == "CachedLeaf")
            .expect("cached span");
        assert!(cached.cached);
        assert_eq!(cached.start_ms, 520.0);
        assert_eq!(cached.duration_ms, 5.0);
    }
}
