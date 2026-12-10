//! Unified Direct Host-Macro Compiler for SwiftPM `.macro(...)` targets.
//!
//! When a project references multiple SwiftPM macros (for example `SwiftfinMacrosPlugin`,
//! `StatefulMacrosMacros`, and `CasePathsMacros` in `Swiftfin`), invoking `swift build` per macro
//! in isolated scratch directories compiles all ~15 `swift-syntax` targets N separate times in
//! parallel (~80 s on Swiftfin).
//!
//! Instead, this module collects the unified transitive host dependency closure across all
//! uncached `.macro(...)` targets, compiles shared host dependencies (`swift-syntax`, shims, etc.)
//! ONCE for the host macOS toolchain using the Direct Engine's pipelined `swift-frontend` DAG and
//! shared CAS, links each macro plugin executable directly, and stages it atomically into the same
//! `<macro_cache_root>/host-macros/<pkg_hash>/staged/` location. Any macro whose closure uses
//! unsupported features or fails direct compilation transparently falls back to
//! `compile_host_macro_target` (`swift build`).

use super::*;
use crate::direct_profile_enabled;
use crate::pbxproj_build::{compute_object_cache_toolchain_digest, SourceLanguage};
use crate::spm_graph::{FullSpmGraph, ResolvedSpmTarget, SpmTargetType};
use crate::spm_macros::HostMacroFlockGuard;
use crate::spm_macros::{
    compile_host_macro_target_with_context, compiled_macro_from_path,
    compute_host_macro_pkg_hash_with_context, locate_staged_macro_plugin,
    stage_macro_plugin_atomically, CompiledHostMacroPlugin, HostMacroHashContext,
    SpmMacroTargetSpec,
};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Instant;
use xcloom_core::config::ApplePlatform;

/// Collected host-macOS compilation plan for a batch of uncached `.macro(...)` targets.
#[derive(Debug, Clone)]
pub(super) struct HostMacroDirectPlan {
    /// Target keys for `.macro(...)` targets eligible for unified direct host compilation.
    pub(super) direct_macro_keys: Vec<String>,
    /// Transitive nested `.macro(...)` keys required by a host library dependency of a direct
    /// macro (e.g. `StatefulMacrosMacros -> CasePaths -> CasePathsMacros`).
    pub(super) nested_macro_keys: BTreeSet<String>,
    /// Shared host library / system dependency keys compiled ONCE for all direct macros.
    pub(super) shared_host_dep_keys: BTreeSet<String>,
    /// Target keys that must fall back to `compile_host_macro_target` (`swift build`), each with
    /// the reason.
    pub(super) fallback_macro_keys: Vec<(String, String)>,
}

/// Identities (lowercase) of the checked-out source-control packages that macro target `mtk`
/// and every target it depends on, transitively, come from: the packages whose
/// `Package.resolved` pins can change the compiled plugin. Local path packages have no pin and
/// are left out (their manifests and sources are hashed directly); a package counts as checked
/// out when its identity names a checkout or its root lies in one.
///
/// `None`, so the cache key hashes every pin, when the graph cannot vouch for the closure:
/// `mtk` or a dependency is not in `graph`, a target in the closure uses a build tool plugin
/// (the plugin's package is not a dependency edge), or a target's dependencies differ from those
/// of the host macOS debug build of the macro (`has_unrepresented_host_deps`).
pub(super) fn macro_pin_closure(graph: &FullSpmGraph, mtk: &str) -> Option<BTreeSet<String>> {
    let checkout_roots: BTreeSet<PathBuf> = graph
        .checkouts_by_identity
        .values()
        .flat_map(|p| [p.clone(), fs::canonicalize(p).unwrap_or_else(|_| p.clone())])
        .collect();
    let mut identities = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut stack = vec![mtk];
    while let Some(key) = stack.pop() {
        if !visited.insert(key) {
            continue;
        }
        let target = graph.targets.get(key)?;
        if !target.plugin_usages.is_empty() || target.has_unrepresented_host_deps {
            return None;
        }
        let identity = target.package_identity.to_ascii_lowercase();
        if graph.checkouts_by_identity.contains_key(&identity)
            || checkout_roots
                .iter()
                .any(|root| target.package_root.starts_with(root))
        {
            identities.insert(identity);
        }
        stack.extend(target.dependency_keys.iter().map(String::as_str));
    }
    Some(identities)
}

/// Why `spec` cannot be compiled by the direct host compiler; `None` when it can.
///
/// The direct host compiler links the closure from `dependency_keys`, which the graph evaluated
/// for the app's platform and configuration. A target whose edges differ from the macOS Debug
/// host build's (`has_unrepresented_host_deps`) would compile without an edge the host keeps,
/// possibly cleanly under `#if canImport`, or link one `swift build` leaves out, so it goes to
/// `swift build`, which resolves the host closure itself.
fn direct_host_blocker(spec: &ResolvedSpmTarget) -> Option<&'static str> {
    if spec.has_unrepresented_host_deps
        && matches!(
            spec.target_type,
            SpmTargetType::Regular | SpmTargetType::Macro | SpmTargetType::System
        )
    {
        return Some(
            "has a dependency edge that the macOS host build and this platform's graph resolve differently",
        );
    }
    match spec.target_type {
        SpmTargetType::Regular | SpmTargetType::Macro => {
            if !spec.plugin_usages.is_empty() {
                Some("uses a build tool plugin")
            } else if !spec.resources.is_empty() || !spec.copy_resources.is_empty() {
                Some("has resources")
            } else if !spec.core_data_models.is_empty() || !spec.core_data_mapping_models.is_empty()
            {
                Some("has Core Data models")
            } else {
                None
            }
        }
        SpmTargetType::System => None,
        SpmTargetType::Binary => Some("is a binary target"),
        SpmTargetType::Executable => Some("is an executable target"),
        SpmTargetType::Plugin => Some("is a plugin target"),
        SpmTargetType::Test => Some("is a test target"),
    }
}

/// Partition `macro_keys` into macros eligible for unified direct host compilation (along with
/// their deduplicated shared host dependency closure and any transitive nested macros) vs macros
/// that must fall back to `swift build`.
pub(super) fn plan_host_macros_direct(
    graph: &FullSpmGraph,
    macro_keys: &[String],
) -> HostMacroDirectPlan {
    let mut direct_macro_keys = Vec::new();
    let mut nested_macro_keys = BTreeSet::new();
    let mut shared_host_dep_keys = BTreeSet::new();
    let mut fallback_macro_keys = Vec::new();

    for mtk in macro_keys {
        let Some(root_spec) = graph.targets.get(mtk) else {
            fallback_macro_keys.push((mtk.clone(), "not in the SwiftPM graph".to_string()));
            continue;
        };
        if let Some(why) = direct_host_blocker(root_spec) {
            fallback_macro_keys.push((mtk.clone(), format!("the macro {why}")));
            continue;
        }
        let mut reg_closure = BTreeSet::new();
        let mut mac_closure = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut stack: Vec<String> = root_spec.dependency_keys.clone();
        let mut blocked: Option<String> = None;
        while let Some(dk) = stack.pop() {
            if dk == *mtk {
                // Direct/indirect self-cycle on a macro target cannot be scheduled directly.
                blocked = Some("it depends on itself".to_string());
                break;
            }
            if !visited.insert(dk.clone()) {
                continue;
            }
            let Some(dep_spec) = graph.targets.get(&dk) else {
                blocked = Some(format!("dependency '{dk}' is not in the SwiftPM graph"));
                break;
            };
            if let Some(why) = direct_host_blocker(dep_spec) {
                blocked = Some(format!("dependency '{dk}' {why}"));
                break;
            }
            if dep_spec.target_type == SpmTargetType::Macro {
                mac_closure.insert(dk.clone());
            } else {
                reg_closure.insert(dk.clone());
            }
            for sub in &dep_spec.dependency_keys {
                if !visited.contains(sub) {
                    stack.push(sub.clone());
                }
            }
        }
        match blocked {
            None => {
                direct_macro_keys.push(mtk.clone());
                shared_host_dep_keys.extend(reg_closure);
                nested_macro_keys.extend(mac_closure);
            }
            Some(why) => fallback_macro_keys.push((mtk.clone(), why)),
        }
    }

    let direct_set: BTreeSet<&str> = direct_macro_keys.iter().map(String::as_str).collect();
    nested_macro_keys.retain(|k| !direct_set.contains(k.as_str()));

    HostMacroDirectPlan {
        direct_macro_keys,
        nested_macro_keys,
        shared_host_dep_keys,
        fallback_macro_keys,
    }
}

pub(super) struct HostMacroBatchRequest<'a> {
    pub(super) macro_targets: &'a [(String, SpmMacroTargetSpec)],
    pub(super) graph: &'a FullSpmGraph,
    pub(super) target_tc: &'a MacosDirectToolchain,
    pub(super) macro_cache_root: &'a Path,
    pub(super) source_root: &'a Path,
    pub(super) work_root: &'a Path,
    pub(super) allow_untrusted_plugins: bool,
    pub(super) budget: &'a CoreBudget,
    pub(super) ctx: &'a DirectBuildCtx<'a>,
    pub(super) spm_phase_start: Instant,
}

fn direct_host_macros_disabled() -> bool {
    std::env::var("XCLOOM_DIRECT_HOST_MACROS")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off"
            )
        })
}

fn host_macos_arch() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "arm64"
    }
}

/// Derive the host macOS minimum deployment target for directly compiled SwiftPM macro plugins
/// from the running host macOS major version capped by the host macOS SDK major version (avoiding
/// hardcoding `"15.0"` which produces binaries that fail to launch on macOS 14 hosts running
/// Xcode 16 / MacOSX15.x SDK).
pub(super) fn resolve_host_macro_min_os(
    host_os_version: Option<&str>,
    sdk_version: &str,
) -> String {
    let sdk_major = sdk_version
        .trim()
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(14);
    let host_major = host_os_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.split('.').next())
        .and_then(|s| s.parse::<u32>().ok());
    let effective_major = match host_major {
        Some(hm) => hm.min(sdk_major),
        None => sdk_major.min(14),
    }
    .max(13);
    format!("{effective_major}.0")
}

/// This Mac's macOS version (`sw_vers -productVersion`, such as `26.6.2`), read once per
/// process; `None` when `sw_vers` is unavailable (Linux).
pub fn probe_host_macos_product_version() -> Option<&'static str> {
    static VER: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    VER.get_or_init(|| {
        let out = std::process::Command::new("/usr/bin/sw_vers")
            .arg("-productVersion")
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!s.is_empty()).then_some(s)
    })
    .as_deref()
}

fn discover_workspace_package_resolved(source_root: &Path) -> Option<PathBuf> {
    let direct = source_root.join("Package.resolved");
    if direct.is_file() {
        return Some(direct);
    }
    let Ok(rd) = fs::read_dir(source_root) else {
        return None;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in &entries {
        if p.extension().and_then(|s| s.to_str()) == Some("xcworkspace") {
            let cand = p.join("xcshareddata/swiftpm/Package.resolved");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for p in &entries {
        if p.extension().and_then(|s| s.to_str()) == Some("xcodeproj") {
            let cand = p.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn read_host_macos_sdk_build_version(developer_dir: &Path) -> Option<String> {
    let sdk_dir = developer_dir.join("Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk");
    if !sdk_dir.is_dir() {
        return None;
    }
    let manifest = xcloom_core::toolchain::SdkManifest::load_or_probe(&sdk_dir).ok()?;
    let build = manifest.sdk_build_version.trim();
    (!build.is_empty()).then(|| build.to_string())
}

fn collect_transitive_host_dep_keys(
    spec: &ResolvedSpmTarget,
    graph: &FullSpmGraph,
    shared_keys: &BTreeSet<String>,
) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    fn dfs(
        k: &str,
        graph: &FullSpmGraph,
        shared: &BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) {
        if !shared.contains(k) || !visited.insert(k.to_string()) {
            return;
        }
        if let Some(s) = graph.targets.get(k)
            && s.target_type != SpmTargetType::Macro
        {
            for dk in &s.dependency_keys {
                dfs(dk, graph, shared, visited, order);
            }
        }
        order.push(k.to_string());
    }
    for dk in &spec.dependency_keys {
        dfs(dk, graph, shared_keys, &mut visited, &mut order);
    }
    order
}

/// Compile and link a single `.macro(...)` target directly for host macOS using already-compiled
/// host library interfaces and archives, then atomically stage it into `<scratch_dir>/staged/`.
#[allow(clippy::too_many_arguments)]
fn compile_and_link_single_host_macro_direct(
    spec: &ResolvedSpmTarget,
    ms: &SpmMacroTargetSpec,
    dep_order: &[String],
    built_deps: &BTreeMap<String, BuiltDirectSpmTarget>,
    host_tc: &MacosDirectToolchain,
    host_min_os: &str,
    host_triple: &str,
    host_module_cache: &Path,
    host_work_root: &Path,
    macro_cache_root: &Path,
    hash_ctx: &HostMacroHashContext<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<CompiledHostMacroPlugin> {
    let pkg_hash =
        compute_host_macro_pkg_hash_with_context(ms, Some(&host_tc.swift_version), hash_ctx);
    let host_macros_root = macro_cache_root.join("host-macros");
    let scratch_dir = host_macros_root.join(&pkg_hash);
    fs::create_dir_all(&scratch_dir)?;

    if let Some(existing) = locate_staged_macro_plugin(&scratch_dir, &ms.target_name) {
        return compiled_macro_from_path(ms, existing);
    }

    let _flock_guard =
        HostMacroFlockGuard::lock(&host_macros_root.join(format!(".{pkg_hash}.lock")))?;

    if let Some(existing) = locate_staged_macro_plugin(&scratch_dir, &ms.target_name) {
        return compiled_macro_from_path(ms, existing);
    }

    let macro_work = host_work_root.join(format!("macro_{}_{}", spec.package_identity, spec.name));
    let _ = fs::remove_dir_all(&macro_work);
    fs::create_dir_all(&macro_work)?;

    let swift_files: Vec<&PathBuf> = spec
        .sources
        .iter()
        .filter(|s| s.language == SourceLanguage::Swift)
        .map(|s| &s.path)
        .collect();
    let c_files: Vec<_> = spec
        .sources
        .iter()
        .filter(|s| s.language != SourceLanguage::Swift)
        .collect();
    if swift_files.is_empty() || !c_files.is_empty() {
        bail!(
            "host macro '{}' has {} Swift and {} C/ObjC files (delegating to swift build)",
            spec.name,
            swift_files.len(),
            c_files.len()
        );
    }

    let mut swift_args: Vec<String> = vec![
        "-target".into(),
        host_triple.to_string(),
        "-sdk".into(),
        host_tc.sdk_path.display().to_string(),
        "-module-name".into(),
        spec.module_name.clone(),
        "-swift-version".into(),
        spec.swift_language_mode.clone(),
        "-parse-as-library".into(),
        "-Onone".into(),
        "-DSWIFT_PACKAGE".into(),
        "-DSWIFT_MODULE_RESOURCE_BUNDLE_UNAVAILABLE".into(),
        "-module-cache-path".into(),
        host_module_cache.display().to_string(),
    ];
    if spec.package_access {
        swift_args.push("-package-name".into());
        swift_args.push(crate::pbxproj_build::c99_ext_identifier(
            &spec.package_identity,
        ));
    }
    swift_args.extend(spec.swift_flags.iter().cloned());

    let mut seen_i = BTreeSet::new();
    let mut seen_mm = BTreeSet::new();
    let mut seen_macros = BTreeSet::new();
    let mut archives: Vec<PathBuf> = Vec::new();
    let mut linker_frameworks: Vec<String> = spec.linker_frameworks.clone();
    let mut linker_libraries: Vec<String> = spec.linker_libraries.clone();
    let mut has_cxx = false;

    for dk in dep_order {
        let Some(art) = built_deps.get(dk) else {
            bail!(
                "missing built host dependency '{dk}' for macro '{}'",
                spec.name
            );
        };
        if let Some(ref sm) = art.swiftmodule_dir
            && seen_i.insert(sm.clone())
        {
            swift_args.push("-I".into());
            swift_args.push(sm.display().to_string());
        }
        if let Some(ref ph) = art.public_headers_dir
            && seen_i.insert(ph.clone())
        {
            swift_args.push("-Xcc".into());
            swift_args.push(format!("-I{}", ph.display()));
        }
        if let Some(ref mm) = art.modulemap_path
            && seen_mm.insert(mm.clone())
        {
            swift_args.push("-Xcc".into());
            swift_args.push(format!("-fmodule-map-file={}", mm.display()));
        }
        for mp in &art.macro_plugins {
            if seen_macros.insert(mp.module_name.clone()) {
                swift_args.push("-load-plugin-executable".into());
                swift_args.push(format!(
                    "{}#{}",
                    mp.executable_path.display(),
                    mp.module_name
                ));
            }
        }
        if let Some(ref ar) = art.archive_path
            && !archives.contains(ar)
        {
            archives.push(ar.clone());
        }
        for fw in &art.linker_frameworks {
            if !linker_frameworks.contains(fw) {
                linker_frameworks.push(fw.clone());
            }
        }
        for lib in &art.linker_libraries {
            if !linker_libraries.contains(lib) {
                linker_libraries.push(lib.clone());
            }
        }
        if art.has_cxx {
            has_cxx = true;
        }
    }

    let tool_path = macro_work.join(format!("{}-tool", ms.target_name));
    swift_args.push("-o".into());
    swift_args.push(tool_path.display().to_string());
    for sf in &swift_files {
        swift_args.push(sf.display().to_string());
    }
    // Pass archives in reverse topological order (dependents before dependencies) plus all symbols
    // needed by the host macro executable.
    for ar in archives.iter().rev() {
        swift_args.push(ar.display().to_string());
    }
    if has_cxx {
        swift_args.push("-Xlinker".into());
        swift_args.push("-lc++".into());
    }
    for fw in &linker_frameworks {
        swift_args.push("-framework".into());
        swift_args.push(fw.clone());
    }
    for lib in &linker_libraries {
        swift_args.push(format!("-l{lib}"));
    }
    // Ensure macOS minimum version aligns cleanly with host SDK.
    let _ = host_min_os;

    let _permit = ctx.budget.map(|b| b.acquire_high(1));
    run_direct_tool_ctx(
        &host_tc.swiftc_bin,
        &swift_args,
        Some(&spec.package_root),
        ctx,
        &format!("swiftc host macro ({})", ms.target_name),
    )
    .with_context(|| format!("linking host macro '{}' directly", ms.target_name))?;
    drop(_permit);

    if !tool_path.is_file() {
        bail!(
            "direct host macro link succeeded for '{}' but '{}' was not created",
            ms.target_name,
            tool_path.display()
        );
    }

    let staged = stage_macro_plugin_atomically(&scratch_dir, &tool_path)?;
    compiled_macro_from_path(ms, staged)
}

/// Build all needed `.macro(...)` targets, sharing a single unified host-macOS compilation of
/// `swift-syntax` and other common macro dependencies across every uncached macro, and invoke
/// `on_ready(macro_target_key, compiled, start_ms, dur_ms)` as soon as each macro finishes.
pub(super) fn build_host_macros_unified<F>(
    req: &HostMacroBatchRequest<'_>,
    on_ready: F,
) -> Result<()>
where
    F: Fn(&str, CompiledHostMacroPlugin, f64, f64) + Sync,
{
    if req.macro_targets.is_empty() {
        return Ok(());
    }

    let host_macros_root = req.macro_cache_root.join("host-macros");
    let ws_package_resolved = discover_workspace_package_resolved(req.source_root);
    let host_sdk_build = read_host_macos_sdk_build_version(&req.target_tc.developer_dir);
    let hash_ctx = HostMacroHashContext {
        workspace_package_resolved: ws_package_resolved.as_deref(),
        host_macos_sdk_build_version: host_sdk_build.as_deref(),
    };
    let mut uncached: Vec<(String, SpmMacroTargetSpec)> = Vec::new();
    let mut cached_macros: BTreeMap<String, CompiledHostMacroPlugin> = BTreeMap::new();
    for (mtk, ms) in req.macro_targets {
        let start_ms = req.spm_phase_start.elapsed().as_secs_f64() * 1000.0;
        let t0 = Instant::now();
        let pkg_hash = compute_host_macro_pkg_hash_with_context(
            ms,
            Some(&req.target_tc.swift_version),
            &hash_ctx,
        );
        let scratch_dir = host_macros_root.join(&pkg_hash);
        if let Some(existing) = locate_staged_macro_plugin(&scratch_dir, &ms.target_name)
            && let Ok(compiled) = compiled_macro_from_path(ms, existing)
        {
            if req.ctx.global_cache_dir.is_some() {
                req.ctx.counters.record_global_use("host-macros", &pkg_hash);
            }
            cached_macros.insert(mtk.clone(), compiled.clone());
            on_ready(mtk, compiled, start_ms, t0.elapsed().as_secs_f64() * 1000.0);
            continue;
        }
        uncached.push((mtk.clone(), ms.clone()));
    }

    if uncached.is_empty() {
        return Ok(());
    }

    let hash_ctx_ref = &hash_ctx;
    // Every macro built here left the direct host compiler; `reason` says why.
    let run_fallback_one = |mtk: &str, ms: &SpmMacroTargetSpec, reason: &str| -> Result<()> {
        req.ctx.counters.record_fallback(
            &ms.target_name,
            crate::perf_audit::DirectFallbackCategory::HostMacro,
            format!("built with `swift build`: {reason}"),
        );
        let start_ms = req.spm_phase_start.elapsed().as_secs_f64() * 1000.0;
        let t_macro = Instant::now();
        let compiled = compile_host_macro_target_with_context(
            &req.target_tc.swift_bin,
            ms,
            req.macro_cache_root,
            Some(&req.target_tc.swift_version),
            req.allow_untrusted_plugins,
            hash_ctx_ref,
        )?;
        if req.ctx.global_cache_dir.is_some() {
            let pkg_hash = compute_host_macro_pkg_hash_with_context(
                ms,
                Some(&req.target_tc.swift_version),
                hash_ctx_ref,
            );
            req.ctx.counters.record_global_use("host-macros", &pkg_hash);
        }
        on_ready(
            mtk,
            compiled,
            start_ms,
            t_macro.elapsed().as_secs_f64() * 1000.0,
        );
        Ok(())
    };

    if direct_host_macros_disabled() {
        let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
        std::thread::scope(|s| {
            for (mtk, ms) in &uncached {
                let first_err_ref = &first_err;
                let run_fb = &run_fallback_one;
                s.spawn(move || {
                    if let Err(e) = run_fb(mtk, ms, "XCLOOM_DIRECT_HOST_MACROS=0") {
                        let mut g = first_err_ref.lock().unwrap();
                        if g.is_none() {
                            *g = Some(e);
                        }
                    }
                });
            }
        });
        if let Some(e) = first_err.into_inner().unwrap() {
            return Err(e);
        }
        return Ok(());
    }

    let uncached_keys: Vec<String> = uncached.iter().map(|(k, _)| k.clone()).collect();
    let plan = plan_host_macros_direct(req.graph, &uncached_keys);
    let all_spec_by_key: BTreeMap<&str, &SpmMacroTargetSpec> = req
        .macro_targets
        .iter()
        .map(|(k, ms)| (k.as_str(), ms))
        .collect();
    let spec_by_key: BTreeMap<&str, &SpmMacroTargetSpec> =
        uncached.iter().map(|(k, ms)| (k.as_str(), ms)).collect();

    // Ensure every uncached nested macro dependency has an `SpmMacroTargetSpec` available.
    let missing_nested_specs = plan
        .nested_macro_keys
        .iter()
        .any(|nk| !cached_macros.contains_key(nk) && !all_spec_by_key.contains_key(nk.as_str()));

    let host_tc_res = if !plan.direct_macro_keys.is_empty() && !missing_nested_specs {
        Some(probe_macos_direct_toolchain_with_cache(
            ApplePlatform::MacOs,
            Some(&req.target_tc.developer_dir),
            Some(req.macro_cache_root),
        ))
    } else {
        None
    };

    let all_with = |reason: String| -> Vec<(String, String)> {
        uncached_keys
            .iter()
            .map(|k| (k.clone(), reason.clone()))
            .collect()
    };
    let (direct_keys, nested_keys, fallback_keys, host_tc_opt) = match host_tc_res {
        Some(Ok(htc)) => (
            plan.direct_macro_keys,
            plan.nested_macro_keys,
            plan.fallback_macro_keys,
            Some(htc),
        ),
        Some(Err(err)) => {
            if direct_profile_enabled() {
                eprintln!(
                    "[direct-profile] host_macros direct toolchain probe failed ({err:#}); falling back to swift build"
                );
            }
            let why = format!("the host macOS toolchain probe failed: {err:#}");
            (Vec::new(), BTreeSet::new(), all_with(why), None)
        }
        None if missing_nested_specs => (
            Vec::new(),
            BTreeSet::new(),
            all_with("a nested macro it depends on has no SwiftPM spec".to_string()),
            None,
        ),
        None => (Vec::new(), BTreeSet::new(), plan.fallback_macro_keys, None),
    };

    let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
    let record_err = |e: anyhow::Error| {
        let mut g = first_err.lock().unwrap();
        if g.is_none() {
            *g = Some(e);
        }
    };

    std::thread::scope(|outer| {
        // Fallback macros run via `swift build` concurrently.
        for (fbk, why) in &fallback_keys {
            if let Some(&ms) = spec_by_key.get(fbk.as_str()) {
                let run_fb = &run_fallback_one;
                let err_ref = &record_err;
                outer.spawn(move || {
                    if let Err(e) = run_fb(fbk, ms, why) {
                        err_ref(e);
                    }
                });
            }
        }

        // Unified direct host-macOS DAG for all eligible macros + their shared `swift-syntax` deps.
        if let Some(ref host_tc) = host_tc_opt
            && !direct_keys.is_empty()
        {
            let host_arch = host_macos_arch();
            let host_min_os =
                resolve_host_macro_min_os(probe_host_macos_product_version(), &host_tc.sdk_version);
            let host_triple =
                macos_direct_target_triple_for_arch(ApplePlatform::MacOs, host_arch, &host_min_os);
            let host_tc_domain = compute_object_cache_toolchain_digest(
                &host_tc.swift_version,
                &host_tc.clang_version,
                &host_tc.sdk_version,
                &host_tc.sdk_build_version,
                &host_triple,
            );
            let host_cache_dir = req.macro_cache_root.join("host-direct-cas");
            let host_module_cache = host_cache_dir.join("module-cache");
            let host_work_root = req.work_root.join("host-macros-direct");
            let _ = fs::create_dir_all(&host_module_cache);
            let _ = fs::create_dir_all(&host_work_root);
            let host_mc_cold = super::app_build::is_module_cache_cold(&host_module_cache);
            let (host_pcm_gate, host_prewarm_handle) = spawn_cold_sdk_pcm_prewarm(
                host_tc,
                &host_module_cache,
                None,
                &host_triple,
                true,
                host_mc_cold,
            );
            let host_tuning = SpmBuildTuning {
                arch: host_arch.to_string(),
                swift_opt_flag: "-Onone".to_string(),
                clang_opt_flag: "-O0".to_string(),
                use_wholemodule: false,
                enable_testing_local: false,
                llvm_lto: LlvmLtoMode::Off,
                swift_lto: LlvmLtoMode::Off,
                hot_ready: false,
                explicit_hot_ready: false,
                generate_dsyms: false,
            };
            let host_counters = CasCounters::default();
            let host_hdr_cache: Mutex<BTreeMap<PathBuf, [u8; 32]>> = Mutex::new(BTreeMap::new());
            let host_interfaces: Mutex<BTreeMap<String, SpmInterfaceInfo>> =
                Mutex::new(BTreeMap::new());
            let host_iface_cv = Condvar::new();
            let host_built: Mutex<BTreeMap<String, BuiltDirectSpmTarget>> =
                Mutex::new(BTreeMap::new());
            let host_built_cv = Condvar::new();
            let host_failed = AtomicBool::new(false);
            let host_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
            let record_host_err = |e: anyhow::Error| {
                host_failed.store(true, Ordering::Release);
                let mut g = host_err.lock().unwrap();
                if g.is_none() {
                    *g = Some(e);
                }
                let _ig = host_interfaces.lock().unwrap();
                host_iface_cv.notify_all();
                drop(_ig);
                let _bg = host_built.lock().unwrap();
                host_built_cv.notify_all();
            };

            // Pre-publish any already-cached host macro plugins so host libraries depending on
            // them (e.g. `CasePaths` -> `CasePathsMacros`) see them immediately at t=0.
            for (cmk, compiled) in &cached_macros {
                if let Some(mspec) = req.graph.targets.get(cmk) {
                    host_interfaces.lock().unwrap().insert(
                        cmk.clone(),
                        SpmInterfaceInfo {
                            module_name: mspec.module_name.clone(),
                            swiftmodule_dir: None,
                            swiftmodule_digest: None,
                            abi_pruned: false,
                            recompiled_this_build: false,
                            public_headers_dir: None,
                            modulemap_path: None,
                            macro_plugins: vec![compiled.clone()],
                            xcframeworks: Vec::new(),
                            linker_frameworks: Vec::new(),
                            linker_libraries: Vec::new(),
                            has_cxx: false,
                        },
                    );
                }
            }

            let shared_keys = &plan.shared_host_dep_keys;
            let direct_keys_set: BTreeSet<String> = direct_keys.iter().cloned().collect();
            let mut all_macro_keys: Vec<String> = direct_keys.clone();
            for nk in &nested_keys {
                if !cached_macros.contains_key(nk) && !direct_keys_set.contains(nk) {
                    all_macro_keys.push(nk.clone());
                }
            }
            let mut all_host_node_keys: BTreeSet<String> = shared_keys.clone();
            all_host_node_keys.extend(all_macro_keys.iter().cloned());
            all_host_node_keys.extend(cached_macros.keys().cloned());

            let mut macro_needed_by_host_dep: BTreeSet<String> = BTreeSet::new();
            let mut has_host_dependents: BTreeSet<String> = BTreeSet::new();
            for tk in shared_keys {
                if let Some(s) = req.graph.targets.get(tk) {
                    for dk in &s.dependency_keys {
                        if shared_keys.contains(dk) {
                            has_host_dependents.insert(dk.clone());
                        } else if all_host_node_keys.contains(dk) {
                            macro_needed_by_host_dep.insert(dk.clone());
                        }
                    }
                }
            }
            for mk in &all_macro_keys {
                if let Some(s) = req.graph.targets.get(mk) {
                    for dk in &s.dependency_keys {
                        if shared_keys.contains(dk) {
                            has_host_dependents.insert(dk.clone());
                        }
                    }
                }
            }

            let t_host_deps = Instant::now();
            let direct_ok_macros: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
            let direct_errs: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
            let host_profs: Mutex<Vec<SpmTargetProfile>> = Mutex::new(Vec::new());

            std::thread::scope(|hs| {
                // Publish any System host deps immediately.
                let mut compile_host_deps = Vec::new();
                for tk in shared_keys {
                    let spec = &req.graph.targets[tk];
                    if spec.target_type == SpmTargetType::System {
                        let pub_h = spec.public_headers_dir.clone().or_else(|| {
                            spec.system_modulemap_path
                                .as_ref()
                                .and_then(|p| p.parent())
                                .map(Path::to_path_buf)
                        });
                        let art = BuiltDirectSpmTarget {
                            key: spec.key.clone(),
                            module_name: spec.module_name.clone(),
                            public_headers_dir: pub_h.clone(),
                            modulemap_path: spec.system_modulemap_path.clone(),
                            linker_frameworks: spec.linker_frameworks.clone(),
                            linker_libraries: spec.linker_libraries.clone(),
                            ..Default::default()
                        };
                        host_interfaces.lock().unwrap().insert(
                            tk.clone(),
                            SpmInterfaceInfo {
                                module_name: spec.module_name.clone(),
                                public_headers_dir: pub_h,
                                modulemap_path: spec.system_modulemap_path.clone(),
                                linker_frameworks: spec.linker_frameworks.clone(),
                                linker_libraries: spec.linker_libraries.clone(),
                                ..Default::default()
                            },
                        );
                        host_built.lock().unwrap().insert(tk.clone(), art);
                    } else {
                        compile_host_deps.push(tk.clone());
                    }
                }

                // Spawn shared host dependency compilation workers ONCE (Tier 0 priority so
                // `swift-syntax` never starves behind leaf iOS targets).
                for tk in &compile_host_deps {
                    let tk = tk.clone();
                    let spec = &req.graph.targets[&tk];
                    let is_leaf = !has_host_dependents.contains(&tk);
                    let ifaces_ref = &host_interfaces;
                    let iface_cv_ref = &host_iface_cv;
                    let built_ref = &host_built;
                    let built_cv_ref = &host_built_cv;
                    let failed_ref = &host_failed;
                    let err_ref = &record_host_err;
                    let all_nodes_ref = &all_host_node_keys;
                    let host_tc_ref = host_tc;
                    let host_min_os_ref = host_min_os.as_str();
                    let host_triple_ref = &host_triple;
                    let host_tc_domain_ref = &host_tc_domain;
                    let host_cache_ref = &host_cache_dir;
                    let host_mod_ref = &host_module_cache;
                    let host_work_ref = &host_work_root;
                    let host_tuning_ref = &host_tuning;
                    let host_counters_ref = &host_counters;
                    let host_hdr_ref = &host_hdr_cache;
                    let host_pcm_gate_ref = &host_pcm_gate;
                    let host_profs_ref = &host_profs;
                    hs.spawn(move || {
                        let t_wait_start = Instant::now();
                        let start_ms = t_host_deps.elapsed().as_millis() as u64;
                        let dep_arts = {
                            let mut guard = ifaces_ref.lock().unwrap();
                            loop {
                                if failed_ref.load(Ordering::Acquire) {
                                    return;
                                }
                                let ready = spec.dependency_keys.iter().all(|dk| {
                                    !all_nodes_ref.contains(dk) || guard.contains_key(dk)
                                });
                                if ready {
                                    break collect_transitive_spm_interfaces(
                                        spec, req.graph, &guard,
                                    );
                                }
                                guard = iface_cv_ref.wait(guard).unwrap();
                            }
                        };
                        if failed_ref.load(Ordering::Acquire) {
                            return;
                        }
                        let mut prof = SpmTargetProfile {
                            name: spec.module_name.clone(),
                            start_ms,
                            wait_iface_ms: t_wait_start.elapsed().as_millis() as u64,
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
                            is_leaf,
                            mode: "hit",
                            slots: 0,
                        };
                        let host_ctx = DirectBuildCtx {
                            tc: host_tc_ref,
                            tc_domain: Some(host_tc_domain_ref),
                            cache_dir: host_cache_ref,
                            global_cache_dir: None,
                            shared_module_cache: host_mod_ref,
                            session_file: None,
                            sandbox: req.ctx.sandbox,
                            flag_policy: req.ctx.flag_policy,
                            stat_cache: req.ctx.stat_cache,
                            hdr_dir_cache: host_hdr_ref,
                            budget: Some(req.budget),
                            pcm_gate: Some(host_pcm_gate_ref),
                            counters: host_counters_ref,
                            cocoapods_state_digest: None,
                            source_packages_dirs: req.ctx.source_packages_dirs,
                            index_store_path: None,
                            mat_dir: None,
                        };
                        match compile_single_spm_target_pipelined(
                            &SpmSingleTargetSpec {
                                spec,
                                graph: req.graph,
                                dep_arts: &dep_arts.declared,
                                declared_dep_arts: &dep_arts.declared,
                                source_root: req.source_root,
                                work_root: host_work_ref,
                                min_os: host_min_os_ref,
                                triple: host_triple_ref,
                                is_debug: true,
                                tuning: host_tuning_ref,
                                is_spm_leaf: is_leaf,
                                is_external_pkg: true,
                                allow_untrusted_plugins: req.allow_untrusted_plugins,
                                host_plugin_flags: &[],
                                priority_boost: true,
                            },
                            &host_ctx,
                            &mut prof,
                            |info| {
                                ifaces_ref.lock().unwrap().insert(tk.clone(), info);
                                iface_cv_ref.notify_all();
                            },
                        ) {
                            Ok(art) => {
                                prof.end_ms = t_host_deps.elapsed().as_millis() as u64;
                                host_profs_ref.lock().unwrap().push(prof);
                                built_ref.lock().unwrap().insert(tk, art);
                                built_cv_ref.notify_all();
                            }
                            Err(e) => err_ref(e),
                        }
                    });
                }

                // Spawn macro link workers: wait on their transitive host `.a` archives, then
                // compile & link the small `.macro` target directly and publish immediately
                // (including into `host_interfaces` so downstream macros depending on this
                // macro via a shared library like `CasePaths` unlock immediately!).
                for mtk in &all_macro_keys {
                    let mtk = mtk.clone();
                    let spec = &req.graph.targets[&mtk];
                    let ms = all_spec_by_key[mtk.as_str()].clone();
                    let is_direct_requested = direct_keys_set.contains(&mtk);
                    let is_depended_by_host = macro_needed_by_host_dep.contains(&mtk);
                    let dep_order = collect_transitive_host_dep_keys(spec, req.graph, shared_keys);
                    let ifaces_ref = &host_interfaces;
                    let iface_cv_ref = &host_iface_cv;
                    let built_ref = &host_built;
                    let built_cv_ref = &host_built_cv;
                    let failed_ref = &host_failed;
                    let err_ref = &record_host_err;
                    let host_tc_ref = host_tc;
                    let host_min_os_ref = host_min_os.as_str();
                    let host_triple_ref = &host_triple;
                    let host_tc_domain_ref = &host_tc_domain;
                    let host_cache_ref = &host_cache_dir;
                    let host_mod_ref = &host_module_cache;
                    let host_work_ref = &host_work_root;
                    let host_counters_ref = &host_counters;
                    let host_hdr_ref = &host_hdr_cache;
                    let host_pcm_gate_ref = &host_pcm_gate;
                    let ok_set_ref = &direct_ok_macros;
                    let direct_errs_ref = &direct_errs;
                    let on_ready_ref = &on_ready;
                    hs.spawn(move || {
                            let start_ms = req.spm_phase_start.elapsed().as_secs_f64() * 1000.0;
                            let t_m = Instant::now();
                            let built_snap: BTreeMap<String, BuiltDirectSpmTarget> = {
                                let mut guard = built_ref.lock().unwrap();
                                loop {
                                    if failed_ref.load(Ordering::Acquire) {
                                        return;
                                    }
                                    if dep_order.iter().all(|dk| guard.contains_key(dk)) {
                                        break dep_order
                                            .iter()
                                            .filter_map(|dk| {
                                                guard.get(dk).map(|a| (dk.clone(), a.clone()))
                                            })
                                            .collect();
                                    }
                                    guard = built_cv_ref.wait(guard).unwrap();
                                }
                            };
                            let host_ctx = DirectBuildCtx {
                                tc: host_tc_ref,
                                tc_domain: Some(host_tc_domain_ref),
                                cache_dir: host_cache_ref,
                                global_cache_dir: None,
                                shared_module_cache: host_mod_ref,
                                session_file: None,
                                sandbox: req.ctx.sandbox,
                                flag_policy: req.ctx.flag_policy,
                                stat_cache: req.ctx.stat_cache,
                                hdr_dir_cache: host_hdr_ref,
                                budget: Some(req.budget),
                                pcm_gate: Some(host_pcm_gate_ref),
                                counters: host_counters_ref,
                                cocoapods_state_digest: None,
                                source_packages_dirs: req.ctx.source_packages_dirs,
                                index_store_path: None,
                                mat_dir: None,
                            };
                            match compile_and_link_single_host_macro_direct(
                                spec,
                                &ms,
                                &dep_order,
                                &built_snap,
                                host_tc_ref,
                                host_min_os_ref,
                                host_triple_ref,
                                host_mod_ref,
                                host_work_ref,
                                req.macro_cache_root,
                                hash_ctx_ref,
                                &host_ctx,
                            ) {
                                Ok(compiled) => {
                                    // Publish into `host_interfaces` so host libraries like
                                    // `CasePaths` waiting on this macro unlock immediately.
                                    ifaces_ref.lock().unwrap().insert(
                                        mtk.clone(),
                                        SpmInterfaceInfo {
                                            module_name: spec.module_name.clone(),
                                            swiftmodule_dir: None,
                                            swiftmodule_digest: None,
                                            abi_pruned: false,
                                            recompiled_this_build: false,
                                            public_headers_dir: None,
                                            modulemap_path: None,
                                            macro_plugins: vec![compiled.clone()],
                                            xcframeworks: Vec::new(),
                                            linker_frameworks: Vec::new(),
                                            linker_libraries: Vec::new(),
                                            has_cxx: false,
                                        },
                                    );
                                    iface_cv_ref.notify_all();
                                    if is_direct_requested {
                                        if req.ctx.global_cache_dir.is_some() {
                                            let pkg_hash = compute_host_macro_pkg_hash_with_context(
                                                &ms,
                                                Some(&req.target_tc.swift_version),
                                                hash_ctx_ref,
                                            );
                                            req.ctx
                                                .counters
                                                .record_global_use("host-macros", &pkg_hash);
                                        }
                                        ok_set_ref.lock().unwrap().insert(mtk.clone());
                                        on_ready_ref(
                                            &mtk,
                                            compiled,
                                            start_ms,
                                            t_m.elapsed().as_secs_f64() * 1000.0,
                                        );
                                    }
                                }
                                Err(err) => {
                                    if direct_profile_enabled() {
                                        eprintln!(
                                            "[direct-profile] host_macro_direct fallback target={} err={err:#}",
                                            ms.target_name
                                        );
                                    }
                                    direct_errs_ref
                                        .lock()
                                        .unwrap()
                                        .insert(mtk.clone(), format!("{err:#}"));
                                    if is_depended_by_host {
                                        err_ref(err);
                                    }
                                }
                            }
                        });
                }
            });

            if let Some(ph) = host_prewarm_handle {
                let _ = ph.join();
            }
            host_counters.join_bg_cas();
            if direct_profile_enabled() {
                let mut hps = host_profs.into_inner().unwrap();
                hps.sort_by_key(|r| std::cmp::Reverse(r.end_ms));
                for r in hps.iter().take(8) {
                    eprintln!(
                            "[direct-profile] host_dep {:<26} end={:5}ms wait_dep={:5}ms emit={:5}ms cg_w={:5}ms cg={:5}ms c={:4}ms sw={:3} mode={} slots={}",
                            r.name, r.end_ms, r.wait_iface_ms, r.emit_ms, r.codegen_wait_ms, r.codegen_ms, r.c_ms, r.swift_files, r.mode, r.slots
                        );
                }
                eprintln!(
                        "[direct-profile] host_macros_direct_batch shared_deps={} direct_macros={} ok={} wall_ms={} err={}",
                        shared_keys.len(),
                        direct_keys.len(),
                        direct_ok_macros.lock().unwrap().len(),
                        t_host_deps.elapsed().as_millis(),
                        host_err
                            .lock()
                            .unwrap()
                            .as_ref()
                            .map(|e| format!("{e:#}"))
                            .unwrap_or_else(|| "none".into())
                    );
            }

            // Transparently fall back to `swift build` for any direct macro that did not finish.
            let ok_set = direct_ok_macros.into_inner().unwrap();
            let mut direct_errs = direct_errs.into_inner().unwrap();
            let deps_err = host_err.lock().unwrap().as_ref().map(|e| format!("{e:#}"));
            for mtk in &direct_keys {
                if !ok_set.contains(mtk)
                    && let Some(&ms) = spec_by_key.get(mtk.as_str())
                {
                    let why = match (direct_errs.remove(mtk), &deps_err) {
                        (Some(e), _) => format!("direct host compilation failed: {e}"),
                        (None, Some(e)) => format!("a shared host dependency failed: {e}"),
                        (None, None) => "direct host compilation did not finish".to_string(),
                    };
                    let run_fb = &run_fallback_one;
                    let err_ref = &record_err;
                    outer.spawn(move || {
                        if let Err(e) = run_fb(mtk, ms, &why) {
                            err_ref(e);
                        }
                    });
                }
            }
        }
    });

    if let Some(e) = first_err.into_inner().unwrap() {
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_spm_target(key: &str, tt: SpmTargetType, deps: &[&str]) -> ResolvedSpmTarget {
        let (pkg, name) = key.split_once("::").unwrap();
        ResolvedSpmTarget {
            key: key.into(),
            package_name: pkg.into(),
            package_identity: pkg.into(),
            package_root: PathBuf::from(format!("/tmp/{pkg}")),
            name: name.into(),
            module_name: name.into(),
            target_type: tt,
            target_dir: PathBuf::from(format!("/tmp/{pkg}/Sources/{name}")),
            public_headers_dir: None,
            sources: Vec::new(),
            resources: Vec::new(),
            copy_resources: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            dependency_keys: deps.iter().map(|s| (*s).to_string()).collect(),
            has_unrepresented_host_deps: false,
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
        }
    }

    #[test]
    fn plan_host_macros_direct_deduplicates_shared_swift_syntax_and_falls_back_on_plugins() {
        let mut graph = FullSpmGraph::default();
        graph.targets.insert(
            "swift-syntax::SwiftSyntax".into(),
            mk_spm_target("swift-syntax::SwiftSyntax", SpmTargetType::Regular, &[]),
        );
        graph.targets.insert(
            "swift-syntax::SwiftSyntaxMacros".into(),
            mk_spm_target(
                "swift-syntax::SwiftSyntaxMacros",
                SpmTargetType::Regular,
                &["swift-syntax::SwiftSyntax"],
            ),
        );
        graph.targets.insert(
            "case-paths::CasePathsMacros".into(),
            mk_spm_target(
                "case-paths::CasePathsMacros",
                SpmTargetType::Macro,
                &["swift-syntax::SwiftSyntaxMacros"],
            ),
        );
        graph.targets.insert(
            "case-paths::CasePaths".into(),
            mk_spm_target(
                "case-paths::CasePaths",
                SpmTargetType::Regular,
                &["case-paths::CasePathsMacros"],
            ),
        );
        graph.targets.insert(
            "stateful::StatefulMacros".into(),
            mk_spm_target(
                "stateful::StatefulMacros",
                SpmTargetType::Macro,
                &["swift-syntax::SwiftSyntaxMacros", "case-paths::CasePaths"],
            ),
        );
        let mut plugin_macro = mk_spm_target(
            "custom::PluginMacro",
            SpmTargetType::Macro,
            &["swift-syntax::SwiftSyntaxMacros"],
        );
        plugin_macro
            .plugin_usages
            .push(("CodeGenPlugin".into(), None));
        graph
            .targets
            .insert("custom::PluginMacro".into(), plugin_macro);

        let plan = plan_host_macros_direct(
            &graph,
            &[
                "case-paths::CasePathsMacros".into(),
                "stateful::StatefulMacros".into(),
                "custom::PluginMacro".into(),
            ],
        );
        assert_eq!(
            plan.direct_macro_keys,
            vec!["case-paths::CasePathsMacros", "stateful::StatefulMacros"]
        );
        assert_eq!(
            plan.fallback_macro_keys,
            vec![(
                "custom::PluginMacro".to_string(),
                "the macro uses a build tool plugin".to_string()
            )]
        );
        assert!(plan.nested_macro_keys.is_empty());
        assert_eq!(plan.shared_host_dep_keys.len(), 3);
        assert!(plan
            .shared_host_dep_keys
            .contains("swift-syntax::SwiftSyntax"));
        assert!(plan
            .shared_host_dep_keys
            .contains("swift-syntax::SwiftSyntaxMacros"));
        assert!(plan.shared_host_dep_keys.contains("case-paths::CasePaths"));

        // When only the outer macro is uncached, the inner macro is tracked in `nested_macro_keys`.
        let nested_plan = plan_host_macros_direct(&graph, &["stateful::StatefulMacros".into()]);
        assert_eq!(
            nested_plan.direct_macro_keys,
            vec!["stateful::StatefulMacros"]
        );
        assert!(nested_plan
            .nested_macro_keys
            .contains("case-paths::CasePathsMacros"));
    }

    #[test]
    fn macro_pin_closure_follows_transitive_target_dependencies_only() {
        let mut graph = FullSpmGraph::default();
        for (key, tt, deps) in [
            ("swift-syntax::SwiftSyntax", SpmTargetType::Regular, &[][..]),
            (
                "swift-syntax::SwiftSyntaxMacros",
                SpmTargetType::Regular,
                &["swift-syntax::SwiftSyntax"][..],
            ),
            ("shim::Shim", SpmTargetType::Regular, &[][..]),
            (
                "Helpers::MacroHelpers",
                SpmTargetType::Regular,
                &["swift-syntax::SwiftSyntaxMacros", "shim::Shim"][..],
            ),
            (
                "app-macros::AppMacros",
                SpmTargetType::Macro,
                &["Helpers::MacroHelpers"][..],
            ),
            ("alamofire::Alamofire", SpmTargetType::Regular, &[][..]),
            (
                "broken::BrokenMacros",
                SpmTargetType::Macro,
                &["missing::Gone"][..],
            ),
        ] {
            graph
                .targets
                .insert(key.into(), mk_spm_target(key, tt, deps));
        }
        // swift-syntax and alamofire are checkouts named by identity; `shim` is checked out under
        // another directory name, so only its root places it in a checkout. `app-macros` and
        // `Helpers` are local path packages without pins.
        for (id, root) in [
            ("swift-syntax", "/tmp/swift-syntax"),
            ("alamofire", "/tmp/alamofire"),
            ("swift-shim", "/tmp/shim"),
        ] {
            graph
                .checkouts_by_identity
                .insert(id.into(), PathBuf::from(root));
        }
        let closure = macro_pin_closure(&graph, "app-macros::AppMacros").unwrap();
        assert_eq!(
            closure.into_iter().collect::<Vec<_>>(),
            ["shim", "swift-syntax"]
        );
        // A dependency the graph does not know leaves the closure unknown (full-file hashing).
        assert_eq!(macro_pin_closure(&graph, "broken::BrokenMacros"), None);
        assert_eq!(macro_pin_closure(&graph, "nope::Nope"), None);

        // A build tool plugin anywhere in the closure brings in a package that is not a
        // dependency edge, so the closure is unknown.
        let mut with_plugin = graph.clone();
        with_plugin
            .targets
            .get_mut("swift-syntax::SwiftSyntax")
            .unwrap()
            .plugin_usages
            .push(("Gen".into(), Some("gen-plugin".into())));
        assert_eq!(
            macro_pin_closure(&with_plugin, "app-macros::AppMacros"),
            None
        );

        // So does a dependency the graph dropped that the host macOS debug build keeps.
        let mut host_only = graph.clone();
        host_only
            .targets
            .get_mut("Helpers::MacroHelpers")
            .unwrap()
            .has_unrepresented_host_deps = true;
        assert_eq!(macro_pin_closure(&host_only, "app-macros::AppMacros"), None);
        assert!(macro_pin_closure(&host_only, "swift-syntax::SwiftSyntaxMacros").is_some());
    }

    /// A checked-out package `host-macros` under `root` whose macros reach helpers through
    /// `.when(platforms: [.macOS])` and `.when(configuration: .debug)` edges, directly or via
    /// `Bridge`, loaded as a SwiftPM graph for `platform` and configuration.
    fn load_host_conditional_macro_graph(
        root: &Path,
        platform: ApplePlatform,
        is_debug: bool,
    ) -> FullSpmGraph {
        let pkg = root.join("SourcePackages/checkouts/host-macros");
        let names = [
            "MacHelper",
            "DebugHelper",
            "IOSHelper",
            "Bridge",
            "OnMac",
            "OnDebug",
            "OnIOS",
            "ViaBridge",
            "Plain",
        ];
        for name in names {
            let dir = pkg.join("Sources").join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(format!("{name}.swift")), "public let v = 1\n").unwrap();
        }
        fs::write(
            pkg.join("Package.swift"),
            r#"// swift-tools-version: 5.9
import PackageDescription
import CompilerPluginSupport

let package = Package(
    name: "HostMacros",
    targets: [
        .target(name: "MacHelper"),
        .target(name: "DebugHelper"),
        .target(name: "IOSHelper"),
        .target(name: "Bridge", dependencies: [.target(name: "MacHelper", condition: .when(platforms: [.macOS]))]),
        .macro(name: "OnMac", dependencies: [.target(name: "MacHelper", condition: .when(platforms: [.macOS]))]),
        .macro(name: "OnDebug", dependencies: [.target(name: "DebugHelper", condition: .when(configuration: .debug))]),
        .macro(name: "OnIOS", dependencies: [.target(name: "IOSHelper", condition: .when(platforms: [.iOS]))]),
        .macro(name: "ViaBridge", dependencies: ["Bridge"]),
        .macro(name: "Plain", dependencies: ["MacHelper"]),
    ]
)
"#,
        )
        .unwrap();
        crate::spm_graph::load_full_spm_graph(
            Path::new("/usr/bin/swift"),
            Path::new("/Applications/Xcode.app/Contents/Developer"),
            "6.4",
            &root.join("cas"),
            None,
            root,
            &[],
            &["host-macros".to_string()],
            &[],
            &[],
            platform,
            is_debug,
            false,
        )
        .unwrap()
    }

    /// A-2: a macro whose dependency holds only on macOS or in Debug is planned from an iOS
    /// Release graph that leaves it out, and one whose dependency holds only on iOS from a graph
    /// that keeps it, so its key hashes every pin; the macOS Debug graph resolves each edge as
    /// the host does and narrows the key.
    #[test]
    fn macro_pin_closure_falls_back_for_host_only_conditional_dependencies() {
        let td = tempfile::tempdir().unwrap();
        let pinned = Some(BTreeSet::from(["host-macros".to_string()]));

        let ios_release = load_host_conditional_macro_graph(td.path(), ApplePlatform::Ios, false);
        for mtk in [
            "host-macros::OnMac",
            "host-macros::OnDebug",
            "host-macros::OnIOS",
            "host-macros::ViaBridge",
        ] {
            assert_eq!(macro_pin_closure(&ios_release, mtk), None, "{mtk}");
        }
        assert_eq!(
            macro_pin_closure(&ios_release, "host-macros::Plain"),
            pinned
        );

        let macos_debug = load_host_conditional_macro_graph(td.path(), ApplePlatform::MacOs, true);
        for mtk in [
            "host-macros::OnMac",
            "host-macros::OnDebug",
            "host-macros::OnIOS",
            "host-macros::ViaBridge",
            "host-macros::Plain",
        ] {
            assert_eq!(macro_pin_closure(&macos_debug, mtk), pinned, "{mtk}");
        }
    }

    /// A-2: the direct host compiler links the closure this platform's graph resolved, so a
    /// macro that reaches a macOS-only or Debug-only edge in an iOS Release graph, or an iOS-only
    /// edge the host build leaves out, is built with `swift build` and says why; on the macOS
    /// Debug graph the same macros compile directly.
    #[test]
    fn plan_host_macros_direct_falls_back_for_host_only_conditional_dependencies() {
        let td = tempfile::tempdir().unwrap();
        let keys: Vec<String> = ["OnMac", "OnDebug", "OnIOS", "ViaBridge", "Plain"]
            .into_iter()
            .map(|n| format!("host-macros::{n}"))
            .collect();
        let why = "has a dependency edge that the macOS host build and this platform's graph resolve differently";

        let ios_release = load_host_conditional_macro_graph(td.path(), ApplePlatform::Ios, false);
        let plan = plan_host_macros_direct(&ios_release, &keys);
        assert_eq!(plan.direct_macro_keys, ["host-macros::Plain"]);
        assert_eq!(
            plan.fallback_macro_keys,
            [
                ("host-macros::OnMac".to_string(), format!("the macro {why}")),
                (
                    "host-macros::OnDebug".to_string(),
                    format!("the macro {why}")
                ),
                ("host-macros::OnIOS".to_string(), format!("the macro {why}")),
                (
                    "host-macros::ViaBridge".to_string(),
                    format!("dependency 'host-macros::Bridge' {why}")
                ),
            ]
        );

        let macos_debug = load_host_conditional_macro_graph(td.path(), ApplePlatform::MacOs, true);
        let plan = plan_host_macros_direct(&macos_debug, &keys);
        assert_eq!(plan.direct_macro_keys, keys);
        assert!(plan.fallback_macro_keys.is_empty());
        assert_eq!(
            plan.shared_host_dep_keys,
            BTreeSet::from(
                ["Bridge", "DebugHelper", "MacHelper"].map(|n| format!("host-macros::{n}"))
            )
        );
    }

    #[test]
    fn resolve_host_macro_min_os_caps_host_version_by_sdk_version() {
        // macOS 14 host running Xcode 16 (MacOSX15.2 SDK) MUST target 14.0, not 15.0!
        assert_eq!(resolve_host_macro_min_os(Some("14.6.1"), "15.2"), "14.0");
        assert_eq!(resolve_host_macro_min_os(Some("15.3"), "15.2"), "15.0");
        assert_eq!(resolve_host_macro_min_os(Some("26.0"), "26.1"), "26.0");
        assert_eq!(resolve_host_macro_min_os(Some("26.0"), "15.2"), "15.0");
        assert_eq!(resolve_host_macro_min_os(Some("14.5"), "14.5"), "14.0");
        assert_eq!(resolve_host_macro_min_os(None, "15.2"), "14.0");
    }

    #[test]
    fn host_macro_pkg_hash_incorporates_workspace_package_resolved_and_host_sdk_build() {
        let td = tempfile::tempdir().unwrap();
        let pkg_dir = td.path().join("Packages/MyMacroPkg");
        fs::create_dir_all(pkg_dir.join("Sources/MyMacros")).unwrap();
        fs::write(
            pkg_dir.join("Package.swift"),
            "// swift-tools-version: 5.9\n",
        )
        .unwrap();
        fs::write(
            pkg_dir.join("Sources/MyMacros/Plugin.swift"),
            "public struct P {}\n",
        )
        .unwrap();
        let local_pr = pkg_dir.join("Package.resolved");
        fs::write(&local_pr, r#"{"version":2,"pins":[]}"#).unwrap();

        let ws_pr = td.path().join("Package.resolved");
        fs::write(
            &ws_pr,
            r#"{"version":2,"pins":[{"identity":"swift-syntax","state":{"revision":"aaa"}}]}"#,
        )
        .unwrap();

        let spec = SpmMacroTargetSpec {
            package_dir: pkg_dir.clone(),
            package_name: "MyMacroPkg".into(),
            target_name: "MyMacros".into(),
            module_name: "MyMacros".into(),
            custom_path: None,
            dependencies: Vec::new(),
            pin_closure: None,
        };

        let ctx_v1 = HostMacroHashContext {
            workspace_package_resolved: Some(&ws_pr),
            host_macos_sdk_build_version: Some("24A335"),
        };
        let h1 = compute_host_macro_pkg_hash_with_context(&spec, Some("Swift 6.1"), &ctx_v1);

        // Changing host macOS SDK build version MUST invalidate the macro hash.
        let ctx_sdk2 = HostMacroHashContext {
            workspace_package_resolved: Some(&ws_pr),
            host_macos_sdk_build_version: Some("24B800"),
        };
        let h_sdk2 = compute_host_macro_pkg_hash_with_context(&spec, Some("Swift 6.1"), &ctx_sdk2);
        assert_ne!(
            h1, h_sdk2,
            "host macOS SDK build change must invalidate hash"
        );

        // Changing root workspace Package.resolved MUST invalidate the macro hash.
        fs::write(
            &ws_pr,
            r#"{"version":2,"pins":[{"identity":"swift-syntax","state":{"revision":"bbb"}}]}"#,
        )
        .unwrap();
        let h_ws2 = compute_host_macro_pkg_hash_with_context(&spec, Some("Swift 6.1"), &ctx_v1);
        assert_ne!(
            h1, h_ws2,
            "root workspace Package.resolved edit must invalidate macro hash"
        );

        // Passing the same file as package-local Package.resolved must match no-ws-override hash.
        let ctx_same = HostMacroHashContext {
            workspace_package_resolved: Some(&local_pr),
            host_macos_sdk_build_version: Some("24A335"),
        };
        let ctx_none = HostMacroHashContext {
            workspace_package_resolved: None,
            host_macos_sdk_build_version: Some("24A335"),
        };
        assert_eq!(
            compute_host_macro_pkg_hash_with_context(&spec, Some("Swift 6.1"), &ctx_same),
            compute_host_macro_pkg_hash_with_context(&spec, Some("Swift 6.1"), &ctx_none)
        );
    }
}
