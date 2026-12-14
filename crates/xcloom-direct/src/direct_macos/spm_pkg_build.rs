//! Standalone SwiftPM `Package.swift` native Direct Engine builds (`build_standalone_spm_direct`).
//!
//! Compiles library and executable targets from a standalone `Package.swift` (including monorepo
//! sibling `../` packages via `workspace_confine_root` and shared `SourcePackages` snapshots)
//! directly with `swiftc`/`clang`/`ar`/`ld` + cross-worktree CAS without `xcodebuild` or `swift build`.

use super::bundle::{load_bundle_state, save_bundle_state};
use super::keys::{
    CasCounters, MacosDirectBuildOptions, MacosDirectBuildResult, MacosDirectPhaseTimingsMs,
};
use super::link::{link_target_cached_direct, BuiltDirectTarget, LinkTargetSpec};
use super::pcm_seed::{
    resolve_build_module_cache_dir, try_seed_prebaked_sdk_pcm_cache, PrebakedPcmSpec,
};
use super::preflight::{
    resolve_standalone_spm_confine_root, standalone_spm_effective_source_packages_dirs,
};
use super::spm_build::{compile_full_spm_graph_direct, BuiltDirectSpmTarget, SpmGraphCompileSpec};
use super::spm_tests_build::resolve_standalone_spm_test_min_os;
use super::toolchain::{
    macos_direct_target_arch, macos_direct_target_triple_for_arch,
    normalize_xcode_swift_language_mode, resolve_direct_macos_sandbox_and_policy,
    MacosDirectToolchain, SpmBuildTuning,
};
use super::DirectBuildCtx;
use crate::pbxproj_build::{
    c99_ext_identifier, compute_object_cache_toolchain_digest, LinuxProjectKind, ResolvedPbxTarget,
};
use crate::spm_graph::{
    load_full_spm_graph, normalize_spm_identity, FullSpmGraph, ResolvedSpmTarget, SpmTargetType,
    StatHashCache,
};
use crate::spm_macros::{discover_host_swift_plugin_dirs, swiftc_host_plugin_args};
use crate::xcframework::{
    stage_dynamic_xcframework_into_app, stage_xcframework_companion_bundles,
    ResolvedXcFrameworkSlice, XcFrameworkLinkage,
};
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::Instant;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_sign::{sign_macho_file_pure, PureSignOptions};

/// The SwiftPM target a failed standalone package build was building, attached to the error as
/// context: a package has no scheme, so this is how a caller names what failed (`Hello` rather
/// than "the app"). Its text, `building <name>`, leads the error message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectBuildTarget {
    pub name: String,
}

impl DirectBuildTarget {
    /// The target named in `err`, when a standalone SwiftPM build attached one (anyhow finds a
    /// context at any depth of the `.context(..)` chain).
    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.downcast_ref::<Self>()
    }
}

impl std::fmt::Display for DirectBuildTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "building {}", self.name)
    }
}

fn select_standalone_spm_build_targets(
    spm_graph: &FullSpmGraph,
    pkg_root: &Path,
    scheme_or_target: Option<&str>,
) -> Result<(String, Vec<ResolvedSpmTarget>)> {
    let mut root_targets: Vec<&ResolvedSpmTarget> = spm_graph
        .targets
        .values()
        .filter(|t| {
            matches!(
                t.target_type,
                SpmTargetType::Regular | SpmTargetType::Executable
            ) && fs::canonicalize(&t.package_root).unwrap_or_else(|_| t.package_root.clone())
                == pkg_root
        })
        .collect();
    root_targets.sort_by(|a, b| a.name.cmp(&b.name));

    if root_targets.is_empty() {
        bail!(
            "standalone Package.swift at {} declares no buildable library or executable target",
            pkg_root.display()
        );
    }

    let root_pkg_entry = spm_graph
        .packages
        .values()
        .find(|p| fs::canonicalize(&p.root_dir).unwrap_or_else(|_| p.root_dir.clone()) == pkg_root);
    let root_pkg_name = root_pkg_entry
        .map(|p| p.name.clone())
        .unwrap_or_else(|| root_targets[0].package_name.clone());
    let root_pkg_ident = root_pkg_entry
        .map(|p| p.identity.clone())
        .unwrap_or_else(|| root_targets[0].package_identity.clone());

    if let Some(hint) = scheme_or_target.map(str::trim).filter(|s| !s.is_empty()) {
        // 1. Match a declared product on the root package.
        if let Some(pkg) = root_pkg_entry
            && let Some(tkeys) = pkg.products.get(hint)
        {
            let matched: Vec<ResolvedSpmTarget> = tkeys
                .iter()
                .filter_map(|tk| spm_graph.targets.get(tk).cloned())
                .filter(|t| {
                    matches!(
                        t.target_type,
                        SpmTargetType::Regular | SpmTargetType::Executable
                    )
                })
                .collect();
            if !matched.is_empty() {
                return Ok((hint.to_string(), matched));
            }
        }
        // 2. Match a root target by name or C99 module name.
        let matched: Vec<ResolvedSpmTarget> = root_targets
            .iter()
            .filter(|t| {
                t.name == hint || t.module_name == hint || c99_ext_identifier(&t.name) == hint
            })
            .map(|t| (*t).clone())
            .collect();
        if !matched.is_empty() {
            return Ok((hint.to_string(), matched));
        }
        // 3. Match the package name / directory identity -> build all root library & executable targets.
        if hint.eq_ignore_ascii_case(&root_pkg_name)
            || normalize_spm_identity(hint) == root_pkg_ident
        {
            return Ok((root_pkg_name, root_targets.into_iter().cloned().collect()));
        }
        let avail_prods: Vec<&str> = root_pkg_entry
            .map(|p| p.products.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let avail_targets: Vec<&str> = root_targets.iter().map(|t| t.name.as_str()).collect();
        bail!(
            "scheme/target '{}' not found in {} (available products: {:?}, targets: {:?})",
            hint,
            pkg_root.display(),
            avail_prods,
            avail_targets
        );
    }

    Ok((root_pkg_name, root_targets.into_iter().cloned().collect()))
}

fn collect_spm_dep_closure_ordered(spec: &ResolvedSpmTarget, graph: &FullSpmGraph) -> Vec<String> {
    fn visit(k: &str, graph: &FullSpmGraph, seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
        if !seen.insert(k.to_string()) {
            return;
        }
        if let Some(s) = graph.targets.get(k) {
            for dk in &s.dependency_keys {
                visit(dk, graph, seen, out);
            }
        }
        out.push(k.to_string());
    }
    let mut order = Vec::new();
    let mut seen = BTreeSet::new();
    for dk in &spec.dependency_keys {
        visit(dk, graph, &mut seen, &mut order);
    }
    // Include the executable target itself last (in topological order, or before linking) so its
    // static archive is linked with `-force_load`.
    if seen.insert(spec.key.clone()) {
        order.push(spec.key.clone());
    }
    order
}

fn build_spm_executable_pbx_target(
    spec: &ResolvedSpmTarget,
    opts: &MacosDirectBuildOptions,
    min_os: &str,
) -> ResolvedPbxTarget {
    let mut build_settings = opts.extra_build_settings.clone();
    build_settings.insert("SWIFT_VERSION".into(), spec.swift_language_mode.clone());

    ResolvedPbxTarget {
        id: spec.key.clone(),
        name: spec.name.clone(),
        product_name: spec.name.clone(),
        module_name: spec.module_name.clone(),
        product_type: "com.apple.product-type.tool".to_string(),
        bundle_id: format!("io.xcloom.spm.{}", spec.module_name),
        marketing_version: "1.0".to_string(),
        current_project_version: "1".to_string(),
        deployment_target: min_os.to_string(),
        explicit_deployment_target: Some(min_os.to_string()),
        sources: spec.sources.clone(),
        header_search_dirs: spec.header_search_dirs.clone(),
        system_frameworks: spec.linker_frameworks.clone(),
        weak_system_frameworks: Vec::new(),
        system_libraries: spec.linker_libraries.clone(),
        build_settings,
        ..Default::default()
    }
}

pub(super) struct StandaloneSpmWorkspaceReq<'a> {
    pub(super) resolved_project_path: &'a Path,
    pub(super) workspace_confine_root: Option<&'a Path>,
    pub(super) cloned_source_packages_dirs: &'a [PathBuf],
    pub(super) configuration: &'a str,
    pub(super) work_dir: &'a Path,
    pub(super) cache_dir: &'a Path,
    pub(super) global_cache_dir: Option<&'a Path>,
    pub(super) platform: ApplePlatform,
    pub(super) allow_untrusted_plugins: bool,
    pub(super) sandbox_mode: crate::sandbox::SandboxMode,
    pub(super) include_root_tests: bool,
}

pub(super) struct StandaloneSpmWorkspace {
    pub(super) pkg_root: PathBuf,
    pub(super) confine_root: PathBuf,
    pub(super) effective_source_packages_dirs: Vec<PathBuf>,
    pub(super) is_debug: bool,
    pub(super) shared_module_cache: PathBuf,
    pub(super) session_file: PathBuf,
    pub(super) mat_dir: PathBuf,
    pub(super) sandbox: crate::sandbox::CommandSandbox,
    pub(super) flag_policy: crate::flag_policy::FlagPathPolicy,
    pub(super) spm_graph: FullSpmGraph,
}

pub(super) fn prepare_standalone_spm_workspace(
    req: &StandaloneSpmWorkspaceReq<'_>,
    tc: &MacosDirectToolchain,
) -> Result<StandaloneSpmWorkspace> {
    let pkg_root_raw = if req.resolved_project_path.is_file() {
        req.resolved_project_path
            .parent()
            .unwrap_or(req.resolved_project_path)
            .to_path_buf()
    } else {
        req.resolved_project_path.to_path_buf()
    };
    let pkg_root = fs::canonicalize(&pkg_root_raw).unwrap_or(pkg_root_raw);
    let confine_root = resolve_standalone_spm_confine_root(
        &pkg_root,
        req.workspace_confine_root,
        req.allow_untrusted_plugins,
    )?;
    let effective_source_packages_dirs =
        standalone_spm_effective_source_packages_dirs(&pkg_root, req.cloned_source_packages_dirs);
    let is_debug = req.configuration.eq_ignore_ascii_case("debug");

    fs::create_dir_all(req.work_dir)?;
    fs::create_dir_all(req.cache_dir)?;
    let shared_module_cache = resolve_build_module_cache_dir(
        req.cache_dir,
        req.global_cache_dir,
        req.allow_untrusted_plugins,
        "module-cache",
    );
    fs::create_dir_all(&shared_module_cache)?;
    let session_file = req.work_dir.join("Session.modulevalidation");
    let _ = fs::write(&session_file, b"");

    if !req.allow_untrusted_plugins {
        crate::spm_macros::enforce_zero_trust_spm_tree(
            &pkg_root,
            &confine_root,
            Some(req.work_dir),
            true,
        )?;
    }

    let (sandbox, flag_policy) = resolve_direct_macos_sandbox_and_policy(
        req.sandbox_mode,
        req.allow_untrusted_plugins,
        &confine_root,
        req.work_dir,
        req.cache_dir,
        req.global_cache_dir,
        &shared_module_cache,
        &effective_source_packages_dirs,
        tc,
    )?;

    let loader = if req.include_root_tests {
        crate::spm_graph::load_full_spm_graph_with_root_tests
    } else {
        load_full_spm_graph
    };
    let spm_graph = loader(
        &tc.swift_bin,
        &tc.developer_dir,
        &tc.swift_version,
        req.cache_dir,
        req.global_cache_dir,
        &confine_root,
        std::slice::from_ref(&pkg_root),
        &[],
        &[],
        &effective_source_packages_dirs,
        req.platform,
        is_debug,
        req.allow_untrusted_plugins,
    )?;

    Ok(StandaloneSpmWorkspace {
        pkg_root,
        confine_root,
        effective_source_packages_dirs,
        is_debug,
        shared_module_cache,
        session_file,
        mat_dir: req.work_dir.join("cas-mat"),
        sandbox,
        flag_policy,
        spm_graph,
    })
}

pub(super) struct StandaloneSpmTargetToolchain {
    pub(super) target_arch: String,
    pub(super) triple: String,
    pub(super) tc_domain: [u8; 32],
    pub(super) host_plugin_flags: Vec<String>,
}

pub(super) fn prepare_standalone_spm_target_toolchain(
    tc: &MacosDirectToolchain,
    extra_build_settings: &BTreeMap<String, String>,
    selected_targets: &[ResolvedSpmTarget],
    min_os: &str,
    is_debug: bool,
    shared_module_cache: &Path,
) -> StandaloneSpmTargetToolchain {
    let target_arch = macos_direct_target_arch(tc.platform, extra_build_settings);
    let primary_swift_ver = selected_targets
        .first()
        .map(|t| normalize_xcode_swift_language_mode(&t.swift_language_mode))
        .unwrap_or_else(|| "6".to_string());
    let _ = try_seed_prebaked_sdk_pcm_cache(
        shared_module_cache,
        &PrebakedPcmSpec::from_toolchain(
            tc,
            &target_arch,
            min_os,
            &primary_swift_ver,
            is_debug,
            is_debug,
            &[],
            shared_module_cache,
        ),
    );
    let triple = macos_direct_target_triple_for_arch(tc.platform, &target_arch, min_os);
    let tc_domain = compute_object_cache_toolchain_digest(
        &tc.swift_version,
        &tc.clang_version,
        &tc.sdk_version,
        &tc.sdk_build_version,
        &triple,
    );
    let host_plugin_dirs =
        discover_host_swift_plugin_dirs(Some(tc.swiftc_bin.as_path()), Some(&tc.sdk_path));
    let host_plugin_flags = swiftc_host_plugin_args(&host_plugin_dirs);
    StandaloneSpmTargetToolchain {
        target_arch,
        triple,
        tc_domain,
        host_plugin_flags,
    }
}

/// Build a standalone SwiftPM `Package.swift` (libraries and/or executables) directly via Xcode's
/// native `swiftc`/`clang`/`ar`/`ld` with cross-worktree CAS and zero `xcodebuild` / `swift build`.
pub(super) fn build_standalone_spm_direct(
    opts: &MacosDirectBuildOptions,
    resolved_project_path: &Path,
    tc: &MacosDirectToolchain,
    stat_cache: &StatHashCache,
    hdr_dir_cache: &Mutex<BTreeMap<PathBuf, [u8; 32]>>,
    t_total: Instant,
    receipt_check_ms: u64,
) -> Result<MacosDirectBuildResult> {
    if !matches!(
        opts.platform,
        ApplePlatform::MacOs | ApplePlatform::IosSimulator
    ) {
        return Err(crate::unsupported::DirectUnsupportedError::prefixed(format!(
            "standalone Package.swift direct build supports macos and ios-simulator (requested '{}')",
            opts.platform.as_str()
        ))
        .into());
    }
    let cfg_trimmed = opts.configuration.trim();
    if !cfg_trimmed.is_empty()
        && !cfg_trimmed.eq_ignore_ascii_case("debug")
        && !cfg_trimmed.eq_ignore_ascii_case("release")
    {
        bail!(
            "configuration '{}' not supported for standalone Package.swift (available: [\"Debug\", \"Release\"])",
            cfg_trimmed
        );
    }

    let quarantined_before = xcloom_core::cas_entry::quarantined_total();
    let recompute_before = xcloom_core::cas_entry::recompute_totals();
    let ws = prepare_standalone_spm_workspace(
        &StandaloneSpmWorkspaceReq {
            resolved_project_path,
            workspace_confine_root: opts.workspace_confine_root.as_deref(),
            cloned_source_packages_dirs: &opts.cloned_source_packages_dirs,
            configuration: &opts.configuration,
            work_dir: &opts.work_dir,
            cache_dir: &opts.cache_dir,
            global_cache_dir: opts.global_cache_dir.as_deref(),
            platform: opts.platform,
            allow_untrusted_plugins: opts.allow_untrusted_plugins,
            sandbox_mode: opts.sandbox_mode,
            include_root_tests: false,
        },
        tc,
    )?;

    let (target_label, selected_targets) = select_standalone_spm_build_targets(
        &ws.spm_graph,
        &ws.pkg_root,
        opts.scheme_or_target.as_deref(),
    )?;
    let selected_keys: Vec<String> = selected_targets.iter().map(|t| t.key.clone()).collect();
    let min_os = resolve_standalone_spm_test_min_os(
        &selected_targets,
        &ws.spm_graph,
        tc.platform,
        &opts.extra_build_settings,
    );
    let tc_prep = prepare_standalone_spm_target_toolchain(
        tc,
        &opts.extra_build_settings,
        &selected_targets,
        &min_os,
        ws.is_debug,
        &ws.shared_module_cache,
    );
    let spm_tuning = resolve_standalone_spm_tuning(
        &opts.extra_build_settings,
        ws.is_debug,
        &tc_prep.target_arch,
        opts.hot_ready,
    )
    .with_generate_dsyms(opts.generate_dsyms);

    let plan_ms = (t_total.elapsed().as_millis() as u64).saturating_sub(receipt_check_ms);
    let mut counters = CasCounters::default();
    counters.variant = opts.effective_variant();
    let build_ctx = DirectBuildCtx {
        tc,
        tc_domain: Some(&tc_prep.tc_domain),
        cache_dir: &opts.cache_dir,
        global_cache_dir: opts.global_cache_dir.as_deref(),
        shared_module_cache: &ws.shared_module_cache,
        session_file: Some(&ws.session_file),
        sandbox: Some(&ws.sandbox),
        flag_policy: Some(&ws.flag_policy),
        stat_cache,
        hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &ws.effective_source_packages_dirs,
        index_store_path: None,
        mat_dir: Some(&ws.mat_dir),
    };
    let confine_root = ws.confine_root;
    let is_debug = ws.is_debug;
    let triple = tc_prep.triple;
    let host_plugin_flags = tc_prep.host_plugin_flags;
    let spm_graph = ws.spm_graph;

    let t_spm = Instant::now();
    let empty_delegated = BTreeSet::new();
    let spm_compiled = compile_full_spm_graph_direct(
        spm_graph,
        &SpmGraphCompileSpec {
            pbx_targets: &[],
            delegated_target_ids: &empty_delegated,
            extra_spm_roots: &selected_keys,
            app_target_id: "",
            project_path: None,
            source_root: &confine_root,
            work_root: &opts.work_dir,
            min_os: &min_os,
            repo_min_dt: None,
            is_debug,
            tuning: &spm_tuning,
            allow_untrusted_plugins: opts.allow_untrusted_plugins,
            trusted_scripts: false,
            configuration: &opts.configuration,
            generate_dsyms: opts.generate_dsyms,
            script_env: &opts.script_env,
            host_plugin_flags: &host_plugin_flags,
            phase2_origin: None,
        },
        &build_ctx,
    )
    .map_err(|e| {
        e.context(DirectBuildTarget {
            name: target_label.clone(),
        })
    })?;
    let spm_ms = t_spm.elapsed().as_millis() as u64;

    let config_scope = opts.platform.products_dir_name(&opts.configuration);
    let products_dir = opts.work_dir.join("Products").join(&config_scope);
    fs::create_dir_all(&products_dir)?;
    let state_root = opts.work_dir.join("state").join(&config_scope);
    fs::create_dir_all(&state_root)?;

    let t_link = Instant::now();
    let mut linked_executables: Vec<PathBuf> = Vec::new();
    let mut staged_bundles: BTreeSet<String> = BTreeSet::new();
    let empty_built_deps: BTreeMap<String, BuiltDirectTarget> = BTreeMap::new();
    let mut sign_ms: u64 = 0;

    for spec in &selected_targets {
        if let Some(art) = spm_compiled.built_targets.get(&spec.key) {
            if let Some(ref arch_path) = art.archive_path
                && arch_path.is_file()
            {
                let dst = products_dir.join(format!("lib{}.a", spec.module_name));
                clone_or_copy_entry(arch_path, &dst)?;
            }
            if let Some(ref smod_dir) = art.swiftmodule_dir {
                let smod_file = smod_dir.join(format!("{}.swiftmodule", spec.module_name));
                if smod_file.exists() {
                    let dst = products_dir.join(format!("{}.swiftmodule", spec.module_name));
                    clone_or_copy_entry(&smod_file, &dst)?;
                }
            }
        }

        let dep_order = collect_spm_dep_closure_ordered(spec, &spm_compiled.graph);
        let target_spm_deps: Vec<BuiltDirectSpmTarget> = dep_order
            .iter()
            .filter_map(|k| spm_compiled.built_targets.get(k).cloned())
            .collect();

        for dep_art in &target_spm_deps {
            if let Some(ref bpath) = dep_art.resource_bundle
                && let Some(fname) = bpath.file_name().and_then(|s| s.to_str())
                && staged_bundles.insert(fname.to_string())
            {
                clone_or_copy_entry(bpath, &products_dir.join(fname))?;
            }
        }

        if spec.target_type == SpmTargetType::Executable {
            let pbx_exec = build_spm_executable_pbx_target(spec, opts, &min_os);
            let exec_out = products_dir.join(&spec.name);
            let mut force_load_keys = BTreeSet::new();
            force_load_keys.insert(spec.key.clone());

            let mut resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice> = Vec::new();
            for dep_art in &target_spm_deps {
                for xcf in &dep_art.xcframeworks {
                    if !resolved_xcframeworks
                        .iter()
                        .any(|x| x.xcframework_dir == xcf.xcframework_dir)
                    {
                        resolved_xcframeworks.push(xcf.clone());
                    }
                }
            }

            let state_path = state_root.join(format!("spm-exec-{}.json", spec.module_name));
            let prev_state = load_bundle_state(&state_path);

            let (link_key, _, _) = link_target_cached_direct(
                &LinkTargetSpec {
                    target: &pbx_exec,
                    is_dylib: false,
                    is_appex: false,
                    is_unit_test: false,
                    export_dynamic: false,
                    bundle_loader: None,
                    is_debug,
                    install_name: None,
                    triple: &triple,
                    source_root: &confine_root,
                    object_files: &[],
                    built_deps: &empty_built_deps,
                    dep_graph: None,
                    spm_deps: &target_spm_deps,
                    force_load_spm_keys: Some(&force_load_keys),
                    xcframeworks: &resolved_xcframeworks,
                    out_path: &exec_out,
                    prev_link_key: Some(&prev_state.link_key),
                    simulator_entitlements: None,
                },
                &build_ctx,
            )
            .map_err(|e| {
                e.context(DirectBuildTarget {
                    name: target_label.clone(),
                })
            })?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = fs::metadata(&exec_out) {
                    let mut perm = meta.permissions();
                    perm.set_mode(perm.mode() | 0o755);
                    let _ = fs::set_permissions(&exec_out, perm);
                }
            }

            for xcf in &resolved_xcframeworks {
                if xcf.linkage == XcFrameworkLinkage::DynamicFramework {
                    stage_dynamic_xcframework_into_app(xcf, &products_dir, &spm_tuning.arch)?;
                }
                stage_xcframework_companion_bundles(xcf, &products_dir)?;
            }

            if opts.code_sign && (prev_state.link_key != link_key || !exec_out.is_file()) {
                let t_sign = Instant::now();
                let sign_opts = PureSignOptions {
                    identifier: pbx_exec.bundle_id.clone(),
                    team_id: opts.team_id.clone(),
                    entitlements: None,
                    info_plist_bytes: None,
                    code_resources_bytes: None,
                    material: opts.signing_material.clone(),
                };
                sign_macho_file_pure(&exec_out, &sign_opts)?;
                sign_ms = sign_ms.saturating_add(t_sign.elapsed().as_millis() as u64);
            }

            let mut next_state = prev_state;
            next_state.link_key = link_key;
            let _ = save_bundle_state(&state_path, &next_state);
            linked_executables.push(exec_out);
        }
    }

    let link_ms = (t_link.elapsed().as_millis() as u64).saturating_sub(sign_ms);
    let app_path = if linked_executables.len() == 1 {
        linked_executables.remove(0)
    } else {
        products_dir.clone()
    };

    let t_finalize = Instant::now();
    counters.join_bg_cas();
    stat_cache.save_if_dirty();
    let finalize_ms = t_finalize.elapsed().as_millis() as u64;

    let mut trace_spans = spm_compiled.trace_spans;
    trace_spans.sort_by(|a, b| {
        a.start_ms
            .total_cmp(&b.start_ms)
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.name.cmp(&b.name))
    });
    for (idx, sp) in trace_spans.iter_mut().enumerate() {
        sp.id = format!("direct-{:03}", idx + 1);
    }

    let total_seconds = t_total.elapsed().as_secs_f64();
    let cas_quarantined =
        xcloom_core::cas_entry::quarantined_total().saturating_sub(quarantined_before) as usize;
    let recompute = xcloom_core::cas_entry::recompute_totals().since(recompute_before);

    Ok(MacosDirectBuildResult {
        engine: "direct".to_string(),
        project_kind: LinuxProjectKind::SwiftPackage,
        target_name: target_label,
        bundle_id: String::new(),
        short_version: "1.0".to_string(),
        build_number: "1".to_string(),
        minimum_os_version: min_os,
        platform: tc.platform.as_str().to_string(),
        app_path,
        products_dir,
        dsym_paths: Vec::new(),
        app_swiftmodule_dir: None,
        ipa_path: None,
        ipa_bytes: None,
        embedded_profile_bundle_ids: Vec::new(),
        total_seconds,
        phase_timings_ms: MacosDirectPhaseTimingsMs {
            plan_ms,
            spm_ms,
            scripts_ms: 0,
            compile_ms: 0,
            assets_ms: 0,
            link_ms,
            bundle_sign_ms: sign_ms,
            dsym_ms: 0,
            finalize_ms,
            receipt_ms: receipt_check_ms,
        },
        cas_hits: counters.hits.load(Ordering::Relaxed),
        cas_misses: counters.misses.load(Ordering::Relaxed),
        cas_quarantined,
        cas_entries_reused: recompute.hits,
        cas_hits_with_cost: recompute.hits_with_cost,
        cas_saved_recompute_ms: recompute.saved_recompute_ms(),
        warnings: Vec::new(),
        diagnostics: counters.take_diagnostics(),
        compiled_swift_targets: counters.compiled_swift.load(Ordering::Relaxed),
        cached_swift_targets: counters.cached_swift.load(Ordering::Relaxed),
        compiled_spm_targets: counters.compiled_spm.load(Ordering::Relaxed),
        cached_spm_targets: counters.cached_spm.load(Ordering::Relaxed),
        compiled_actool_catalogs: counters.compiled_actool.load(Ordering::Relaxed),
        cached_actool_catalogs: counters.cached_actool.load(Ordering::Relaxed),
        compiled_clang_units: counters.compiled_clang.load(Ordering::Relaxed),
        compiled_resources: counters.compiled_resources.load(Ordering::Relaxed),
        compiled_delegated_targets: counters.compiled_delegated.load(Ordering::Relaxed),
        linked_targets: counters.linked_targets.load(Ordering::Relaxed),
        signed_bundles: counters.signed_bundles.load(Ordering::Relaxed),
        cas_miss_examples: counters.take_miss_examples(),
        abi_pruned_targets: counters.abi_pruned_targets.load(Ordering::Relaxed),
        perfile_o_hits: counters.perfile_o_hits.load(Ordering::Relaxed),
        perfile_o_misses: counters.perfile_o_misses.load(Ordering::Relaxed),
        explicit_module_hits: counters.explicit_module_hits.load(Ordering::Relaxed),
        explicit_module_misses: counters.explicit_module_misses.load(Ordering::Relaxed),
        explicit_scan_cache_hits: counters.explicit_scan_cache_hits.load(Ordering::Relaxed),
        explicit_module_fallback: counters.explicit_module_fallback.load(Ordering::Relaxed),
        delegated_targets: Vec::new(),
        used_global_cas_entries: counters.take_used_global_entries(),
        trace_spans,
        perf_audit: counters.perf_audit(),
        always_run_scripts: Vec::new(),
        receipt_hit: false,
        receipt_skip_reason: None,
        receipt_skip_path: None,
        action_key_breakdowns: counters.take_action_breakdowns(),
        action_breakdowns_truncated: counters.take_action_breakdowns_truncated(),
        variant_id: Some(opts.effective_variant().id().to_string()),
        transformed_swift_files: counters.transformed_swift_files.load(Ordering::Relaxed),
        source_tagged_sites: counters.source_tagged_sites.load(Ordering::Relaxed),
    })
}

pub(crate) fn resolve_standalone_spm_tuning(
    extra_build_settings: &BTreeMap<String, String>,
    is_debug: bool,
    target_arch: &str,
    opts_hot_ready: bool,
) -> SpmBuildTuning {
    let mut spm_tuning =
        SpmBuildTuning::from_build_settings(extra_build_settings, is_debug, target_arch);
    spm_tuning.hot_ready = (spm_tuning.hot_ready || opts_hot_ready) && is_debug;
    spm_tuning.explicit_hot_ready = opts_hot_ready && is_debug;
    spm_tuning
}

#[cfg(test)]
#[path = "spm_pkg_build_tests.rs"]
mod hot_ready_tests;
