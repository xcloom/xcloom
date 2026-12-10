use super::spm_tests_build::build_standalone_spm_direct_tests;
use super::*;
use crate::pbxproj_build::{
    build_resolved_xctest_info_plist_with_manifest, compute_object_cache_toolchain_digest,
    detect_project_kind, split_shell_words, LinuxProjectKind, PbxProject, PbxSourceFile,
    ResolvedPbxTarget, SourceLanguage,
};
use crate::spm_graph::{collect_and_reconcile_pbx_spm_seeds, load_full_spm_graph, StatHashCache};
use crate::spm_macros::{
    discover_host_swift_plugin_dirs, swiftc_host_plugin_args, CompiledHostMacroPlugin,
};
use crate::xcframework::{
    resolve_xcframework_slice_for_target, stage_dynamic_xcframework_into_app,
    stage_xcframework_companion_bundles, ResolvedXcFrameworkSlice, XcFrameworkLinkage,
};
use crate::xcodegen::{
    parse_xcodegen_file, xcodegen_resolve_scheme_target_hint,
    xcodegen_resolve_scheme_testable_names, xcodegen_scheme_unsupported_inputs,
};
use crate::xcscheme::{resolve_scheme_blueprint_name, resolve_scheme_testable_names};
use anyhow::{bail, Result};
use plist::{Dictionary, Value as PlistValue};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::Instant;
use xcloom_car::merge_partial_info_plist;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_sign::{sign_app_tree_pure, write_entitlements_plist_file, SigningMaterial};

/// Environment variable disabling direct-engine test/build cache reuse (`1`/`true`/`yes`/`on`).
pub const XCLOOM_DIRECT_NO_CACHE_ENV: &str = "XCLOOM_DIRECT_NO_CACHE";

/// True when `XCLOOM_DIRECT_NO_CACHE` is set to a truthy value (`1`/`true`/`yes`/`on`).
pub fn direct_no_cache_env_enabled() -> bool {
    std::env::var(XCLOOM_DIRECT_NO_CACHE_ENV)
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

/// Options for zero-`xcodebuild` `.xctest` unit-test bundle compilation (`build_macos_direct_tests`).
#[derive(Clone)]
pub struct MacosDirectTestBuildOptions {
    pub project_path: PathBuf,
    pub project_kind: LinuxProjectKind,
    pub platform: ApplePlatform,
    pub scheme_or_target: Option<String>,
    pub configuration: String,
    pub developer_dir: Option<PathBuf>,
    pub work_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub global_cache_dir: Option<PathBuf>,
    pub cloned_source_packages_dirs: Vec<PathBuf>,
    pub allow_untrusted_plugins: bool,
    /// Permit running `PBXShellScriptBuildPhase` scripts on host app / dependency targets
    /// (distinct from `allow_untrusted_plugins`, matching `MacosDirectBuildOptions`).
    pub allow_run_scripts: bool,
    pub extra_build_settings: BTreeMap<String, String>,
    /// Extra environment variables (e.g., `NODE_BINARY`, `FLUTTER_ROOT`) forwarded to trusted
    /// `PBXShellScriptBuildPhase` scripts on host apps and dependencies.
    pub script_env: BTreeMap<String, String>,
    /// Same as `MacosDirectBuildOptions::workspace_confine_root`.
    pub workspace_confine_root: Option<PathBuf>,
    /// When `true` (or when `XCLOOM_DIRECT_NO_CACHE` is truthy), bypass CAS reads and clear
    /// prior test bundle/object state in `work_dir` so all test targets compile and link fresh.
    pub no_cache: bool,
    /// Optional strict `--only-testing` specifiers (`Target`, `Target/Suite`, or
    /// `Target/Suite/testMethod`). Direct Engine validates every target component up front so
    /// unsupported `bundle.ui-testing` targets and unmatched target names fail closed instead of
    /// being silently skipped.
    pub only_testing: Vec<String>,
    /// Typed filter specs distinguishing strict `--only-testing` from permissive `--filter`
    /// (`ClassName` / `ClassName/testMethod`). When non-empty, supersedes `only_testing`.
    pub filter_specs: Vec<DirectTestFilterSpec>,
    /// Recorded Swift Testing (`@Test`) IDs (populated during `--only-failed` / `--retry-flakes`)
    /// exempt from target-prefix validation alongside syntactically detected Swift Testing IDs.
    pub swift_testing_filter_ids: BTreeSet<String>,
}

impl MacosDirectTestBuildOptions {
    pub fn new(
        project_path: impl Into<PathBuf>,
        work_dir: impl Into<PathBuf>,
        cache_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            project_path: project_path.into(),
            project_kind: LinuxProjectKind::Auto,
            platform: ApplePlatform::IosSimulator,
            scheme_or_target: None,
            configuration: "Debug".to_string(),
            developer_dir: None,
            work_dir: work_dir.into(),
            cache_dir: cache_dir.into(),
            global_cache_dir: None,
            cloned_source_packages_dirs: Vec::new(),
            allow_untrusted_plugins: true,
            allow_run_scripts: false,
            extra_build_settings: BTreeMap::new(),
            script_env: BTreeMap::new(),
            workspace_confine_root: None,
            no_cache: false,
            only_testing: Vec::new(),
            filter_specs: Vec::new(),
            swift_testing_filter_ids: BTreeSet::new(),
        }
    }

    /// Override the build configuration used when building unit tests and any `TEST_HOST` app.
    pub fn with_configuration(mut self, configuration: impl Into<String>) -> Self {
        let cfg = configuration.into();
        let trimmed = cfg.trim();
        if !trimmed.is_empty() {
            self.configuration = trimmed.to_string();
        }
        self
    }

    pub(super) fn effective_filter_specs(&self) -> Vec<DirectTestFilterSpec> {
        if !self.filter_specs.is_empty() {
            return self.filter_specs.clone();
        }
        self.only_testing
            .iter()
            .map(|s| DirectTestFilterSpec::only_testing(s.clone()))
            .collect()
    }
}

/// One compiled & signed `.xctest` unit-test bundle ready for execution via `simctl spawn ... xctest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuiltDirectTestBundle {
    pub target_name: String,
    pub module_name: String,
    pub xctest_bundle_path: PathBuf,
    pub xctest_executable_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_host_app_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_host_bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_host_executable_path: Option<PathBuf>,
    /// Optional `.storekit` configuration file (from `.xcscheme` `<StoreKitConfigurationFileReference>`
    /// or bundled inside the `.xctest` resources) to pre-stage into `storekitd`'s Octane directory
    /// before launching a hosted iOS Simulator test process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storekit_configuration_path: Option<PathBuf>,
    pub products_dir: PathBuf,
    pub uses_xctest: bool,
    pub uses_swift_testing: bool,
    /// Per-target skipped test identifiers from `.xcscheme` `<SkippedTests>` or `.xctestplan`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_tests: Vec<String>,
    /// Per-target selected test identifiers from `.xcscheme` `<SelectedTests>` or `.xctestplan`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected_tests: Vec<String>,
    /// When `true`, only `selected_tests` run (allowlist mode).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub selection_is_allowlist: bool,
}

/// Output of `build_macos_direct_tests` with toolchain runtime paths required to run `.xctest`
/// bundles directly on iOS Simulator or macOS without `xcodebuild`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacosDirectTestBuildResult {
    pub engine: String,
    pub project_kind: LinuxProjectKind,
    pub platform: String,
    pub developer_dir: PathBuf,
    pub sdk_path: PathBuf,
    pub xctest_agent_bin: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swift_testing_runner_bin: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swift_testing_inject_dylib: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xctest_host_inject_dylib: Option<PathBuf>,
    pub platform_frameworks_dir: PathBuf,
    pub platform_private_frameworks_dir: PathBuf,
    pub platform_usr_lib_dir: PathBuf,
    pub products_dir: PathBuf,
    pub bundles: Vec<BuiltDirectTestBundle>,
    /// Resolved and macro-expanded environment variables from `.xcscheme` / `.xctestplan`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub test_env: BTreeMap<String, String>,
    /// Resolved and macro-expanded CLI arguments from `.xcscheme` / `.xctestplan`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub test_args: Vec<String>,
    pub build_seconds: f64,
    pub cas_hits: usize,
    pub cas_misses: usize,
    #[serde(default)]
    pub compiled_spm_targets: usize,
    #[serde(default)]
    pub cached_spm_targets: usize,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
    /// Global CAS `(bucket, entry_name)` pairs reused during this test build (including any
    /// `TEST_HOST` app build) so `--remote-cas` publishes warm global entries alongside fresh ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub used_global_cas_entries: Vec<(String, String)>,
    /// Dependency targets of the test bundles built by `xcodebuild -target` (Layer 2 hybrid
    /// delegation), by name. Host apps report their own in their build.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegated_targets: Vec<String>,
}

pub(super) fn detect_test_frameworks(
    swift_files: &[&PbxSourceFile],
    c_family: &[&PbxSourceFile],
) -> (bool, bool) {
    let mut uses_xctest = !c_family.is_empty();
    let mut uses_swift_testing = false;
    for sf in swift_files {
        if let Ok(txt) = SwiftSourceReader::read_utf8(&sf.path) {
            if txt.contains("import XCTest") || txt.contains("XCTestCase") {
                uses_xctest = true;
            }
            if txt.contains("import Testing") || txt.contains("@Test") {
                uses_swift_testing = true;
            }
        }
    }
    (uses_xctest, uses_swift_testing)
}

struct LoadedDirectTestProject {
    proj: PbxProject,
    effective_target_hint: Option<String>,
    testable_names: Vec<String>,
    confine_root: PathBuf,
    scheme_file: Option<PathBuf>,
}

fn load_direct_test_project(
    resolved_kind: LinuxProjectKind,
    resolved_project_path: &Path,
    opts: &MacosDirectTestBuildOptions,
    tc: &MacosDirectToolchain,
    stat_cache: &StatHashCache,
) -> Result<LoadedDirectTestProject> {
    let (proj, effective_target_hint, testable_names, scheme_file, confine_root) =
        match resolved_kind {
            LinuxProjectKind::XcWorkspace => {
                let confine_root = opts.workspace_confine_root.clone().or_else(|| {
                    super::preflight::resolve_workspace_confine_root(
                        &opts.project_path,
                        resolved_project_path,
                    )
                });
                let ws = super::preflight::load_or_parse_xcworkspace_cached_confined(
                    resolved_project_path,
                    confine_root.as_deref(),
                    opts.scheme_or_target.as_deref(),
                    &opts.configuration,
                    opts.platform,
                    &tc.sdk_version,
                    &opts.extra_build_settings,
                    &opts.cache_dir,
                    stat_cache,
                )?;
                let confine = confine_root.unwrap_or_else(|| ws.merged_project.source_root.clone());
                (
                    ws.merged_project,
                    ws.effective_target_hint,
                    ws.testable_names,
                    ws.scheme_file,
                    confine,
                )
            }
            LinuxProjectKind::XcodeProj => {
                let xcodeproj_dir = if resolved_project_path.file_name().and_then(|s| s.to_str())
                    == Some("project.pbxproj")
                {
                    resolved_project_path
                        .parent()
                        .unwrap_or(resolved_project_path)
                        .to_path_buf()
                } else {
                    resolved_project_path.to_path_buf()
                };
                let confine_root = opts.workspace_confine_root.clone().unwrap_or_else(|| {
                    let repo_base = xcodeproj_dir.parent().unwrap_or(&xcodeproj_dir);
                    let untrusted_pr =
                        !opts.allow_untrusted_plugins || xcloom_core::config::is_untrusted_pr_env();
                    let vcfg = xcloom_core::config::XCLoomRepoConfig::load_optional_with_policy(
                        repo_base,
                        untrusted_pr,
                    )
                    .ok()
                    .flatten();
                    super::preflight::resolve_trusted_project_confine_root(
                        repo_base,
                        &xcodeproj_dir,
                        vcfg.as_ref(),
                        !opts.allow_run_scripts,
                    )
                });
                let proj = crate::pbxproj_build::parse_xcodeproj_with_subprojects_graph(
                    resolved_project_path,
                    Some(&confine_root),
                    |xp_dir, member_confine| {
                        super::preflight::load_or_parse_xcodeproj_cached_confined(
                            xp_dir,
                            &opts.configuration,
                            opts.platform,
                            &tc.sdk_version,
                            &opts.extra_build_settings,
                            &opts.cache_dir,
                            stat_cache,
                            Some(member_confine),
                        )
                    },
                )?;
                let testables = opts
                    .scheme_or_target
                    .as_deref()
                    .map(|s| resolve_scheme_testable_names(&xcodeproj_dir, s, Some(&confine_root)))
                    .unwrap_or_default();
                let scheme_hint = opts.scheme_or_target.as_deref().map(|s| {
                    if proj
                        .targets
                        .iter()
                        .any(|t| t.name == s || t.product_name == s)
                    {
                        s.to_string()
                    } else {
                        resolve_scheme_blueprint_name(&xcodeproj_dir, s, Some(&confine_root))
                            .unwrap_or_else(|| s.to_string())
                    }
                });
                let scheme_file = opts
                    .scheme_or_target
                    .as_deref()
                    .and_then(|s| crate::xcscheme::xcodeproj_scheme_file(&xcodeproj_dir, s));
                (proj, scheme_hint, testables, scheme_file, confine_root)
            }
            LinuxProjectKind::XcodeGen => {
                let mut proj = parse_xcodegen_file(
                    resolved_project_path,
                    &opts.configuration,
                    Some(&tc.sdk_version),
                )?;
                apply_extra_build_settings_to_targets(&mut proj, &opts.extra_build_settings)?;
                let confine = proj.source_root.clone();
                let scheme_str = opts.scheme_or_target.as_deref().unwrap_or("");
                let testables = xcodegen_resolve_scheme_testable_names(
                    resolved_project_path,
                    &proj.source_root,
                    scheme_str,
                );
                let hint = xcodegen_resolve_scheme_target_hint(
                    resolved_project_path,
                    &proj.source_root,
                    scheme_str,
                    &proj,
                )
                .or_else(|| opts.scheme_or_target.clone());
                (proj, hint, testables, None, confine)
            }
            LinuxProjectKind::SwiftPackage | LinuxProjectKind::Auto => unreachable!(),
        };
    // The same scheme check as the test preflight, for runs that skip it (`--engine direct`).
    crate::unsupported::enforce_supported_inputs(
        &crate::xcscheme::scheme_file_unsupported_inputs_for_platform(
            scheme_file.as_deref(),
            Some(&confine_root),
            crate::xcscheme::SchemeUse::Test,
            Some(opts.platform),
        ),
        &BTreeSet::new(),
    )?;
    // `XcodeProj` and `XcWorkspace` already evaluate `opts.extra_build_settings` through
    // `SettingsStack` (expanding `$(inherited)` / `$(VAR)` cleanly), while `XcodeGen` calls
    // `apply_extra_build_settings_to_targets` above. Re-applying here would duplicate flags.
    Ok(LoadedDirectTestProject {
        proj,
        effective_target_hint,
        testable_names,
        confine_root,
        scheme_file,
    })
}

fn ensure_host_app_built(
    host_app: &ResolvedPbxTarget,
    opts: &MacosDirectTestBuildOptions,
    counters: &CasCounters,
    warnings: &mut Vec<String>,
    host_apps_built: &mut BTreeMap<String, MacosDirectBuildResult>,
) -> Result<()> {
    if host_apps_built.contains_key(&host_app.id) {
        return Ok(());
    }
    let mut app_opts =
        MacosDirectBuildOptions::new(&opts.project_path, &opts.work_dir, &opts.cache_dir);
    app_opts.project_kind = opts.project_kind;
    app_opts.platform = opts.platform;
    app_opts.scheme_or_target = Some(host_app.name.clone());
    app_opts.configuration = opts.configuration.clone();
    app_opts.developer_dir = opts.developer_dir.clone();
    app_opts.global_cache_dir = opts.global_cache_dir.clone();
    app_opts.cloned_source_packages_dirs = opts.cloned_source_packages_dirs.clone();
    app_opts.allow_untrusted_plugins = opts.allow_untrusted_plugins;
    app_opts.allow_run_scripts = opts.allow_run_scripts;
    app_opts.extra_build_settings = opts.extra_build_settings.clone();
    app_opts.script_env = opts.script_env.clone();
    app_opts.workspace_confine_root = opts.workspace_confine_root.clone();
    app_opts.emit_app_swiftmodule = true;
    app_opts.code_sign = true;
    app_opts.scheme_use = None;
    let app_res = build_macos_direct(&app_opts)?;
    counters.hits.fetch_add(app_res.cas_hits, Ordering::Relaxed);
    counters
        .misses
        .fetch_add(app_res.cas_misses, Ordering::Relaxed);
    counters.record_diagnostics(&app_res.diagnostics);
    for (bucket, entry) in &app_res.used_global_cas_entries {
        counters.record_global_use(bucket, entry);
    }
    warnings.extend(app_res.warnings.iter().cloned());
    host_apps_built.insert(host_app.id.clone(), app_res);
    Ok(())
}

pub(super) fn app_bundle_executable_path(
    app_path: &Path,
    product_name: &str,
    platform: ApplePlatform,
) -> PathBuf {
    if platform == ApplePlatform::MacOs {
        let deep = app_path.join("Contents/MacOS").join(product_name);
        if deep.is_file() {
            return deep;
        }
        let flat = app_path.join(product_name);
        if flat.is_file() {
            return flat;
        }
        deep
    } else {
        app_path.join(product_name)
    }
}

fn build_host_apps_and_collect_order<'a>(
    proj: &'a PbxProject,
    test_targets: &[&'a ResolvedPbxTarget],
    opts: &MacosDirectTestBuildOptions,
    counters: &CasCounters,
    warnings: &mut Vec<String>,
) -> Result<(
    BTreeMap<String, MacosDirectBuildResult>,
    Vec<&'a ResolvedPbxTarget>,
)> {
    // 1. Build any referenced `TEST_HOST` host applications first (emitting `.swiftmodule` +
    //    `-enable-testing` so `@testable import HostApp` resolves cleanly).
    let mut host_apps_built: BTreeMap<String, MacosDirectBuildResult> = BTreeMap::new();
    let mut resolved_hosts: Vec<&'a ResolvedPbxTarget> = Vec::new();
    for tt in test_targets {
        if let Some(host_app) = proj.resolve_host_app_target_for_test(tt) {
            ensure_host_app_built(host_app, opts, counters, warnings, &mut host_apps_built)?;
            if !resolved_hosts.iter().any(|h| h.id == host_app.id) {
                resolved_hosts.push(host_app);
            }
        }
    }

    // 2. Collect topological build order of all non-app dependencies (including transitive
    //    dependencies of any `TEST_HOST` app so `@testable import HostApp` sees the host app's
    //    in-project frameworks/static libraries) + unit-test targets.
    let mut combined_order: Vec<&ResolvedPbxTarget> = Vec::new();
    let mut seen_order: BTreeSet<&str> = BTreeSet::new();
    for host_app in &resolved_hosts {
        for t in proj.topological_build_order(&host_app.id)? {
            if t.id == host_app.id || !target_supports_platform(t, opts.platform) {
                continue;
            }
            if t.product_type == "com.apple.product-type.application" {
                continue;
            }
            if seen_order.insert(t.id.as_str()) {
                combined_order.push(t);
            }
        }
    }
    for tt in test_targets {
        for t in proj.topological_build_order(&tt.id)? {
            if t.id != tt.id && !target_supports_platform(t, opts.platform) {
                continue;
            }
            if t.product_type == "com.apple.product-type.application" {
                ensure_host_app_built(t, opts, counters, warnings, &mut host_apps_built)?;
                continue;
            }
            if seen_order.insert(t.id.as_str()) {
                combined_order.push(t);
            }
        }
    }
    Ok((host_apps_built, combined_order))
}

#[allow(clippy::too_many_arguments)]
fn build_test_dependencies(
    proj: &PbxProject,
    resolved_project_path: &Path,
    combined_order: &[&ResolvedPbxTarget],
    host_apps_built: &BTreeMap<String, MacosDirectBuildResult>,
    delegated_ids: &BTreeSet<String>,
    opts: &MacosDirectTestBuildOptions,
    default_min_os: &str,
    repo_min_dt: Option<&str>,
    is_debug: bool,
    state_root: &Path,
    host_plugin_flags: &[String],
    base_ctx: &DirectBuildCtx<'_>,
) -> Result<(CompiledSpmGraphOut, BTreeMap<String, BuiltDirectTarget>)> {
    let tc = base_ctx.tc;
    // `@testable import App` loads the host app's `.swiftmodule`, which imports every SwiftPM
    // product the app links; the test compile needs those modules too, not only the products the
    // test target lists itself.
    let mut spm_seed_targets: Vec<&ResolvedPbxTarget> = combined_order.to_vec();
    for app_id in host_apps_built.keys() {
        if let Some(app_t) = proj.targets.iter().find(|t| &t.id == app_id)
            && !spm_seed_targets.iter().any(|t| t.id == app_t.id)
        {
            spm_seed_targets.push(app_t);
        }
    }
    let has_spm_deps = spm_seed_targets
        .iter()
        .any(|t| !t.swift_package_products.is_empty());
    let spm_compiled = if has_spm_deps {
        let spm_seeds = collect_and_reconcile_pbx_spm_seeds(
            proj,
            &spm_seed_targets,
            &opts.cloned_source_packages_dirs,
        );
        if !opts.allow_untrusted_plugins {
            for local_pkg in &spm_seeds.locals {
                crate::spm_macros::enforce_zero_trust_spm_tree(
                    local_pkg,
                    &proj.source_root,
                    Some(&opts.work_dir),
                    false,
                )?;
            }
        }
        let spm_graph = load_full_spm_graph(
            &tc.swift_bin,
            &tc.developer_dir,
            &tc.swift_version,
            &opts.cache_dir,
            opts.global_cache_dir.as_deref(),
            &proj.source_root,
            &spm_seeds.locals,
            &spm_seeds.remotes,
            &spm_seeds.products,
            &opts.cloned_source_packages_dirs,
            opts.platform,
            is_debug,
            opts.allow_untrusted_plugins,
        )?;
        let target_arch = macos_direct_target_arch(tc.platform, &opts.extra_build_settings);
        let spm_tuning =
            SpmBuildTuning::from_build_settings(&opts.extra_build_settings, is_debug, &target_arch);
        compile_full_spm_graph_direct(
            spm_graph,
            &SpmGraphCompileSpec {
                pbx_targets: &spm_seed_targets,
                delegated_target_ids: delegated_ids,
                extra_spm_roots: &[],
                app_target_id: "",
                project_path: Some(resolved_project_path),
                source_root: &proj.source_root,
                work_root: &opts.work_dir,
                min_os: default_min_os,
                repo_min_dt,
                is_debug,
                tuning: &spm_tuning,
                allow_untrusted_plugins: opts.allow_untrusted_plugins,
                trusted_scripts: opts.allow_untrusted_plugins && opts.allow_run_scripts,
                configuration: &opts.configuration,
                generate_dsyms: false,
                script_env: &opts.script_env,
                host_plugin_flags,
                phase2_origin: None,
            },
            base_ctx,
        )?
    } else {
        CompiledSpmGraphOut::default()
    };

    let mut built_deps: BTreeMap<String, BuiltDirectTarget> = BTreeMap::new();
    for (app_id, app_res) in host_apps_built {
        if let Some(app_t) = proj.targets.iter().find(|t| &t.id == app_id) {
            let app_exec =
                app_bundle_executable_path(&app_res.app_path, &app_t.product_name, tc.platform);
            built_deps.insert(
                app_id.clone(),
                BuiltDirectTarget {
                    module_name: app_t.module_name.clone(),
                    product_name: app_t.product_name.clone(),
                    bundle_id: app_res.bundle_id.clone(),
                    short_version: app_res.short_version.clone(),
                    product_type: app_t.product_type.clone(),
                    link_path: Some(app_exec),
                    unstripped_macho_path: None,
                    swiftmodule_dir: app_res.app_swiftmodule_dir.clone(),
                    swiftmodule_abi_digest: None,
                    swiftmodule_abi_pruned: false,
                    swift_recompiled_this_build: false,
                    dynamic_export_digest: None,
                    is_mergeable: false,
                    public_header_dirs: Vec::new(),
                    compile_framework_dir: None,
                    modulemap_path: None,
                    framework_bundle: None,
                    appex_bundle: None,
                    resource_bundle: None,
                    bundle_digest: String::new(),
                    explicit_entitlements: None,
                    resolved_xcframeworks: Vec::new(),
                    has_cxx: false,
                    pre_signed: true,
                    embedded_profile_bundle_id: None,
                    embedded_dynamic_spm_frameworks: Vec::new(),
                    hot_entry: None,
                },
            );
        }
    }

    let mut dep_build_opts =
        MacosDirectBuildOptions::new(&opts.project_path, &opts.work_dir, &opts.cache_dir);
    dep_build_opts.project_kind = opts.project_kind;
    dep_build_opts.cloned_source_packages_dirs = opts.cloned_source_packages_dirs.clone();
    dep_build_opts.platform = opts.platform;
    dep_build_opts.configuration = opts.configuration.clone();
    dep_build_opts.developer_dir = opts.developer_dir.clone();
    dep_build_opts.global_cache_dir = opts.global_cache_dir.clone();
    dep_build_opts.allow_untrusted_plugins = opts.allow_untrusted_plugins;
    dep_build_opts.allow_run_scripts = opts.allow_run_scripts;
    dep_build_opts.extra_build_settings = opts.extra_build_settings.clone();
    dep_build_opts.script_env = opts.script_env.clone();
    dep_build_opts.workspace_confine_root = opts.workspace_confine_root.clone();
    dep_build_opts.code_sign = true;
    if dep_build_opts.platform == ApplePlatform::IosSimulator
        && dep_build_opts.team_id.is_empty()
        && dep_build_opts.allow_run_scripts
        && let Some(kc_team) = resolve_host_simulator_keychain_team()
    {
        dep_build_opts.team_id = kc_team;
    }

    for dep_t in combined_order {
        if dep_t.is_unit_test()
            || built_deps.contains_key(&dep_t.id)
            || !builds_as_dependency(dep_t, delegated_ids)
        {
            continue;
        }
        let (built, _) = build_dependency_target(
            &NonAppTargetBuildSpec {
                target: dep_t,
                proj,
                resolved_project_path,
                built_deps: &built_deps,
                spm_compiled: &spm_compiled,
                opts: &dep_build_opts,
                signing_material: &dep_build_opts.signing_material,
                effective_team_hint: &dep_build_opts.team_id,
                candidate_profiles: &[],
                repo_min_dt,
                is_debug,
                state_root,
                host_plugin_flags,
                jobs_override: Some(effective_jobs()),
            },
            delegated_ids.contains(&dep_t.id),
            base_ctx,
        )?;
        built_deps.insert(dep_t.id.clone(), built);
    }

    Ok((spm_compiled, built_deps))
}

#[allow(clippy::too_many_arguments)]
fn compile_and_bundle_pbx_test_target(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    resolved_project_path: &Path,
    opts: &MacosDirectTestBuildOptions,
    host_apps_built: &BTreeMap<String, MacosDirectBuildResult>,
    spm_compiled: &CompiledSpmGraphOut,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
    repo_min_dt: Option<&str>,
    is_debug: bool,
    products_dir: &Path,
    state_root: &Path,
    host_plugin_flags: &[String],
    base_ctx: &DirectBuildCtx<'_>,
) -> Result<BuiltDirectTestBundle> {
    let tc = base_ctx.tc;
    let target_arch = macos_direct_target_arch(tc.platform, &opts.extra_build_settings);
    let min_os = resolve_target_min_os(target, tc, repo_min_dt)?;
    let triple = macos_direct_target_triple_for_arch(tc.platform, &target_arch, &min_os);
    let tc_domain = compute_object_cache_toolchain_digest(
        &tc.swift_version,
        &tc.clang_version,
        &tc.sdk_version,
        &tc.sdk_build_version,
        &triple,
    );
    let target_work_dir = opts
        .work_dir
        .join("targets")
        .join(opts.platform.products_dir_name(&opts.configuration))
        .join(&target.module_name);
    fs::create_dir_all(&target_work_dir)?;

    let mut target_spm_deps =
        resolve_direct_spm_artifacts(&target.swift_package_products, spm_compiled)?;
    let direct_spm_keys: BTreeSet<String> = target_spm_deps.iter().map(|a| a.key.clone()).collect();
    let mut target_macro_plugins: Vec<CompiledHostMacroPlugin> = Vec::new();
    let mut resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice> = Vec::new();
    for xcf_p in &target.xcframeworks {
        resolved_xcframeworks.push(resolve_xcframework_slice_for_target(
            xcf_p,
            tc.sdk_target(),
            &target_arch,
        )?);
    }
    for spm_art in &target_spm_deps {
        for mp in &spm_art.macro_plugins {
            if !target_macro_plugins
                .iter()
                .any(|x| x.sha256_hex == mp.sha256_hex)
            {
                target_macro_plugins.push(mp.clone());
            }
        }
        for xcf in &spm_art.xcframeworks {
            if !resolved_xcframeworks
                .iter()
                .any(|x| x.xcframework_dir == xcf.xcframework_dir)
            {
                resolved_xcframeworks.push(xcf.clone());
            }
        }
    }
    // Walk transitive non-app Xcode target dependencies so test targets inherit transitive
    // SwiftPM modules, macro plugins, and XCFrameworks cleanly.
    let mut transitive_spm_prods: Vec<crate::pbxproj_build::PbxSwiftPackageProductDep> = Vec::new();
    {
        let targets_by_id: BTreeMap<&str, &ResolvedPbxTarget> =
            proj.targets.iter().map(|t| (t.id.as_str(), t)).collect();
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut stack: Vec<&str> = target
            .dependency_target_ids
            .iter()
            .map(String::as_str)
            .collect();
        if let Some(ht) = proj.resolve_host_app_target_for_test(target) {
            stack.push(ht.id.as_str());
        }
        while let Some(did) = stack.pop() {
            if !visited.insert(did) {
                continue;
            }
            if let Some(dep_t) = targets_by_id.get(did).copied() {
                for prod in &dep_t.swift_package_products {
                    if !target.swift_package_products.contains(prod)
                        && !transitive_spm_prods.contains(prod)
                    {
                        transitive_spm_prods.push(prod.clone());
                    }
                }
                for next_id in &dep_t.dependency_target_ids {
                    stack.push(next_id.as_str());
                }
            }
        }
    }
    for sa in resolve_direct_spm_artifacts(&transitive_spm_prods, spm_compiled)? {
        for mp in &sa.macro_plugins {
            if !target_macro_plugins
                .iter()
                .any(|x| x.sha256_hex == mp.sha256_hex)
            {
                target_macro_plugins.push(mp.clone());
            }
        }
        for xcf in &sa.xcframeworks {
            if !resolved_xcframeworks
                .iter()
                .any(|x| x.xcframework_dir == xcf.xcframework_dir)
            {
                resolved_xcframeworks.push(xcf.clone());
            }
        }
        if !target_spm_deps
            .iter()
            .any(|x| x.module_name == sa.module_name)
        {
            target_spm_deps.push(sa);
        }
    }

    let implicit_compile_spm_deps: Vec<BuiltDirectSpmTarget> = {
        let mut all_prods = target.swift_package_products.clone();
        for p in &transitive_spm_prods {
            if !all_prods.contains(p) {
                all_prods.push(p.clone());
            }
        }
        let declared_keys: BTreeSet<&str> =
            target_spm_deps.iter().map(|a| a.key.as_str()).collect();
        resolve_direct_spm_compile_only_artifacts(&all_prods, spm_compiled)
            .into_iter()
            .filter(|a| !declared_keys.contains(a.key.as_str()))
            .collect()
    };
    for sa in &implicit_compile_spm_deps {
        for mp in &sa.macro_plugins {
            if !target_macro_plugins
                .iter()
                .any(|x| x.sha256_hex == mp.sha256_hex)
            {
                target_macro_plugins.push(mp.clone());
            }
        }
    }

    let mut dep_swiftmodules: Vec<(String, PathBuf, Option<[u8; 32]>)> = Vec::new();
    let mut dep_modulemaps: Vec<PathBuf> = Vec::new();
    let mut dep_framework_dirs: Vec<PathBuf> = Vec::new();
    let mut effective_header_dirs: Vec<PathBuf> = target
        .header_search_dirs
        .iter()
        .filter_map(|hd| {
            crate::pbxproj_build::remap_header_search_dir(
                hd,
                &tc.sdk_path,
                &proj.source_root,
                base_ctx.source_packages_dirs,
            )
        })
        .collect();
    let mut has_recompiled_abi_pruned_dep = collect_built_dep_compile_inputs(
        target,
        proj,
        built_deps,
        &mut dep_swiftmodules,
        &mut dep_modulemaps,
        &mut dep_framework_dirs,
        &mut effective_header_dirs,
    );
    let host_app_target = proj.resolve_host_app_target_for_test(target);
    if let Some(ht) = host_app_target {
        if collect_built_dep_compile_inputs(
            ht,
            proj,
            built_deps,
            &mut dep_swiftmodules,
            &mut dep_modulemaps,
            &mut dep_framework_dirs,
            &mut effective_header_dirs,
        ) {
            has_recompiled_abi_pruned_dep = true;
        }
        append_host_app_bridging_header_dirs(
            ht,
            &tc.sdk_path,
            &proj.source_root,
            base_ctx.source_packages_dirs,
            &mut effective_header_dirs,
        );
        if let Some(h_art) = built_deps.get(&ht.id)
            && let Some(ref sm) = h_art.swiftmodule_dir
            && !dep_swiftmodules
                .iter()
                .any(|(m, _, _)| m == &h_art.module_name)
        {
            dep_swiftmodules.push((
                h_art.module_name.clone(),
                sm.clone(),
                h_art.swiftmodule_abi_digest,
            ));
        }
    }
    for spm_art in target_spm_deps
        .iter()
        .chain(implicit_compile_spm_deps.iter())
    {
        if spm_art.recompiled_this_build && spm_art.abi_pruned {
            has_recompiled_abi_pruned_dep = true;
        }
        if let Some(ref hd) = spm_art.public_headers_dir
            && !effective_header_dirs.contains(hd)
        {
            effective_header_dirs.push(hd.clone());
        }
        if let Some(ref sm) = spm_art.swiftmodule_dir
            && !dep_swiftmodules
                .iter()
                .any(|(m, d, _)| m == &spm_art.module_name && d == sm)
        {
            dep_swiftmodules.push((
                spm_art.module_name.clone(),
                sm.clone(),
                spm_art.swiftmodule_digest,
            ));
        }
        if let Some(ref mm) = spm_art.modulemap_path
            && !dep_modulemaps.contains(mm)
        {
            dep_modulemaps.push(mm.clone());
        }
    }
    for spm_art in &implicit_compile_spm_deps {
        for xcf in &spm_art.xcframeworks {
            if xcf.framework_name.is_some() && !dep_framework_dirs.contains(&xcf.slice_dir) {
                dep_framework_dirs.push(xcf.slice_dir.clone());
            }
            if let Some(ref hd) = xcf.headers_dir
                && !effective_header_dirs.contains(hd)
            {
                effective_header_dirs.push(hd.clone());
            }
            if xcf.framework_name.is_none()
                && let Some(ref mm) = xcf.modulemap_path
                && !dep_modulemaps.contains(mm)
            {
                dep_modulemaps.push(mm.clone());
            }
        }
    }

    let extra_c_defs: Vec<String> = target
        .build_settings
        .get("GCC_PREPROCESSOR_DEFINITIONS")
        .map(|s| {
            split_shell_words(s)
                .into_iter()
                .filter(|t| !t.is_empty() && t != "$(inherited)")
                .map(|t| {
                    if t.starts_with("-D") {
                        t
                    } else {
                        format!("-D{t}")
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let extra_cflags: Vec<String> = target
        .build_settings
        .get("OTHER_CFLAGS")
        .map(|s| {
            split_shell_words(s)
                .into_iter()
                .filter(|t| !t.is_empty() && t != "$(inherited)")
                .collect()
        })
        .unwrap_or_default();
    validate_direct_flags_with_policy(
        &extra_cflags,
        crate::flag_policy::FlagDialect::Clang,
        &proj.source_root,
        base_ctx.flag_policy,
        "OTHER_CFLAGS",
    )?;
    let extra_cxxflags: Vec<String> = target
        .build_settings
        .get("OTHER_CPLUSPLUSFLAGS")
        .map(|s| {
            split_shell_words(s)
                .into_iter()
                .filter(|t| !t.is_empty() && t != "$(inherited)")
                .collect()
        })
        .unwrap_or_default();
    validate_direct_flags_with_policy(
        &extra_cxxflags,
        crate::flag_policy::FlagDialect::Clang,
        &proj.source_root,
        base_ctx.flag_policy,
        "OTHER_CPLUSPLUSFLAGS",
    )?;

    let dev_lang = target
        .build_settings
        .get("DEVELOPMENT_LANGUAGE")
        .cloned()
        .unwrap_or_else(|| "en".to_string());
    let device_families = resolve_target_devices(
        tc.platform,
        target
            .build_settings
            .get("TARGETED_DEVICE_FAMILY")
            .map(String::as_str),
    );

    let swift_files: Vec<&PbxSourceFile> = target
        .sources
        .iter()
        .filter(|s| s.language == SourceLanguage::Swift)
        .collect();
    let mut c_family: Vec<&PbxSourceFile> = target
        .sources
        .iter()
        .filter(|s| s.language != SourceLanguage::Swift)
        .collect();
    let (uses_xctest, uses_swift_testing) = detect_test_frameworks(&swift_files, &c_family);

    let test_target_ctx = DirectBuildCtx {
        tc_domain: Some(&tc_domain),
        ..*base_ctx
    };
    let mut extra_generated_swift: Vec<PathBuf> = Vec::new();
    let mut extra_generated_objc: Vec<PbxSourceFile> = Vec::new();
    let catalogs = target_asset_catalogs(target);
    if !catalogs.is_empty() {
        let act = compile_target_xcassets_actool_cached(
            target,
            &ActoolRequest {
                catalogs: &catalogs,
                source_root: &proj.source_root,
                dest_bundle_dir: None,
                min_os: &min_os,
                app_icon_name: None,
                accent_color_name: None,
                widget_bg_color_name: None,
                device_families: &device_families,
                dev_lang: &dev_lang,
                generate_swift_asset_symbols: target_generates_swift_asset_symbols(target),
                generate_swift_asset_symbol_extensions:
                    target_generates_swift_asset_symbol_extensions(target),
                asset_optimization: resolve_asset_catalog_optimization(&target.build_settings),
            },
            &test_target_ctx,
        )?;
        if let Some(sym) = act.generated_symbols_swift {
            extra_generated_swift.push(sym);
        }
    }
    if target_generates_string_catalog_symbols(target) {
        let xcstrings_files = target_xcstrings_files(target);
        if !xcstrings_files.is_empty() {
            for sym in generate_xcstrings_swift_symbols_cached(
                &xcstrings_files,
                &proj.source_root,
                &test_target_ctx,
            )? {
                if !extra_generated_swift.contains(&sym) {
                    extra_generated_swift.push(sym);
                }
            }
        }
    }

    let mut model_gen = GeneratedModelSources::default();
    if !target.core_data_models.is_empty()
        || !target.intent_definitions.is_empty()
        || !target.ml_models.is_empty()
    {
        if !target.core_data_models.is_empty() {
            let sw_ver = target_effective_swift_version_for_codegen(target);
            model_gen.extend(generate_momc_sources_cached(
                &target.core_data_models,
                &proj.source_root,
                &target.module_name,
                &min_os,
                sw_ver.as_deref(),
                &test_target_ctx,
            )?);
        }
        if !target.intent_definitions.is_empty() {
            model_gen.extend(compile_intentdefinitions_cached(
                target,
                &proj.source_root,
                &min_os,
                None,
                &test_target_ctx,
            )?);
        }
        if !target.ml_models.is_empty() {
            model_gen.extend(compile_coreml_models_cached(
                target,
                &proj.source_root,
                &min_os,
                None,
                &test_target_ctx,
            )?);
        }
        let objc_srcs = model_gen.objc_pbx_sources();
        for sf in &model_gen.swift_files {
            if !extra_generated_swift.contains(sf) {
                extra_generated_swift.push(sf.clone());
            }
        }
        for hd in &model_gen.objc_header_dirs {
            if !effective_header_dirs.contains(hd) {
                effective_header_dirs.push(hd.clone());
            }
        }
        extra_generated_objc.extend(objc_srcs);
    }

    let mut own_gen_hdr_dirs = model_gen.objc_header_dirs.clone();
    let trusted_scripts = opts.allow_untrusted_plugins && opts.allow_run_scripts;
    if trusted_scripts && !target.build_rules.is_empty() {
        let rule_out = run_custom_pbx_build_rules_cached(
            &ScriptPhaseEnv {
                target,
                source_root: &proj.source_root,
                project_path: Some(resolved_project_path),
                target_work_dir: &target_work_dir,
                products_dir,
                bundle_dir: &target_work_dir,
                bundle_rel_name: "",
                bundle_id: target.bundle_id.trim(),
                configuration: &opts.configuration,
                is_archive: false,
                tc,
                script_env: &opts.script_env,
            },
            &test_target_ctx,
        )?;
        for sf in rule_out.swift_files {
            if !extra_generated_swift.contains(&sf) {
                extra_generated_swift.push(sf);
            }
        }
        for hd in rule_out.header_dirs {
            if !own_gen_hdr_dirs.contains(&hd) {
                own_gen_hdr_dirs.push(hd.clone());
            }
            if !effective_header_dirs.contains(&hd) {
                effective_header_dirs.push(hd);
            }
        }
        extra_generated_objc.extend(rule_out.c_family_sources);
    }

    if let Some(own_proj_hdr_dir) =
        stage_own_project_headers(target, &target_work_dir, &own_gen_hdr_dirs)?
        && !effective_header_dirs.contains(&own_proj_hdr_dir)
    {
        effective_header_dirs.insert(0, own_proj_hdr_dir);
    }
    c_family.extend(extra_generated_objc.iter());

    let (emit_debug_info, _) = crate::pbxproj_build::debug_info_mode(target, is_debug);
    let mut object_files: Vec<PathBuf> = Vec::new();
    let mut generated_hdr_dir: Option<PathBuf> = None;
    let objc_header_name = resolve_swift_objc_header_name(target, false)?;

    if !swift_files.is_empty() || !extra_generated_swift.is_empty() {
        let swift_out = compile_swift_target_direct(
            &SwiftTargetCompileSpec {
                target,
                swift_files: &swift_files,
                extra_generated_swift: &extra_generated_swift,
                source_root: &proj.source_root,
                target_work_dir: &target_work_dir,
                triple: &triple,
                is_debug,
                is_appex: false,
                emit_debug_info,
                emit_module: false,
                objc_header_name: objc_header_name.as_deref(),
                effective_header_dirs: &effective_header_dirs,
                dep_swiftmodules: &dep_swiftmodules,
                dep_modulemaps: &dep_modulemaps,
                dep_framework_dirs: &dep_framework_dirs,
                underlying_framework_dir: None,
                resolved_xcframeworks: &resolved_xcframeworks,
                host_plugin_flags,
                target_macro_plugins: &target_macro_plugins,
                extra_c_defs: &extra_c_defs,
                jobs_override: None,
                budget_tier: 0,
                has_recompiled_abi_pruned_dep,
            },
            &test_target_ctx,
        )?;
        object_files.extend(swift_out.object_files);
        generated_hdr_dir = swift_out.generated_header_dir;
    }

    if !c_family.is_empty() {
        let hdr_fps = compute_c_target_hdr_fingerprints(
            &effective_header_dirs,
            generated_hdr_dir.as_deref(),
            &dep_framework_dirs,
            &dep_modulemaps,
            &resolved_xcframeworks,
            target.prefix_header.as_deref(),
            &proj.source_root,
            base_ctx.hdr_dir_cache,
            base_ctx.stat_cache,
        )?;
        let mut xcf_clang_flags = Vec::new();
        for xcf in &resolved_xcframeworks {
            xcf_clang_flags.extend(xcf.compiler_flags_clang());
        }
        let plat_usr_lib = tc.platform_dev_dir.join("usr/lib");
        let mut extra_pre_flags = Vec::new();
        for fw in test_framework_search_dirs(tc) {
            extra_pre_flags.push("-F".into());
            extra_pre_flags.push(fw.display().to_string());
        }
        if plat_usr_lib.is_dir() {
            extra_pre_flags.push("-I".into());
            extra_pre_flags.push(plat_usr_lib.display().to_string());
        }
        let shared_c_norm = build_shared_c_dep_normalizer(
            &proj.source_root,
            Some(&opts.work_dir),
            &test_target_ctx,
        );
        let c_objs: Vec<PathBuf> = c_family
            .par_iter()
            .map(|src| -> Result<PathBuf> {
                if !src.compiler_flags.is_empty() {
                    validate_direct_flags_with_policy(
                        &src.compiler_flags,
                        crate::flag_policy::FlagDialect::Clang,
                        &proj.source_root,
                        base_ctx.flag_policy,
                        "COMPILER_FLAGS",
                    )?;
                }
                let (flags, unhashed, hdr_fp) =
                    build_c_source_compile_args(&CSourceCompileArgsSpec {
                        target,
                        src,
                        triple: &triple,
                        sdk_path: &tc.sdk_path,
                        developer_dir: Some(tc.developer_dir.as_path()),
                        is_debug,
                        is_appex: false,
                        emit_debug_info,
                        source_root: &proj.source_root,
                        shared_module_cache: base_ctx.shared_module_cache,
                        generated_hdr_dir: generated_hdr_dir.as_deref(),
                        effective_header_dirs: &effective_header_dirs,
                        framework_dirs: &dep_framework_dirs,
                        dep_modulemaps: &dep_modulemaps,
                        own_framework_module_name: None,
                        extra_c_defs: &extra_c_defs,
                        extra_cflags: &extra_cflags,
                        extra_cxxflags: &extra_cxxflags,
                        xcf_clang_flags: &xcf_clang_flags,
                        extra_pre_flags: &extra_pre_flags,
                        hdr_fps: &hdr_fps,
                    });
                compile_c_file_cached_direct_for_target(
                    &target.name,
                    &CCompileSpec {
                        src: &src.path,
                        source_root: &proj.source_root,
                        work_root: Some(&opts.work_dir),
                        flags: &flags,
                        unhashed_flags: &unhashed,
                        hdr_fingerprint: &hdr_fp,
                        use_global_cache: false,
                        normalizer: shared_c_norm.clone(),
                    },
                    &test_target_ctx,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        object_files.extend(c_objs);
    }

    if object_files.is_empty() {
        bail!(
            "unit-test target '{}' in {} contains zero compilable source files",
            target.name,
            proj.pbxproj_path.display()
        );
    }

    let (test_host_app_path, test_host_bundle_id, test_host_executable_path) =
        if let Some(ht) = host_app_target {
            if let Some(app_res) = host_apps_built.get(&ht.id) {
                let exec_p =
                    app_bundle_executable_path(&app_res.app_path, &ht.product_name, tc.platform);
                (
                    Some(app_res.app_path.clone()),
                    Some(app_res.bundle_id.clone()),
                    Some(exec_p),
                )
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };

    let bundle_state_path = state_root.join(format!("{}.xctest.json", target.module_name));
    let prev_bstate = load_bundle_state(&bundle_state_path);

    let xctest_bundle_name = format!("{}.xctest", target.product_name);
    let xctest_dir = products_dir.join(&xctest_bundle_name);
    let is_macos = tc.platform == ApplePlatform::MacOs;
    let xctest_exec_path = if is_macos {
        let mac_dir = xctest_dir.join("Contents/MacOS");
        fs::create_dir_all(&mac_dir)?;
        mac_dir.join(&target.product_name)
    } else {
        fs::create_dir_all(&xctest_dir)?;
        xctest_dir.join(&target.product_name)
    };
    let xctest_res_dir = if is_macos {
        let r = xctest_dir.join("Contents/Resources");
        fs::create_dir_all(&r)?;
        r
    } else {
        xctest_dir.clone()
    };
    let xctest_fw_dir = if is_macos {
        xctest_dir.join("Contents/Frameworks")
    } else {
        xctest_dir.join("Frameworks")
    };

    let host_app_spm_deps: Vec<BuiltDirectSpmTarget> =
        if let (Some(ht), Some(_)) = (host_app_target, test_host_executable_path.as_ref()) {
            resolve_direct_spm_artifacts(&ht.swift_package_products, spm_compiled)?
        } else {
            Vec::new()
        };
    let host_dyn_fw_names: BTreeSet<String> = host_app_spm_deps
        .iter()
        .filter_map(|a| {
            a.dynamic_framework_bundle
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .map(str::to_string)
        })
        .collect();
    let (mut link_spm_deps, host_loaded_spm_keys) = if test_host_executable_path.is_some() {
        filter_xctest_spm_deps_for_host_bundle_loader(&target_spm_deps, &host_app_spm_deps)
    } else {
        (target_spm_deps.clone(), BTreeSet::new())
    };
    if test_host_executable_path.is_some() {
        // Dynamic SwiftPM frameworks inherited solely from the host app (not directly linked by
        // the test target) are already loaded by `TEST_HOST`; keep them compile-only rather than
        // emitting spurious `-framework <Name>` `LC_LOAD_DYLIB` entries on the `.xctest` binary.
        for sa in &mut link_spm_deps {
            if !direct_spm_keys.contains(&sa.key)
                && sa
                    .dynamic_framework_bundle
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                    .is_some_and(|fname| host_dyn_fw_names.contains(fname))
            {
                sa.dynamic_framework_bundle = None;
                sa.dynamic_framework_product_name = None;
                sa.dynamic_framework_digest = None;
            }
        }
    }

    let test_cas_ctx = test_target_ctx.with_cache_dir(test_target_ctx.effective_signed_cas_root());
    let (link_key, _, _) = link_target_cached_direct(
        &LinkTargetSpec {
            target,
            is_dylib: false,
            is_appex: false,
            is_unit_test: true,
            export_dynamic: false,
            bundle_loader: test_host_executable_path.as_deref(),
            is_debug,
            install_name: None,
            triple: &triple,
            source_root: &proj.source_root,
            object_files: &object_files,
            built_deps,
            dep_graph: Some(proj),
            spm_deps: &link_spm_deps,
            force_load_spm_keys: None,
            xcframeworks: &resolved_xcframeworks,
            out_path: &xctest_exec_path,
            prev_link_key: Some(&prev_bstate.link_key),
            simulator_entitlements: None,
        },
        &test_cas_ctx,
    )?;

    let res_key = compute_bundle_resources_digest(
        target,
        &proj.source_root,
        &min_os,
        tc,
        &device_families,
        &dev_lang,
    )?;
    let mut partial_assets_info = Dictionary::new();
    let expect_assets_car = !target_asset_catalogs(target).is_empty() && prev_bstate.has_assets_car;
    if prev_bstate.resources_key != res_key
        || !bundle_resource_outputs_present(target, &xctest_res_dir, expect_assets_car)
    {
        let (p, _) = populate_direct_bundle_resources(
            target,
            &proj.source_root,
            &xctest_res_dir,
            &min_os,
            &device_families,
            &dev_lang,
            &test_cas_ctx,
        )?;
        partial_assets_info = p;
    }
    let has_assets_car = xctest_res_dir.join("Assets.car").is_file();

    let mut embedded_digests = BTreeMap::new();
    for dep_id in &target.dependency_target_ids {
        if let Some(dep_art) = built_deps.get(dep_id) {
            if let Some(ref fwb) = dep_art.framework_bundle {
                let fname = fwb.file_name().unwrap().to_string_lossy().into_owned();
                let dst = xctest_fw_dir.join(&fname);
                fs::create_dir_all(&xctest_fw_dir)?;
                let k = format!("Frameworks/{fname}");
                if prev_bstate.embedded_digests.get(&k).map(String::as_str)
                    != Some(dep_art.bundle_digest.as_str())
                    || !dst.is_dir()
                {
                    clone_or_copy_entry(fwb, &dst)?;
                }
                embedded_digests.insert(k, dep_art.bundle_digest.clone());
            } else if dep_art.product_type == "com.apple.product-type.library.dynamic"
                && let Some(ref dep_link_path) = dep_art.link_path
            {
                let fname = dep_link_path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                let dst = xctest_fw_dir.join(&fname);
                fs::create_dir_all(&xctest_fw_dir)?;
                let k = format!("Frameworks/{fname}");
                if prev_bstate.embedded_digests.get(&k).map(String::as_str)
                    != Some(dep_art.bundle_digest.as_str())
                    || !dst.is_file()
                {
                    clone_or_copy_entry(dep_link_path, &dst)?;
                }
                embedded_digests.insert(k, dep_art.bundle_digest.clone());
            }
        }
    }
    for spm_art in &target_spm_deps {
        if host_loaded_spm_keys.contains(&spm_art.key) {
            continue;
        }
        if let Some(ref bpath) = spm_art.resource_bundle
            && let Some(fname) = bpath.file_name().and_then(|s| s.to_str())
        {
            let d = spm_art.resource_bundle_digest.clone();
            let dst = xctest_res_dir.join(fname);
            if prev_bstate.embedded_digests.get(fname).map(String::as_str) != Some(d.as_str())
                || !dst.is_dir()
            {
                clone_or_copy_entry(bpath, &dst)?;
            }
            embedded_digests.insert(fname.to_string(), d);
        }
    }
    let host_fw_dir = test_host_app_path.as_ref().map(|hp| {
        if is_macos {
            hp.join("Contents/Frameworks")
        } else {
            hp.join("Frameworks")
        }
    });
    let xctest_dyn_spm_refs: Vec<&BuiltDirectSpmTarget> = target_spm_deps
        .iter()
        .filter(|a| {
            let Some(fname) = a
                .dynamic_framework_bundle
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
            else {
                return false;
            };
            if host_dyn_fw_names.contains(fname) {
                return false;
            }
            if let Some(ref hfd) = host_fw_dir
                && hfd.join(fname).is_dir()
            {
                return false;
            }
            true
        })
        .collect();
    let xctest_fw_key_prefix = if is_macos {
        "Contents/Frameworks"
    } else {
        "Frameworks"
    };
    let mut xctest_mutated = false;
    if super::app_bundle::embed_spm_dynamic_frameworks(
        &super::app_bundle::SpmDynFwEmbedSpec {
            frameworks_dir: &xctest_fw_dir,
            frameworks_key_prefix: xctest_fw_key_prefix,
            spm_deps: &xctest_dyn_spm_refs,
            policy: super::app_bundle::SpmDynFwEmbedPolicy::All,
            code_sign: true,
            prev_digests: &prev_bstate.embedded_digests,
        },
        &mut embedded_digests,
        None,
    )? {
        xctest_mutated = true;
    }
    if super::app_bundle::prune_stale_embedded_bundles(
        &xctest_dir,
        &xctest_res_dir,
        &prev_bstate.embedded_digests,
        &embedded_digests,
    ) {
        xctest_mutated = true;
    }
    let xctest_fw_parent = if is_macos {
        xctest_dir.join("Contents")
    } else {
        xctest_dir.clone()
    };
    for xcf in &resolved_xcframeworks {
        if xcf.linkage == XcFrameworkLinkage::DynamicFramework {
            stage_dynamic_xcframework_into_app(xcf, &xctest_fw_parent, &target_arch)?;
        }
        stage_xcframework_companion_bundles(xcf, &xctest_res_dir)?;
    }

    let test_bundle_id = if !target.bundle_id.trim().is_empty() {
        target.bundle_id.trim().to_string()
    } else {
        format!("io.xcloom.tests.{}", target.module_name)
    };
    let mut xctest_info = build_resolved_xctest_info_plist_with_manifest(
        target,
        &test_bundle_id,
        &target.marketing_version,
        &target.current_project_version,
        &min_os,
        &tc.sdk_version,
        Some(&tc.sdk_manifest),
    )?;
    merge_partial_info_plist(&mut xctest_info, &partial_assets_info);
    let mut plist_buf = Vec::new();
    plist::to_writer_xml(&mut plist_buf, &PlistValue::Dictionary(xctest_info.clone()))?;
    let info_hash = hash_bytes_hex(&plist_buf);
    let info_plist_path = if is_macos {
        xctest_dir.join("Contents/Info.plist")
    } else {
        xctest_dir.join("Info.plist")
    };
    if prev_bstate.info_plist_hash != info_hash || !info_plist_path.is_file() {
        write_entitlements_plist_file(&info_plist_path, &xctest_info)?;
    }

    let bundle_digest =
        hash_bytes_hex(format!("{link_key}:{res_key}:{info_hash}:{embedded_digests:?}").as_bytes());
    let code_sig_path = if is_macos {
        xctest_dir.join("Contents/_CodeSignature/CodeResources")
    } else {
        xctest_dir.join("_CodeSignature/CodeResources")
    };
    if xctest_mutated
        || prev_bstate.signed_bundle_digest != bundle_digest
        || !code_sig_path.is_file()
    {
        sign_app_tree_pure(&xctest_dir, "", &BTreeMap::new(), &SigningMaterial::AdHoc)?;
    }

    save_bundle_state(
        &bundle_state_path,
        &BundleIncrementalState {
            link_key,
            resources_key: res_key,
            info_plist_hash: info_hash,
            embedded_digests,
            signed_bundle_digest: bundle_digest,
            strip_tag: String::new(),
            has_assets_car,
            ..Default::default()
        },
    )?;

    let bundled_storekit = test_host_bundle_id
        .as_ref()
        .and_then(|_| discover_bundled_storekit_configuration(&xctest_dir));

    Ok(BuiltDirectTestBundle {
        target_name: target.name.clone(),
        module_name: target.module_name.clone(),
        xctest_bundle_path: xctest_dir,
        xctest_executable_path: xctest_exec_path,
        test_host_app_path,
        test_host_bundle_id,
        test_host_executable_path,
        storekit_configuration_path: bundled_storekit,
        products_dir: products_dir.to_path_buf(),
        uses_xctest,
        uses_swift_testing,
        skipped_tests: Vec::new(),
        selected_tests: Vec::new(),
        selection_is_allowlist: false,
    })
}

/// Find a bundled `*.storekit` configuration file inside a compiled `.xctest` bundle
/// (deterministic sorted order, regular non-symlink files only).
pub(super) fn discover_bundled_storekit_configuration(xctest_dir: &Path) -> Option<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    for dir in [
        xctest_dir.to_path_buf(),
        xctest_dir.join("Resources"),
        xctest_dir.join("Contents").join("Resources"),
    ] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            if p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("storekit"))
            {
                found.push(p);
            }
        }
    }
    found.sort();
    found.into_iter().next()
}

/// Validate filter specs against available Direct test target aliases `(name, product_name,
/// module_name)` (used by standalone SwiftPM Direct tests and runtime checks).
///
/// Exempts Swift Testing IDs (`looks_like_swift_testing_id` or membership in
/// `known_swift_testing_ids`, regardless of segment count) and permissive 1-/2-segment `--filter`
/// class/method patterns (`!strict_target_prefix && segs.len() < 3`), while failing closed on
/// unmatched strict `--only-testing` targets and 3+-segment `Target/Class/method` specs.
pub(super) fn validate_direct_filter_specs_against_aliases(
    available_targets: &[(&str, &str, &str)],
    filter_specs: &[DirectTestFilterSpec],
    known_swift_testing_ids: &BTreeSet<String>,
) -> Result<()> {
    if filter_specs.is_empty() {
        return Ok(());
    }
    let mut unmatched: Vec<String> = Vec::new();
    for spec in filter_specs {
        let trimmed = spec.raw.trim();
        let segs: Vec<&str> = trimmed
            .split('/')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if segs.is_empty() {
            continue;
        }
        let matched = available_targets
            .iter()
            .any(|aliases| super::preflight::filter_matches_target_aliases(trimmed, *aliases));
        if matched {
            continue;
        }
        if super::preflight::looks_like_swift_testing_id(trimmed)
            || known_swift_testing_ids.contains(trimmed)
        {
            continue;
        }
        if !spec.strict_target_prefix && segs.len() < 3 {
            continue;
        }
        if let Some(label) = super::preflight::filter_unmatched_target_label(trimmed)
            && !unmatched.iter().any(|u| u == label)
        {
            unmatched.push(label.to_string());
        }
    }
    if !unmatched.is_empty() {
        let available: Vec<&str> = available_targets.iter().map(|(name, _, _)| *name).collect();
        bail!(
            "XCLOOM-DIRECT-TEST: requested --only-testing target(s) [{}] not found in direct test targets [{}]; pass valid target names or use `--engine auto` or `--engine xcodebuild`",
            unmatched.join(", "),
            available.join(", ")
        );
    }
    Ok(())
}

/// Resolve and validate the PBX unit-test targets selected for a Direct Engine test run.
///
/// Fails closed if the selection includes any `com.apple.product-type.bundle.ui-testing` target
/// (even when unit-test targets are also present in the same scheme!) or if any requested
/// `--only-testing` / non-Direct `--filter` specifier names a target absent from the resolved
/// Direct unit-test targets — without misattributing unmatched `--only-testing` targets on a mixed
/// Unit+UI scheme to `bundle.ui-testing`.
pub(super) fn select_and_validate_pbx_direct_test_targets<'a>(
    proj: &'a PbxProject,
    effective_target_hint: Option<&str>,
    testable_names: &[String],
    platform: ApplePlatform,
    filter_specs: &[DirectTestFilterSpec],
    known_swift_testing_ids: &BTreeSet<String>,
) -> Result<Vec<&'a ResolvedPbxTarget>> {
    let test_targets: Vec<&ResolvedPbxTarget> = proj
        .select_unit_test_targets(effective_target_hint, testable_names)
        .into_iter()
        .filter(|t| target_supports_platform(t, platform))
        .collect();
    let scheme_ui_tests: Vec<&ResolvedPbxTarget> = proj
        .select_ui_test_targets(effective_target_hint, testable_names)
        .into_iter()
        .filter(|t| target_supports_platform(t, platform))
        .collect();
    let resolution = super::preflight::classify_pbx_direct_test_filters(
        proj,
        &test_targets,
        &scheme_ui_tests,
        testable_names,
        platform,
        filter_specs,
        known_swift_testing_ids,
    );
    if !resolution.requested_ui_tests.is_empty() {
        bail!(
            "XCLOOM-DIRECT-TEST: target(s) [{}] use `com.apple.product-type.bundle.ui-testing`, which Direct Engine cannot execute; use `--engine auto` or `--engine xcodebuild`, or narrow `--only-testing` to unit-test targets only",
            resolution.requested_ui_tests.join(", ")
        );
    }
    if test_targets.is_empty() {
        bail!(
            "XCLOOM-DIRECT-TEST: no `com.apple.product-type.bundle.unit-test` target found in {} for platform {}",
            proj.pbxproj_path.display(),
            platform.as_str()
        );
    }
    if !resolution.unmatched_targets.is_empty() {
        let available: Vec<&str> = test_targets.iter().map(|t| t.name.as_str()).collect();
        bail!(
            "XCLOOM-DIRECT-TEST: requested --only-testing target(s) [{}] not found in direct test targets [{}]; pass valid target names or use `--engine auto` or `--engine xcodebuild`",
            resolution.unmatched_targets.join(", "),
            available.join(", ")
        );
    }
    Ok(test_targets)
}

/// Resolve the effective build configuration for Direct Engine test builds:
/// honors any non-empty caller-specified configuration (including custom names like `"Staging"`
/// or `"DevDebug"`), and when empty falls back to the `.xcscheme` `<TestAction buildConfiguration>`
/// (then `<LaunchAction>`, `.pbxproj` `defaultConfigurationName`, and finally `"Debug"`).
pub fn resolve_effective_test_configuration(
    resolved_kind: LinuxProjectKind,
    resolved_project_path: &Path,
    scheme_or_target: Option<&str>,
    requested_configuration: &str,
    confine_root: Option<&Path>,
) -> String {
    let trimmed = requested_configuration.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    if matches!(
        resolved_kind,
        LinuxProjectKind::XcodeProj | LinuxProjectKind::XcWorkspace
    ) && let Some(cfg) = crate::xcscheme::resolve_scheme_default_configuration(
        resolved_project_path,
        scheme_or_target,
        true,
        false,
        confine_root,
    ) {
        return cfg;
    }
    "Debug".to_string()
}

/// Compile and sign all selected `com.apple.product-type.bundle.unit-test` (`.xctest`) targets
/// (supporting both `XCTestCase` and Swift 6 `import Testing` `@Test`/`#expect`, plus optional
/// `TEST_HOST` host apps) directly with Xcode's `swiftc`, `clang`, and `xcloom-sign` without
/// invoking `xcodebuild`.
pub fn build_macos_direct_tests(
    opts: &MacosDirectTestBuildOptions,
) -> Result<MacosDirectTestBuildResult> {
    let _cas_readers = xcloom_core::cas_entry::gate::ReadGuards::acquire(
        std::iter::once(opts.cache_dir.as_path()).chain(opts.global_cache_dir.as_deref()),
    );
    let t_total = Instant::now();
    let counters = CasCounters::default();
    let no_cache = opts.no_cache || direct_no_cache_env_enabled();
    let _no_cache_cas_tmp = if no_cache {
        Some(tempfile::tempdir()?)
    } else {
        None
    };
    let (resolved_kind, resolved_project_path) =
        detect_project_kind(&opts.project_path, opts.project_kind)?;
    let mut effective_opts = opts.clone();
    effective_opts.configuration = resolve_effective_test_configuration(
        resolved_kind,
        &resolved_project_path,
        opts.scheme_or_target.as_deref(),
        &opts.configuration,
        opts.workspace_confine_root.as_deref(),
    );
    if let Some(ref td) = _no_cache_cas_tmp {
        effective_opts.cache_dir = td.path().to_path_buf();
        effective_opts.global_cache_dir = None;
        effective_opts.no_cache = true;
    }
    let runner_cache_base = opts.global_cache_dir.as_deref().unwrap_or(&opts.cache_dir);
    let opts = &effective_opts;
    fs::create_dir_all(&opts.work_dir)?;
    fs::create_dir_all(&opts.cache_dir)?;
    if no_cache {
        let config_scope = opts.platform.products_dir_name(&opts.configuration);
        for stale in [
            opts.work_dir.join("state").join(&config_scope),
            opts.work_dir.join("targets").join(&config_scope),
            opts.work_dir.join("Products").join(&config_scope),
        ] {
            if stale.exists() {
                let _ = fs::remove_dir_all(&stale);
            }
        }
    }

    let stat_cache = StatHashCache::load(&opts.cache_dir);
    let hdr_dir_cache: Mutex<BTreeMap<PathBuf, [u8; 32]>> = Mutex::new(BTreeMap::new());

    let tc = probe_macos_direct_toolchain_with_cache(
        opts.platform,
        opts.developer_dir.as_deref(),
        if no_cache {
            None
        } else {
            opts.global_cache_dir.as_deref().or(Some(&opts.cache_dir))
        },
    )?;
    let xctest_agent_bin = tc.xctest_agent_bin.clone().ok_or_else(|| {
        anyhow::anyhow!(
            "XCLOOM-DIRECT-TEST: Xcode xctest agent not found under {}",
            tc.platform_dev_dir.display()
        )
    })?;

    if resolved_kind == LinuxProjectKind::SwiftPackage {
        let shared_mc = resolve_build_module_cache_dir(
            &opts.cache_dir,
            opts.global_cache_dir.as_deref(),
            opts.allow_untrusted_plugins,
            "module-cache",
        );
        let mat_dir = opts.work_dir.join("cas-mat");
        let spm_test_ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: None,
            cache_dir: &opts.cache_dir,
            global_cache_dir: opts.global_cache_dir.as_deref(),
            shared_module_cache: &shared_mc,
            session_file: None,
            sandbox: None,
            flag_policy: None,
            stat_cache: &stat_cache,
            hdr_dir_cache: &hdr_dir_cache,
            budget: None,
            pcm_gate: None,
            counters: &counters,
            cocoapods_state_digest: None,
            source_packages_dirs: &opts.cloned_source_packages_dirs,
            index_store_path: None,
            mat_dir: Some(&mat_dir),
        };
        return build_standalone_spm_direct_tests(
            opts,
            &resolved_project_path,
            &xctest_agent_bin,
            &spm_test_ctx,
            t_total,
        );
    }

    let LoadedDirectTestProject {
        mut proj,
        effective_target_hint,
        testable_names,
        confine_root,
        scheme_file,
    } = load_direct_test_project(
        resolved_kind,
        &resolved_project_path,
        opts,
        &tc,
        &stat_cache,
    )?;
    // Settled before the test targets borrow `proj`: Info.plist preprocessing runs inside them.
    let shared_module_cache = resolve_build_module_cache_dir(
        &opts.cache_dir,
        opts.global_cache_dir.as_deref(),
        opts.allow_untrusted_plugins,
        "module-cache",
    );
    fs::create_dir_all(&shared_module_cache)?;
    let session_file = opts.work_dir.join("Session.modulevalidation");
    let _ = fs::write(&session_file, b"");

    let (sandbox, flag_policy) = resolve_direct_macos_sandbox_and_policy(
        crate::sandbox::SandboxMode::Auto,
        opts.allow_untrusted_plugins,
        &proj.source_root,
        &opts.work_dir,
        &opts.cache_dir,
        opts.global_cache_dir.as_deref(),
        &shared_module_cache,
        &opts.cloned_source_packages_dirs,
        &tc,
    )?;
    // Only the test bundles' graphs (their dependencies and TEST_HOST apps).
    let graph_ids = {
        let tests =
            proj.select_unit_test_targets(effective_target_hint.as_deref(), &testable_names);
        proj.build_graph_ids(&tests)
    };
    super::infoplist_preprocess::preprocess_info_plists(
        &mut proj,
        &graph_ids,
        &super::infoplist_preprocess::PreprocessEnv {
            tc: &tc,
            work_dir: &opts.work_dir,
            confine_root: &confine_root,
            sandbox: Some(&sandbox),
            flag_policy: Some(&flag_policy),
        },
    )?;
    let proj = proj;

    if let Some(reason) = super::preflight::detect_unknown_configuration_error(
        resolved_kind,
        &resolved_project_path,
        &proj,
        &opts.configuration,
    ) {
        return Err(DirectInvalidInputError::unknown_configuration(reason).into());
    }
    if let Some(reason) = super::preflight::detect_unknown_scheme_error(
        resolved_kind,
        &resolved_project_path,
        &proj,
        opts.scheme_or_target.as_deref().unwrap_or(""),
    ) {
        return Err(DirectInvalidInputError::unknown_scheme(reason).into());
    }

    let eff_filter_specs = opts.effective_filter_specs();
    let test_targets = select_and_validate_pbx_direct_test_targets(
        &proj,
        effective_target_hint.as_deref(),
        &testable_names,
        opts.platform,
        &eff_filter_specs,
        &opts.swift_testing_filter_ids,
    )?;

    // The same unsupported-input plan as the test preflight: dependency targets with issues are
    // delegated to xcodebuild, anything else stops the build.
    let mut delegated_ids: BTreeSet<String> = BTreeSet::new();
    let specs = crate::product_spec::live::check_active_xcode(
        Some(&tc.developer_dir),
        Some(&opts.cache_dir),
    );
    let untrusted_source_build =
        !opts.allow_untrusted_plugins || xcloom_core::config::is_untrusted_pr_env();
    for tt in &test_targets {
        let plan = super::preflight::plan_test_bundle_graph(
            &proj,
            tt,
            opts.platform,
            opts.allow_run_scripts,
            // The same trust an app build asks for before running xcodebuild.
            opts.allow_untrusted_plugins
                && opts.allow_run_scripts
                && resolved_kind != LinuxProjectKind::XcodeGen,
            &specs,
            super::eligibility::EligibilityContext {
                untrusted_source_build,
                developer_dir: Some(tc.developer_dir.as_path()),
            },
        );
        crate::unsupported::enforce_supported_inputs(&plan.remaining, &BTreeSet::new())?;
        delegated_ids.extend(plan.delegated_ids);
    }
    let mut all_test_graph_targets: Vec<&ResolvedPbxTarget> = Vec::new();
    let mut seen_tids: BTreeSet<&str> = BTreeSet::new();
    for tt in &test_targets {
        for root in std::iter::once(*tt).chain(proj.resolve_host_app_target_for_test(tt)) {
            if let Ok(order) = proj.topological_build_order(&root.id) {
                for t in order {
                    if (t.id == root.id || target_supports_platform(t, opts.platform))
                        && seen_tids.insert(t.id.as_str())
                    {
                        all_test_graph_targets.push(t);
                    }
                }
            }
        }
    }
    if resolved_kind == LinuxProjectKind::XcodeGen {
        let xg_scheme_issues = xcodegen_scheme_unsupported_inputs(
            &resolved_project_path,
            &proj.source_root,
            opts.scheme_or_target.as_deref().unwrap_or(""),
            &all_test_graph_targets,
            crate::xcscheme::SchemeUse::Test,
        );
        crate::unsupported::enforce_supported_inputs(&xg_scheme_issues, &BTreeSet::new())?;
    }

    let is_debug = opts.configuration.eq_ignore_ascii_case("debug");

    let repo_cfg = if opts.allow_untrusted_plugins {
        XCLoomRepoConfig::load_optional_with_policy(
            &proj.source_root,
            xcloom_core::config::is_untrusted_pr_env(),
        )
        .ok()
        .flatten()
    } else {
        None
    };
    let repo_min_dt = repo_cfg
        .as_ref()
        .and_then(|c| c.minimum_deployment_target.as_deref());
    let default_min_os = resolve_target_min_os(test_targets[0], &tc, repo_min_dt)?;
    let test_arch = macos_direct_target_arch(tc.platform, &opts.extra_build_settings);
    let test_swift_ver = test_targets[0]
        .build_settings
        .get("SWIFT_VERSION")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(normalize_xcode_swift_language_mode)
        .unwrap_or_else(|| "5".to_string());
    let (test_emit_debug_info, _) =
        crate::pbxproj_build::debug_info_mode(test_targets[0], is_debug);
    let _ = try_seed_prebaked_sdk_pcm_cache(
        &shared_module_cache,
        &PrebakedPcmSpec::from_toolchain(
            &tc,
            &test_arch,
            &default_min_os,
            &test_swift_ver,
            is_debug,
            test_emit_debug_info,
            &[],
            &shared_module_cache,
        ),
    );

    let host_plugin_dirs =
        discover_host_swift_plugin_dirs(Some(tc.swiftc_bin.as_path()), Some(&tc.sdk_path));
    let host_plugin_flags = swiftc_host_plugin_args(&host_plugin_dirs);

    let config_scope = opts.platform.products_dir_name(&opts.configuration);
    let products_dir = opts.work_dir.join("Products").join(&config_scope);
    let scheme_test_exec = crate::xctestplan::resolve_scheme_test_execution_for_project(
        scheme_file.as_deref(),
        Some(&confine_root),
        &proj,
        &opts.configuration,
        Some(&products_dir),
    );
    crate::unsupported::enforce_supported_inputs(
        &scheme_test_exec.unsupported_issues,
        &BTreeSet::new(),
    )?;
    fs::create_dir_all(&products_dir)?;
    let state_root = opts.work_dir.join("state").join(&config_scope);
    fs::create_dir_all(&state_root)?;

    let mut warnings = Vec::new();
    let (host_apps_built, combined_order) =
        build_host_apps_and_collect_order(&proj, &test_targets, opts, &counters, &mut warnings)?;

    let cocoapods_state_digest =
        compute_cocoapods_state_digest(proj.cocoapods_pods_root.as_deref(), &stat_cache);
    let mat_dir = opts.work_dir.join("cas-mat");
    let base_ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &opts.cache_dir,
        global_cache_dir: opts.global_cache_dir.as_deref(),
        shared_module_cache: &shared_module_cache,
        session_file: Some(&session_file),
        sandbox: Some(&sandbox),
        flag_policy: Some(&flag_policy),
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest,
        source_packages_dirs: &opts.cloned_source_packages_dirs,
        index_store_path: None,
        mat_dir: Some(&mat_dir),
    };

    let (spm_compiled, built_deps) = build_test_dependencies(
        &proj,
        &resolved_project_path,
        &combined_order,
        &host_apps_built,
        &delegated_ids,
        opts,
        &default_min_os,
        repo_min_dt,
        is_debug,
        &state_root,
        &host_plugin_flags,
        &base_ctx,
    )?;

    let scheme_storekit_config = opts
        .scheme_or_target
        .as_deref()
        .or(effective_target_hint.as_deref())
        .and_then(|scheme_name| {
            crate::xcscheme::resolve_scheme_storekit_configuration(
                &resolved_project_path,
                scheme_name,
                Some(&confine_root),
            )
        });

    let mut built_bundles: Vec<BuiltDirectTestBundle> = Vec::new();
    for target in &test_targets {
        let mut bundle = compile_and_bundle_pbx_test_target(
            target,
            &proj,
            &resolved_project_path,
            opts,
            &host_apps_built,
            &spm_compiled,
            &built_deps,
            repo_min_dt,
            is_debug,
            &products_dir,
            &state_root,
            &host_plugin_flags,
            &base_ctx,
        )?;
        if bundle.test_host_bundle_id.is_some()
            && let Some(ref scheme_sk) = scheme_storekit_config
        {
            bundle.storekit_configuration_path = Some(scheme_sk.clone());
        }
        if let Some(sel) = scheme_test_exec
            .per_target_selection
            .get(&target.name)
            .or_else(|| {
                scheme_test_exec
                    .per_target_selection
                    .get(&target.product_name)
            })
            .or_else(|| {
                scheme_test_exec
                    .per_target_selection
                    .get(&target.module_name)
            })
        {
            bundle.skipped_tests = sel.skipped_tests.clone();
            bundle.selected_tests = sel.selected_tests.clone();
            bundle.selection_is_allowlist = sel.selection_is_allowlist;
        }
        built_bundles.push(bundle);
    }

    let runner_cache = runner_cache_base;
    let swift_testing_runner_bin = if built_bundles
        .iter()
        .any(|b| b.uses_swift_testing && b.test_host_app_path.is_none())
    {
        super::swift_testing_runner::ensure_swift_testing_runner_bin(&tc, runner_cache)?
    } else {
        None
    };
    let swift_testing_inject_dylib = if built_bundles
        .iter()
        .any(|b| b.uses_swift_testing && b.test_host_app_path.is_some())
    {
        super::swift_testing_runner::ensure_swift_testing_inject_dylib(&tc, runner_cache)?
    } else {
        None
    };
    let xctest_host_inject_dylib = if opts.platform == ApplePlatform::IosSimulator
        && built_bundles.iter().any(|b| b.test_host_app_path.is_some())
    {
        super::swift_testing_runner::ensure_xctest_host_inject_dylib(&tc, runner_cache)?
    } else {
        None
    };

    counters.join_bg_cas();
    stat_cache.save_if_dirty();
    Ok(MacosDirectTestBuildResult {
        engine: "direct".to_string(),
        project_kind: resolved_kind,
        platform: tc.platform.as_str().to_string(),
        developer_dir: tc.developer_dir.clone(),
        sdk_path: tc.sdk_path.clone(),
        xctest_agent_bin,
        swift_testing_runner_bin,
        swift_testing_inject_dylib,
        xctest_host_inject_dylib,
        platform_frameworks_dir: tc.platform_dev_dir.join("Library/Frameworks"),
        platform_private_frameworks_dir: tc.platform_dev_dir.join("Library/PrivateFrameworks"),
        platform_usr_lib_dir: tc.platform_dev_dir.join("usr/lib"),
        products_dir,
        bundles: built_bundles,
        test_env: scheme_test_exec.test_env,
        test_args: scheme_test_exec.test_args,
        build_seconds: t_total.elapsed().as_secs_f64(),
        cas_hits: counters.hits.load(Ordering::Relaxed),
        cas_misses: counters.misses.load(Ordering::Relaxed),
        compiled_spm_targets: counters.compiled_spm.load(Ordering::Relaxed),
        cached_spm_targets: counters.cached_spm.load(Ordering::Relaxed),
        warnings,
        diagnostics: counters.take_diagnostics(),
        used_global_cas_entries: counters.take_used_global_entries(),
        delegated_targets: proj
            .targets
            .iter()
            .filter(|t| delegated_ids.contains(&t.id))
            .map(|t| t.name.clone())
            .collect(),
    })
}

/// `@testable import HostApp` imports the host app's `.swiftmodule`, which references its ObjC
/// bridging header (or modulemap) and any headers that bridging header `#import`s. Under Swift 6
/// Release builds (`-O`), `swiftc` omits bridging-header `-I` search paths from the serialized
/// `.swiftmodule`, so hosted unit-test compilations must inherit them explicitly (remapping
/// `/usr/include/...` entries into `sdk_path`).
fn append_host_app_bridging_header_dirs(
    host_app: &ResolvedPbxTarget,
    sdk_path: &Path,
    source_root: &Path,
    source_packages_dirs: &[PathBuf],
    effective_header_dirs: &mut Vec<PathBuf>,
) {
    if host_app.bridging_header.is_some() || host_app.modulemap_file.is_some() {
        for hd in &host_app.header_search_dirs {
            if let Some(mapped) = crate::pbxproj_build::remap_header_search_dir(
                hd,
                sdk_path,
                source_root,
                source_packages_dirs,
            ) && !effective_header_dirs.contains(&mapped)
            {
                effective_header_dirs.push(mapped);
            }
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn app_bundle_executable_path_handles_macos_contents_and_flat_ios_layout() {
        let app = Path::new("/tmp/Products/Demo.app");
        assert_eq!(
            app_bundle_executable_path(app, "Demo", ApplePlatform::MacOs),
            PathBuf::from("/tmp/Products/Demo.app/Contents/MacOS/Demo")
        );
        assert_eq!(
            app_bundle_executable_path(app, "Demo", ApplePlatform::IosSimulator),
            PathBuf::from("/tmp/Products/Demo.app/Demo")
        );
        assert_eq!(
            app_bundle_executable_path(app, "Demo", ApplePlatform::Ios),
            PathBuf::from("/tmp/Products/Demo.app/Demo")
        );

        // When a real bundle exists on disk, prefer Contents/MacOS/<Name> for deep macOS bundles
        // and fall back to flat <App>.app/<Name> when assembled with a flat layout.
        let td = tempfile::tempdir().unwrap();
        let flat_app = td.path().join("Flat.app");
        fs::create_dir_all(&flat_app).unwrap();
        fs::write(flat_app.join("Flat"), b"macho").unwrap();
        assert_eq!(
            app_bundle_executable_path(&flat_app, "Flat", ApplePlatform::MacOs),
            flat_app.join("Flat")
        );

        let deep_app = td.path().join("Deep.app");
        fs::create_dir_all(deep_app.join("Contents/MacOS")).unwrap();
        fs::write(deep_app.join("Contents/MacOS/Deep"), b"macho").unwrap();
        fs::write(deep_app.join("Deep"), b"stale").unwrap();
        assert_eq!(
            app_bundle_executable_path(&deep_app, "Deep", ApplePlatform::MacOs),
            deep_app.join("Contents/MacOS/Deep")
        );
    }

    #[test]
    fn resolve_target_min_os_propagates_macosx_deployment_target_without_ios_leakage() {
        let td = tempfile::tempdir().unwrap();
        let mut mac_tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
        mac_tc.platform = ApplePlatform::MacOs;
        mac_tc.sdk_version = "27.2".into();
        mac_tc.sdk_manifest.platform = "macosx".into();
        mac_tc.sdk_manifest.canonical_name = "macosx27.2".into();
        mac_tc.sdk_manifest.sdk_version = "27.2".into();
        mac_tc.sdk_manifest.default_deployment_target = "27.2".into();
        mac_tc.sdk_manifest.build_version_platform_id = 1;

        let mut build_settings = BTreeMap::new();
        build_settings.insert("CUSTOM_MAC_MIN".to_string(), "14.0".to_string());
        build_settings.insert(
            "MACOSX_DEPLOYMENT_TARGET".to_string(),
            "$(CUSTOM_MAC_MIN)".to_string(),
        );
        build_settings.insert("IPHONEOS_DEPLOYMENT_TARGET".to_string(), "17.0".to_string());

        let target = ResolvedPbxTarget {
            id: "T_APP".into(),
            name: "HostApp".into(),
            product_name: "HostApp".into(),
            module_name: "HostApp".into(),
            product_type: "com.apple.product-type.application".into(),
            bundle_id: "io.xcloom.HostApp".into(),
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: Some("17.0".into()),
            infoplist_file: None,
            info_plist_properties: plist::Dictionary::new(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header: None,
            modulemap_file: None,
            sources: Vec::new(),
            header_search_dirs: Vec::new(),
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
            shell_script_phases: Vec::new(),
            xcframeworks: Vec::new(),
            system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: Vec::new(),
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            build_settings,
            settings_diagnostics: Vec::new(),
        };

        // macOS app target must resolve MACOSX_DEPLOYMENT_TARGET (14.0), never SDK default
        // (27.2) and never iOS explicit_deployment_target or iOS repo_min_dt (18.0).
        let mac_min = resolve_target_min_os(&target, &mac_tc, Some("18.0")).unwrap();
        assert_eq!(mac_min, "14.0");
        assert_eq!(
            macos_direct_target_triple_for_arch(ApplePlatform::MacOs, "arm64", &mac_min),
            "arm64-apple-macos14.0"
        );

        // iOS simulator target still honors IPHONEOS_DEPLOYMENT_TARGET and repo_min_dt floor.
        let ios_tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
        let ios_min = resolve_target_min_os(&target, &ios_tc, None).unwrap();
        assert_eq!(ios_min, "17.0");
        let ios_floored = resolve_target_min_os(&target, &ios_tc, Some("18.0")).unwrap();
        assert_eq!(ios_floored, "18.0");
    }

    #[test]
    fn explicit_direct_test_selection_fails_closed_on_ui_testing_and_unmatched_only_testing() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("MixedTestsRepo");
        fs::create_dir_all(repo.join("App")).unwrap();
        fs::create_dir_all(repo.join("UnitTests")).unwrap();
        fs::create_dir_all(repo.join("IntentTests")).unwrap();
        fs::write(
            repo.join("App/App.swift"),
            "@main struct DemoApp { static func main() {} }\n",
        )
        .unwrap();
        fs::write(repo.join("UnitTests/AppTests.swift"), "import XCTest\n").unwrap();
        fs::write(
            repo.join("IntentTests/AppIntentTests.swift"),
            "import XCTest\n",
        )
        .unwrap();
        let project_yml = repo.join("project.yml");
        fs::write(
            &project_yml,
            r#"name: MixedTestsRepo
targets:
  DemoApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [App]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.demoapp
  AppTests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [UnitTests]
    dependencies:
      - target: DemoApp
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.demoapp.tests
  AppIntentTests:
    type: bundle.ui-testing
    platform: iOS
    deploymentTarget: "17.0"
    sources: [IntentTests]
    dependencies:
      - target: DemoApp
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.demoapp.intenttests
        TEST_TARGET_NAME: DemoApp
"#,
        )
        .unwrap();

        let proj = parse_xcodegen_file(&project_yml, "Debug", Some("26.0")).unwrap();
        let empty_st = BTreeSet::new();

        // 1. Mixed unit + UI-testing scheme: explicit Direct (`--engine direct`) MUST fail closed
        //    naming `AppIntentTests` instead of silently dropping it and returning ok: true!
        let err_mixed = select_and_validate_pbx_direct_test_targets(
            &proj,
            Some("DemoApp"),
            &[],
            ApplePlatform::IosSimulator,
            &[],
            &empty_st,
        )
        .expect_err("explicit direct must fail closed when scheme includes bundle.ui-testing");
        let msg_mixed = format!("{err_mixed:#}");
        assert!(
            msg_mixed.contains("AppIntentTests")
                && msg_mixed.contains("com.apple.product-type.bundle.ui-testing")
                && msg_mixed.contains("--engine auto")
                && msg_mixed.contains("--engine xcodebuild"),
            "unexpected UI-testing error: {msg_mixed}"
        );

        // Meanwhile `--engine auto` falls back cleanly to xcodebuild for the same mixed scheme.
        let auto_res =
            super::super::preflight::preflight_direct_macos_test_eligibility_with_filters(
                &repo,
                None,
                "DemoApp",
                ApplePlatform::IosSimulator,
                &[],
                true,
                None,
                &[],
            );
        assert!(
            matches!(
                &auto_res,
                DirectAutoPreflight::Fallback { reason }
                    if reason.contains("bundle.ui-testing") && reason.contains("AppIntentTests")
            ),
            "expected --engine auto fallback for mixed scheme, got {auto_res:?}"
        );

        // 2. Narrowing `--only-testing` exclusively to the unit-test target (or suite) succeeds.
        let valid_suite = select_and_validate_pbx_direct_test_targets(
            &proj,
            Some("DemoApp"),
            &[],
            ApplePlatform::IosSimulator,
            &[DirectTestFilterSpec::only_testing("AppTests/SomeSuite")],
            &empty_st,
        )
        .expect("narrowing --only-testing to AppTests/SomeSuite must succeed");
        assert_eq!(valid_suite.len(), 1);
        assert_eq!(valid_suite[0].name, "AppTests");

        // 3. Explicit UI-testing target filter fails closed on explicit Direct.
        let err_ui_filter = select_and_validate_pbx_direct_test_targets(
            &proj,
            Some("DemoApp"),
            &[],
            ApplePlatform::IosSimulator,
            &[
                DirectTestFilterSpec::only_testing("AppTests"),
                DirectTestFilterSpec::only_testing("AppIntentTests"),
            ],
            &empty_st,
        )
        .expect_err("mixed unit + UI --only-testing must fail closed on direct");
        assert!(format!("{err_ui_filter:#}").contains("AppIntentTests"));

        // 4. Mixed Unit+UI scheme with `--only-testing MissingTarget` (or `AppTests + MissingTarget`)
        //    MUST report `MissingTarget`, NOT misattribute it to `bundle.ui-testing` (`AppIntentTests`)!
        for specs in [
            vec![DirectTestFilterSpec::only_testing("MissingTarget")],
            vec![
                DirectTestFilterSpec::only_testing("AppTests"),
                DirectTestFilterSpec::only_testing("MissingTarget"),
            ],
        ] {
            let err_missing = select_and_validate_pbx_direct_test_targets(
                &proj,
                Some("DemoApp"),
                &[],
                ApplePlatform::IosSimulator,
                &specs,
                &empty_st,
            )
            .expect_err("unmatched --only-testing on mixed scheme must fail closed");
            let msg = format!("{err_missing:#}");
            assert!(
                msg.contains("MissingTarget") && !msg.contains("bundle.ui-testing"),
                "must report MissingTarget rather than misattributing to bundle.ui-testing: {msg}"
            );
        }

        // 5. Unit-only project with local SPM package `PackageCoreTests`:
        //    - Pass-1 bare Swift Testing IDs (`RateSuite/rateLimit()`, `Outer/Inner/test()`, display
        //      names) pass cleanly under BOTH `--engine direct` AND `--engine auto`.
        //    - Bare `--filter AuthTests` / `--filter AuthTests/testLogin` pass cleanly without prior
        //      test history, while `--filter PackageCoreTests` (known local SPM testTarget),
        //      `--only-testing MissingTarget`, `--only-testing MissingTarget/SomeSuite/testFoo`, and
        //      `--only-testing PackageCoreTests` fail closed on Direct and fall back on `--engine auto`.
        let unit_repo = td.path().join("UnitOnlyRepo");
        fs::create_dir_all(unit_repo.join("UnitTests")).unwrap();
        fs::write(
            unit_repo.join("UnitTests/AppTests.swift"),
            "import XCTest\n",
        )
        .unwrap();
        let pkg_dir = unit_repo.join("Packages/CorePkg");
        fs::create_dir_all(pkg_dir.join("Sources/CorePkg")).unwrap();
        fs::create_dir_all(pkg_dir.join("Tests/PackageCoreTests")).unwrap();
        fs::write(
            pkg_dir.join("Sources/CorePkg/Core.swift"),
            "public let x = 1\n",
        )
        .unwrap();
        fs::write(
            pkg_dir.join("Tests/PackageCoreTests/CoreTests.swift"),
            "import XCTest\n",
        )
        .unwrap();
        fs::write(
            pkg_dir.join("Package.swift"),
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "CorePkg",
    products: [.library(name: "CorePkg", targets: ["CorePkg"])],
    targets: [
        .target(name: "CorePkg"),
        .testTarget(name: "PackageCoreTests", dependencies: ["CorePkg"]),
    ]
)
"#,
        )
        .unwrap();
        let unit_only_yml = unit_repo.join("project.yml");
        fs::write(
            &unit_only_yml,
            r#"name: UnitOnlyRepo
packages:
  CorePkg:
    path: Packages/CorePkg
targets:
  AppTests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [UnitTests]
    dependencies:
      - package: CorePkg
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.unitonly.tests
"#,
        )
        .unwrap();
        let unit_proj = parse_xcodegen_file(&unit_only_yml, "Debug", Some("26.0")).unwrap();

        for pass_specs in [
            vec![DirectTestFilterSpec::only_testing("AppTests/SomeSuite")],
            vec![DirectTestFilterSpec::only_testing("RateSuite/rateLimit()")],
            vec![DirectTestFilterSpec::only_testing("Outer/Inner/test()")],
            vec![DirectTestFilterSpec::only_testing(
                "Sample Suite/Totals add up",
            )],
            vec![DirectTestFilterSpec::filter("AuthTests")],
            vec![DirectTestFilterSpec::filter("AuthTests/testLogin")],
        ] {
            let ok = select_and_validate_pbx_direct_test_targets(
                &unit_proj,
                None,
                &[],
                ApplePlatform::IosSimulator,
                &pass_specs,
                &empty_st,
            )
            .unwrap_or_else(|e| panic!("expected {pass_specs:?} to pass Direct, got {e:#}"));
            assert_eq!(ok.len(), 1);
            assert_eq!(ok[0].name, "AppTests");

            let auto = super::super::preflight::preflight_direct_macos_test_eligibility_with_specs(
                &unit_repo,
                None,
                "AppTests",
                ApplePlatform::IosSimulator,
                &[],
                true,
                None,
                &pass_specs,
                &empty_st,
                None,
                None,
            );
            assert_eq!(
                auto,
                DirectAutoPreflight::Eligible {
                    project_kind: LinuxProjectKind::XcodeGen,
                },
                "expected --engine auto to stay Eligible for {pass_specs:?}, got {auto:?}"
            );
        }

        for (specs, expected_missing) in [
            (
                vec![DirectTestFilterSpec::only_testing("MissingTarget")],
                "MissingTarget",
            ),
            (
                vec![DirectTestFilterSpec::only_testing(
                    "MissingTarget/SomeSuite/testFoo",
                )],
                "MissingTarget",
            ),
            (
                vec![DirectTestFilterSpec::filter(
                    "MissingTarget/SomeSuite/testFoo",
                )],
                "MissingTarget",
            ),
            (
                vec![
                    DirectTestFilterSpec::only_testing("AppTests"),
                    DirectTestFilterSpec::only_testing("PackageCoreTests"),
                ],
                "PackageCoreTests",
            ),
            (
                vec![DirectTestFilterSpec::filter("PackageCoreTests")],
                "PackageCoreTests",
            ),
        ] {
            let err = select_and_validate_pbx_direct_test_targets(
                &unit_proj,
                None,
                &[],
                ApplePlatform::IosSimulator,
                &specs,
                &empty_st,
            )
            .expect_err(&format!(
                "expected unmatched filter {specs:?} to fail closed on Direct"
            ));
            let msg = format!("{err:#}");
            assert!(
                msg.contains(expected_missing) && msg.contains("AppTests"),
                "unmatched filter error must list missing target '{expected_missing}' and available 'AppTests': {msg}"
            );

            let auto = super::super::preflight::preflight_direct_macos_test_eligibility_with_specs(
                &unit_repo,
                None,
                "AppTests",
                ApplePlatform::IosSimulator,
                &[],
                true,
                None,
                &specs,
                &empty_st,
                None,
                None,
            );
            assert!(
                matches!(&auto, DirectAutoPreflight::Fallback { reason } if reason.contains(expected_missing)),
                "expected --engine auto fallback naming '{expected_missing}' for {specs:?}, got {auto:?}"
            );
        }

        // 6. Distinct `target.name`, `PRODUCT_NAME`, and `PRODUCT_MODULE_NAME` plus dotted target
        //    name (`App.Tests`) must all match symmetrically across preflight AND Direct selection!
        let alias_repo = td.path().join("AliasRepo");
        fs::create_dir_all(alias_repo.join("UnitTests")).unwrap();
        fs::write(alias_repo.join("UnitTests/T.swift"), "import XCTest\n").unwrap();
        let alias_yml = alias_repo.join("project.yml");
        fs::write(
            &alias_yml,
            r#"name: AliasRepo
targets:
  App.Tests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [UnitTests]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.alias.tests
        PRODUCT_NAME: CustomProductTests
        PRODUCT_MODULE_NAME: CustomModuleTests
"#,
        )
        .unwrap();
        let alias_proj = parse_xcodegen_file(&alias_yml, "Debug", Some("26.0")).unwrap();
        for filter_str in [
            "App.Tests",
            "/App.Tests/SomeSuite",
            "CustomProductTests/SomeSuite",
            "CustomModuleTests/SomeSuite/testOk",
        ] {
            let specs = vec![DirectTestFilterSpec::only_testing(filter_str)];
            let sel = select_and_validate_pbx_direct_test_targets(
                &alias_proj,
                None,
                &[],
                ApplePlatform::IosSimulator,
                &specs,
                &empty_st,
            )
            .unwrap_or_else(|e| panic!("expected alias '{filter_str}' to match Direct: {e:#}"));
            assert_eq!(sel[0].name, "App.Tests");

            let auto = super::super::preflight::preflight_direct_macos_test_eligibility_with_specs(
                &alias_repo,
                None,
                "App.Tests",
                ApplePlatform::IosSimulator,
                &[],
                true,
                None,
                &specs,
                &empty_st,
                None,
                None,
            );
            assert_eq!(
                auto,
                DirectAutoPreflight::Eligible {
                    project_kind: LinuxProjectKind::XcodeGen,
                },
                "expected --engine auto Eligible for alias '{filter_str}', got {auto:?}"
            );
        }
    }

    #[test]
    fn custom_non_debug_configuration_propagates_and_empty_config_resolves_from_xcscheme() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("CustomConfigRepo");
        let proj = repo.join("CustomApp.xcodeproj");
        fs::create_dir_all(proj.join("xcshareddata/xcschemes")).unwrap();
        fs::create_dir_all(repo.join("Tests")).unwrap();
        fs::write(repo.join("Tests/T.swift"), "import XCTest\n").unwrap();
        fs::write(
            proj.join("xcshareddata/xcschemes/CustomApp.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <TestAction buildConfiguration="DevDebug">
    <Testables>
      <TestableReference skipped="NO">
        <BuildableReference BlueprintName="CustomTests" BuildableName="CustomTests.xctest" ReferencedContainer="container:CustomApp.xcodeproj" />
      </TestableReference>
    </Testables>
  </TestAction>
  <LaunchAction buildConfiguration="Staging">
    <BuildableProductRunnable>
      <BuildableReference BlueprintName="CustomApp" BuildableName="CustomApp.app" ReferencedContainer="container:CustomApp.xcodeproj" />
    </BuildableProductRunnable>
  </LaunchAction>
</Scheme>"#,
        )
        .unwrap();
        fs::write(
            proj.join("project.pbxproj"),
            r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		0001 = { isa = PBXBuildFile; fileRef = 0002; };
		0002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests/T.swift; sourceTree = "<group>"; };
		0003 = { isa = PBXGroup; children = ( 0002, ); sourceTree = "<group>"; };
		0004 = { isa = PBXSourcesBuildPhase; files = ( 0001, ); };
		0010 = { isa = XCBuildConfiguration; name = Staging; buildSettings = { PRODUCT_NAME = CustomTests; PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.staging.tests"; SWIFT_ACTIVE_COMPILATION_CONDITIONS = "STAGING"; IPHONEOS_DEPLOYMENT_TARGET = 17.0; }; };
		0011 = { isa = XCBuildConfiguration; name = DevDebug; buildSettings = { PRODUCT_NAME = CustomTests; PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.devdebug.tests"; SWIFT_ACTIVE_COMPILATION_CONDITIONS = "DEV_DEBUG"; IPHONEOS_DEPLOYMENT_TARGET = 17.0; }; };
		0012 = { isa = XCConfigurationList; buildConfigurations = ( 0010, 0011, ); defaultConfigurationName = Staging; };
		0013 = { isa = PBXNativeTarget; buildConfigurationList = 0012; buildPhases = ( 0004, ); name = CustomTests; productName = CustomTests; productType = "com.apple.product-type.bundle.unit-test"; };
		0014 = { isa = PBXProject; buildConfigurationList = 0012; mainGroup = 0003; targets = ( 0013, ); };
	};
	rootObject = 0014;
}
"#,
        )
        .unwrap();

        // Explicit non-Debug configuration is preserved verbatim.
        assert_eq!(
            resolve_effective_test_configuration(
                LinuxProjectKind::XcodeProj,
                &proj,
                Some("CustomApp"),
                "Staging",
                Some(&repo),
            ),
            "Staging"
        );
        // Empty configuration resolves from `.xcscheme` <TestAction buildConfiguration="DevDebug">.
        assert_eq!(
            resolve_effective_test_configuration(
                LinuxProjectKind::XcodeProj,
                &proj,
                Some("CustomApp"),
                "",
                Some(&repo),
            ),
            "DevDebug"
        );
        // Without a matching scheme, empty configuration falls back to pbxproj defaultConfigurationName.
        assert_eq!(
            resolve_effective_test_configuration(
                LinuxProjectKind::XcodeProj,
                &proj,
                None,
                "",
                Some(&repo),
            ),
            "Staging"
        );

        let tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
        let cache_dir = td.path().join("cache");
        fs::create_dir_all(&cache_dir).unwrap();
        let stat_cache = StatHashCache::load(&cache_dir);
        let mut opts = MacosDirectTestBuildOptions::new(&repo, td.path().join("work"), &cache_dir)
            .with_configuration("Staging");
        opts.scheme_or_target = Some("CustomApp".to_string());
        assert_eq!(opts.configuration, "Staging");

        let LoadedDirectTestProject {
            proj: loaded_proj,
            testable_names: testables,
            ..
        } = load_direct_test_project(LinuxProjectKind::XcodeProj, &proj, &opts, &tc, &stat_cache)
            .unwrap();
        assert_eq!(testables, vec!["CustomTests".to_string()]);
        let test_target = loaded_proj
            .targets
            .iter()
            .find(|t| t.name == "CustomTests")
            .unwrap();
        assert_eq!(test_target.bundle_id, "io.xcloom.staging.tests");
        assert_eq!(
            test_target
                .build_settings
                .get("SWIFT_ACTIVE_COMPILATION_CONDITIONS")
                .map(String::as_str),
            Some("STAGING")
        );

        // Regression test (01-P1-4): `opts.extra_build_settings` flows into `SettingsStack`
        // during pbxproj parse so `$(inherited)` and `$(VAR)` expand without duplicating flags.
        let mut opts_extra =
            MacosDirectTestBuildOptions::new(&repo, td.path().join("work-extra"), &cache_dir)
                .with_configuration("Staging");
        opts_extra.scheme_or_target = Some("CustomApp".to_string());
        opts_extra
            .extra_build_settings
            .insert("CUSTOM_TAG".to_string(), "ALPHA".to_string());
        opts_extra.extra_build_settings.insert(
            "SWIFT_ACTIVE_COMPILATION_CONDITIONS".to_string(),
            "$(inherited) EXTRA_$(CUSTOM_TAG)".to_string(),
        );
        let loaded_extra = load_direct_test_project(
            LinuxProjectKind::XcodeProj,
            &proj,
            &opts_extra,
            &tc,
            &stat_cache,
        )
        .unwrap()
        .proj;
        let target_extra = loaded_extra
            .targets
            .iter()
            .find(|t| t.name == "CustomTests")
            .unwrap();
        let conds = target_extra
            .build_settings
            .get("SWIFT_ACTIVE_COMPILATION_CONDITIONS")
            .map(String::as_str)
            .unwrap_or("");
        assert_eq!(
            conds, "STAGING EXTRA_ALPHA",
            "expected SettingsStack expansion without duplicate tokens, got: {conds:?}"
        );
    }

    #[test]
    fn append_host_app_bridging_header_dirs_inherits_only_for_bridged_or_modulemap_hosts() {
        let sdk = PathBuf::from("/FakeXcode/iPhoneSimulator.sdk");
        let existing = PathBuf::from("/repo/Tests");
        let nested = PathBuf::from("/repo/iOS/UIKit Extensions");
        let shared = PathBuf::from("/repo/Shared");
        let sdk_xml2 = PathBuf::from("/usr/include/libxml2");
        let mapped_xml2 = sdk.join("usr/include/libxml2");

        let mut host = ResolvedPbxTarget {
            id: "T_APP".into(),
            name: "NetNewsWire-iOS".into(),
            product_name: "NetNewsWire".into(),
            module_name: "NetNewsWire".into(),
            product_type: "com.apple.product-type.application".into(),
            bundle_id: "io.xcloom.nnw".into(),
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: None,
            infoplist_file: None,
            info_plist_properties: plist::Dictionary::new(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header: None,
            modulemap_file: None,
            sources: Vec::new(),
            header_search_dirs: vec![shared.clone(), nested.clone(), sdk_xml2.clone()],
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
            shell_script_phases: Vec::new(),
            xcframeworks: Vec::new(),
            system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: Vec::new(),
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            build_settings: BTreeMap::new(),
            settings_diagnostics: Vec::new(),
        };

        // Pure Swift host without bridging header or modulemap does not widen test `-I`.
        let mut dirs = vec![existing.clone()];
        append_host_app_bridging_header_dirs(&host, &sdk, Path::new("/repo"), &[], &mut dirs);
        assert_eq!(dirs, vec![existing.clone()]);

        // Host with ObjC bridging header propagates its search dirs without duplicates and
        // remaps `/usr/include/libxml2` into `<sdk>/usr/include/libxml2`.
        host.bridging_header = Some(PathBuf::from("/repo/iOS/NetNewsWire-iOS-Bridging-Header.h"));
        let mut dirs_bridged = vec![existing.clone(), shared.clone()];
        append_host_app_bridging_header_dirs(
            &host,
            &sdk,
            Path::new("/repo"),
            &[],
            &mut dirs_bridged,
        );
        assert_eq!(
            dirs_bridged,
            vec![
                existing.clone(),
                shared.clone(),
                nested.clone(),
                mapped_xml2.clone()
            ]
        );

        // Host with explicit modulemap propagates its search dirs with SDK remapping as well.
        host.bridging_header = None;
        host.modulemap_file = Some(PathBuf::from("/repo/iOS/module.modulemap"));
        let mut dirs_mm = vec![existing.clone()];
        append_host_app_bridging_header_dirs(&host, &sdk, Path::new("/repo"), &[], &mut dirs_mm);
        assert_eq!(dirs_mm, vec![existing, shared, nested, mapped_xml2]);

        // Direct test target's own `/usr/include/libxml2` header dir also remaps into `sdk`.
        assert_eq!(
            crate::pbxproj_build::remap_sdk_usr_include(&sdk_xml2, &sdk),
            sdk.join("usr/include/libxml2")
        );
        assert_eq!(
            crate::pbxproj_build::remap_sdk_usr_include(Path::new("/repo/LocalHeaders"), &sdk),
            PathBuf::from("/repo/LocalHeaders")
        );
    }
}
