//! `xcodebuild test` + SwiftPM `--untrusted-pr` hardening and standalone `bundle.ui-testing`
//! host `.app` installation on clean iOS Simulators.

use super::test_reporting::{apply_authoritative, mark_unverifiable, AuthoritativeRun};
use crate::devux::test_sim::lease_sim_for_xcodebuild_test;
use crate::devux::{parse_test_output, StructuredTestReport, TestArgs};
use crate::test_extras_cli::{
    build_xcodebuild_build_for_testing_args, build_xcodebuild_test_args,
    build_xcodebuild_test_without_building_args, format_xcodebuild_filter_args,
    swift_testing_index_for_repo, test_level_diagnostic,
};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime};
use xcloom_cas::{start_unix_cas_server, HybridCasStore};
use xcloom_core::config::{repo_id_for_dir, ApplePlatform, XCLoomRepoConfig};
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_core::test_results::xcresult::{self, XcresultSource};
use xcloom_core::test_results::{TestId, TestRunDir, TEST_RUNS_KEEP};
use xcloom_direct::{
    direct_no_cache_env_enabled, ensure_path_confined_to_source_root,
    ensure_spm_manifest_host_eval_allowed, parse_xcworkspace_project_for_platform,
    resolve_scheme_blueprint_name, resolve_trusted_project_confine_root,
    substitute_build_variables, PbxProject, ResolvedPbxTarget, XCLOOM_DIRECT_NO_CACHE_ENV,
};
use xcloom_worker::scheme_discovery::{discover_test_target, DiscoveredXcodeTarget};
use xcloom_worker::{
    apply_clean_build_env, apply_framework_env, build_scrubbed_untrusted_build_env,
    collect_framework_env_warnings, select_developer_dir, short_unix_socket_tempdir,
    validate_local_untrusted_pr_inputs, worktree_cache, xcode_major_version,
    xcodebuild_plugin_validation_args,
};

const DEFAULT_UNTRUSTED_PATH: &str =
    "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin";

/// Build a scrubbed child environment for `--untrusted-pr` test subprocesses (`swift test` and
/// `xcodebuild`), matching `local_pipeline/xcodebuild.rs`.
pub(crate) fn build_untrusted_test_env_from(
    raw_env: impl IntoIterator<Item = (String, String)>,
    developer_dir: Option<&Path>,
) -> HashMap<String, String> {
    let mut env = build_scrubbed_untrusted_build_env(raw_env);
    env.insert("PATH".into(), DEFAULT_UNTRUSTED_PATH.into());
    let dev_dir = developer_dir
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(select_developer_dir);
    if !dev_dir.is_empty() {
        env.insert("DEVELOPER_DIR".into(), dev_dir);
    }
    env
}

pub(crate) fn build_untrusted_test_env(developer_dir: Option<&Path>) -> HashMap<String, String> {
    build_untrusted_test_env_from(std::env::vars(), developer_dir)
}

/// Enforce `--untrusted-pr` policy on the SwiftPM `swift test` branch: validate static inputs and
/// refuse host `Package.swift` evaluation unless explicitly allowed.
pub(crate) fn enforce_untrusted_swiftpm_test_policy(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    allow_untrusted_plugins: bool,
) -> Result<()> {
    if !allow_untrusted_plugins {
        validate_local_untrusted_pr_inputs(repo_real, "test", vcfg, &[])?;
    }
    ensure_spm_manifest_host_eval_allowed(repo_real, allow_untrusted_plugins)
}

/// Use the same executable and scrubbed environment for capabilities and test execution.
pub(super) fn swift_test_command(repo: &Path, args: &TestArgs) -> Command {
    let mut cmd = Command::new("swift");
    cmd.arg("test").current_dir(repo);
    if args.untrusted_pr {
        let env = build_untrusted_test_env(args.developer_dir.as_deref());
        apply_clean_build_env(&mut cmd, &env);
    }
    cmd
}

/// Build the `xcodebuild` argument slice passed to `run_and_audit_expanded_xcode_build_settings`
/// for `xcloom test --untrusted-pr`.
///
/// Includes the `test` action, `-derivedDataPath`, and `-destination` so `xcodebuild
/// -showBuildSettings -json` evaluates both app and test targets under the isolated DerivedData
/// path and destination without touching the user's default `DerivedData`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn build_xcodebuild_test_audit_args(
    container_args: &[String],
    scheme: &str,
    dd_dir: &Path,
    destination: Option<&str>,
    unsigned_overrides: &[&str],
) -> Vec<String> {
    let mut args = vec!["test".to_string()];
    args.extend(container_args.iter().cloned());
    args.extend([
        "-scheme".to_string(),
        scheme.to_string(),
        "-derivedDataPath".to_string(),
        dd_dir.to_string_lossy().into_owned(),
    ]);
    if let Some(dest) = destination.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("-destination".to_string());
        args.push(dest.to_string());
    }
    args.extend(unsigned_overrides.iter().map(|s| (*s).to_string()));
    args.push("-disableAutomaticPackageResolution".to_string());
    args.push("-onlyUsePackageVersionsFromResolvedFile".to_string());
    args.push("-skipPackageUpdates".to_string());
    args.extend(xcodebuild_plugin_validation_args(false));
    args
}

fn validate_untrusted_container_and_scheme(
    repo_real: &Path,
    container_args: &[String],
    scheme: &str,
) -> Result<()> {
    let trimmed_scheme = scheme.trim();
    if trimmed_scheme.is_empty()
        || trimmed_scheme.starts_with('-')
        || trimmed_scheme.contains('=')
        || trimmed_scheme.contains("$(")
        || trimmed_scheme.contains("${")
    {
        bail!("refusing unsafe scheme name '{scheme}' in local `--untrusted-pr` test");
    }
    let mut i = 0usize;
    while i < container_args.len() {
        let flag = &container_args[i];
        if flag == "-project" || flag == "-workspace" {
            let Some(rel) = container_args.get(i + 1) else {
                bail!("dangling '{flag}' argument in local `--untrusted-pr` test");
            };
            let joined = if Path::new(rel).is_absolute() {
                PathBuf::from(rel)
            } else {
                repo_real.join(rel)
            };
            ensure_path_confined_to_source_root(&joined, repo_real, "xcodebuild test container")?;
            i += 2;
        } else {
            bail!(
                "refusing unexpected xcodebuild container argument '{flag}' in local `--untrusted-pr` test"
            );
        }
    }
    Ok(())
}

/// Host application bundle that must be installed on the simulator before running a standalone
/// `com.apple.product-type.bundle.ui-testing` test bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UiTestHostAppSpec {
    pub(crate) ui_test_target: String,
    pub(crate) host_target_name: String,
    pub(crate) host_product_name: String,
    pub(crate) bundle_id_hint: Option<String>,
}

fn filter_target_segment<'a>(proj: &PbxProject, raw: &'a str) -> Option<&'a str> {
    let prefix = raw.split('/').next()?.trim();
    if proj
        .targets
        .iter()
        .any(|t| t.name == prefix || t.product_name == prefix)
    {
        return Some(prefix);
    }
    prefix
        .split('.')
        .next()
        .map(str::trim)
        .filter(|n| !n.is_empty())
}

fn select_active_ui_test_targets<'a>(
    proj: &'a PbxProject,
    target_hint: Option<&str>,
    testable_names: &[String],
    filters: &[String],
) -> Vec<&'a ResolvedPbxTarget> {
    let scheme_ui_tests = proj.select_ui_test_targets(target_hint, testable_names);
    if filters.is_empty() || scheme_ui_tests.is_empty() {
        return scheme_ui_tests;
    }
    let mut matched: Vec<&ResolvedPbxTarget> = Vec::new();
    let mut has_unscoped_filter = false;
    for raw in filters {
        let Some(seg) = filter_target_segment(proj, raw) else {
            continue;
        };
        if let Some(ui_t) = scheme_ui_tests
            .iter()
            .copied()
            .find(|t| t.name == seg || t.product_name == seg)
        {
            if !matched.iter().any(|m| m.id == ui_t.id) {
                matched.push(ui_t);
            }
            continue;
        }
        if !proj.targets.iter().any(|t| {
            (t.is_unit_test() || t.is_ui_test()) && (t.name == seg || t.product_name == seg)
        }) {
            has_unscoped_filter = true;
        }
    }
    if matched.is_empty() && has_unscoped_filter {
        return scheme_ui_tests;
    }
    matched
}

fn is_safe_host_app_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains("$(")
        && !name.contains("${")
        && !name.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn resolve_ui_test_host_app_for_target(
    proj: &PbxProject,
    ui_test: &ResolvedPbxTarget,
) -> Option<UiTestHostAppSpec> {
    let raw_target_name = ui_test
        .build_settings
        .get("TEST_TARGET_NAME")
        .map(|s| substitute_build_variables(s, &ui_test.build_settings))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    let cleaned_name = raw_target_name
        .strip_suffix(".app")
        .unwrap_or(&raw_target_name)
        .trim();
    if !is_safe_host_app_name(cleaned_name) {
        return None;
    }

    let matched_app = proj
        .targets
        .iter()
        .find(|t| {
            t.product_type == "com.apple.product-type.application"
                && (t.name == cleaned_name || t.product_name == cleaned_name)
        })
        .or_else(|| {
            let app_deps: Vec<&ResolvedPbxTarget> = ui_test
                .dependency_target_ids
                .iter()
                .filter_map(|dep_id| proj.targets.iter().find(|t| t.id == *dep_id))
                .filter(|t| t.product_type == "com.apple.product-type.application")
                .collect();
            app_deps
                .iter()
                .copied()
                .find(|t| t.name == cleaned_name || t.product_name == cleaned_name)
                .or_else(|| (app_deps.len() == 1).then_some(app_deps[0]))
        });

    if let Some(app_t) = matched_app {
        let host_target_name = app_t.name.trim();
        let product_name = if !app_t.product_name.trim().is_empty() {
            app_t.product_name.trim()
        } else {
            host_target_name
        };
        if !is_safe_host_app_name(host_target_name) || !is_safe_host_app_name(product_name) {
            return None;
        }
        let bundle_id_hint =
            (!app_t.bundle_id.trim().is_empty()).then(|| app_t.bundle_id.trim().to_string());
        return Some(UiTestHostAppSpec {
            ui_test_target: ui_test.name.clone(),
            host_target_name: host_target_name.to_string(),
            host_product_name: product_name.to_string(),
            bundle_id_hint,
        });
    }

    Some(UiTestHostAppSpec {
        ui_test_target: ui_test.name.clone(),
        host_target_name: cleaned_name.to_string(),
        host_product_name: cleaned_name.to_string(),
        bundle_id_hint: None,
    })
}

/// Selected `com.apple.product-type.bundle.ui-testing` targets and their host `.app` specs
/// for an `xcodebuild test` run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UiTestSelection {
    pub(crate) ui_test_targets: Vec<String>,
    pub(crate) host_apps: Vec<UiTestHostAppSpec>,
}

/// Extract selected `bundle.ui-testing` targets and their unique host `.app` specs declared via
/// `TEST_TARGET_NAME` from `proj`.
pub(crate) fn extract_ui_test_selection_from_project(
    proj: &PbxProject,
    target_hint: Option<&str>,
    testable_names: &[String],
    filters: &[String],
) -> UiTestSelection {
    let selected_ui = select_active_ui_test_targets(proj, target_hint, testable_names, filters);
    let mut ui_test_targets: Vec<String> = Vec::new();
    let mut host_apps: Vec<UiTestHostAppSpec> = Vec::new();
    for ui_t in selected_ui {
        if !ui_test_targets.contains(&ui_t.name) {
            ui_test_targets.push(ui_t.name.clone());
        }
        if let Some(spec) = resolve_ui_test_host_app_for_target(proj, ui_t)
            && !host_apps
                .iter()
                .any(|existing| existing.host_product_name == spec.host_product_name)
        {
            host_apps.push(spec);
        }
    }
    UiTestSelection {
        ui_test_targets,
        host_apps,
    }
}

/// Parse the project/workspace container used by `xcodebuild test` and return selected
/// `bundle.ui-testing` targets plus any host `.app` bundles declared via `TEST_TARGET_NAME`.
///
/// Returns an empty selection when no `bundle.ui-testing` target is selected or when the
/// container cannot be parsed (leaving normal `xcodebuild test` intact).
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_selected_ui_test_selection(
    repo_real: &Path,
    container_args: &[String],
    scheme: &str,
    configuration: &str,
    platform: ApplePlatform,
    filters: &[String],
    vcfg: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
) -> UiTestSelection {
    if platform != ApplePlatform::IosSimulator {
        return UiTestSelection::default();
    }
    let config_name = if configuration.trim().is_empty() {
        "Debug"
    } else {
        configuration.trim()
    };
    let parsed = match container_args {
        [flag, rel] if flag == "-project" => {
            let proj_dir = repo_real.join(rel);
            let confine =
                resolve_trusted_project_confine_root(repo_real, &proj_dir, vcfg, untrusted_pr);
            let Ok(proj) = xcloom_direct::pbxproj_build::parse_xcodeproj_with_subprojects_graph(
                &proj_dir,
                Some(&confine),
                |xp_dir, c| {
                    PbxProject::parse_xcodeproj_for_platform_confined(
                        xp_dir,
                        config_name,
                        platform,
                        Some("26.0"),
                        &BTreeMap::new(),
                        c,
                    )
                },
            ) else {
                return UiTestSelection::default();
            };
            let testables =
                match xcloom_direct::xcscheme::container_test_config(&proj_dir, scheme, &confine) {
                    Some(config) if config.testable_names.is_empty() => {
                        return UiTestSelection::default()
                    }
                    Some(config) => config.testable_names,
                    None => Vec::new(),
                };
            let hint = (!scheme.trim().is_empty()).then(|| {
                let s = scheme.trim();
                if proj
                    .targets
                    .iter()
                    .any(|t| t.name == s || t.product_name == s)
                {
                    s.to_string()
                } else {
                    resolve_scheme_blueprint_name(&proj_dir, s, Some(&confine))
                        .unwrap_or_else(|| s.to_string())
                }
            });
            Some((proj, hint, testables))
        }
        [flag, rel] if flag == "-workspace" => {
            let ws_dir = repo_real.join(rel);
            let confine =
                resolve_trusted_project_confine_root(repo_real, &ws_dir, vcfg, untrusted_pr);
            let scheme_opt = (!scheme.trim().is_empty()).then_some(scheme.trim());
            parse_xcworkspace_project_for_platform(
                &ws_dir,
                Some(&confine),
                scheme_opt,
                config_name,
                platform,
                Some("26.0"),
            )
            .ok()
            .filter(|ws| ws.scheme_file.is_none() || !ws.testable_names.is_empty())
            .map(|ws| {
                (
                    ws.merged_project,
                    ws.effective_target_hint,
                    ws.testable_names,
                )
            })
        }
        _ => None,
    };

    let Some((proj, target_hint, testable_names)) = parsed else {
        return UiTestSelection::default();
    };
    extract_ui_test_selection_from_project(&proj, target_hint.as_deref(), &testable_names, filters)
}

/// Compatibility helper returning only the selected UI-test host `.app` specs.
#[cfg(test)]
pub(crate) fn resolve_selected_ui_test_host_apps(
    repo_real: &Path,
    container_args: &[String],
    scheme: &str,
    platform: ApplePlatform,
    filters: &[String],
    vcfg: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
) -> Vec<UiTestHostAppSpec> {
    resolve_selected_ui_test_selection(
        repo_real,
        container_args,
        scheme,
        "Debug",
        platform,
        filters,
        vcfg,
        untrusted_pr,
    )
    .host_apps
}

/// Decide whether an iOS Simulator `xcodebuild test` run should automatically boot in full
/// `--stock` mode (all Apple daemons enabled) because `com.apple.product-type.bundle.ui-testing`
/// targets (such as XCUITest or `AppIntentsTesting` suites) are active.
///
/// Returns `Some(note)` when auto-switching to stock mode so the caller can inform the user,
/// or `None` when `--stock` was already explicit or no UI-testing target is active.
pub(crate) fn should_auto_stock_simulator_for_ui_tests(
    explicit_stock: bool,
    ui_test_targets: &[String],
    fallback_reason: Option<&str>,
) -> Option<String> {
    if explicit_stock {
        return None;
    }
    if !ui_test_targets.is_empty() {
        return Some(format!(
            "selected bundle.ui-testing target(s) ({}); booting iOS Simulator in stock mode so AppIntents/UI system daemons remain active",
            ui_test_targets.join(", ")
        ));
    }
    if fallback_reason.is_some_and(|r| r.contains("bundle.ui-testing")) {
        return Some(
            "scheme fell back to xcodebuild for bundle.ui-testing; booting iOS Simulator in stock mode so AppIntents/UI system daemons remain active"
                .to_string(),
        );
    }
    None
}

/// Verify that `candidate` is an existing non-symlink `.app` directory strictly confined under
/// `products_root` after canonicalization (rejecting `..` traversal and symlink escapes).
fn confine_host_app_inside_products(products_root: &Path, candidate: &Path) -> Option<PathBuf> {
    if candidate
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let meta = fs::symlink_metadata(candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return None;
    }
    let canon_root = fs::canonicalize(products_root).ok()?;
    let canon_cand = fs::canonicalize(candidate).ok()?;
    if canon_cand == canon_root || !canon_cand.starts_with(&canon_root) {
        return None;
    }
    if canon_cand.extension().and_then(|s| s.to_str()) != Some("app") {
        return None;
    }
    Some(canon_cand)
}

fn expand_xctestrun_ui_target_app_path(products_root: &Path, raw_path: &str) -> Option<PathBuf> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty()
        || trimmed.contains("$(")
        || trimmed.contains("${")
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let expanded = if let Some(rel) = trimmed.strip_prefix("__TESTROOT__/") {
        products_root.join(rel)
    } else if trimmed.contains("__") {
        return None;
    } else {
        PathBuf::from(trimmed)
    };
    confine_host_app_inside_products(products_root, &expanded)
}

fn xctestrun_target_matches_spec(
    target_key: Option<&str>,
    target_dict: &plist::Dictionary,
    spec: &UiTestHostAppSpec,
) -> bool {
    if target_key == Some(spec.ui_test_target.as_str()) {
        return true;
    }
    for key in ["BlueprintName", "ProductModuleName"] {
        if target_dict
            .get(key)
            .and_then(|v| v.as_string())
            .is_some_and(|s| s.trim() == spec.ui_test_target)
        {
            return true;
        }
    }
    if let Some(tb) = target_dict
        .get("TestBundlePath")
        .and_then(|v| v.as_string())
        && Path::new(tb)
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|stem| stem == spec.ui_test_target)
    {
        return true;
    }
    false
}

/// Prefer parsing `UITargetAppPath` directly from the newest `<dd_dir>/Build/Products/*.xctestrun`
/// plist (supporting both FormatVersion 1 and FormatVersion 2), expanding `__TESTROOT__` and
/// strictly confining the resolved `.app` bundle inside `<dd_dir>/Build/Products`.
pub(crate) fn locate_host_app_from_xctestrun(
    dd_dir: &Path,
    spec: &UiTestHostAppSpec,
) -> Option<PathBuf> {
    let products_root = dd_dir.join("Build").join("Products");
    if !products_root.is_dir() {
        return None;
    }
    let mut xctestruns: Vec<(SystemTime, PathBuf)> = fs::read_dir(&products_root)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|s| s.to_str()) == Some("xctestrun")
                && fs::symlink_metadata(p)
                    .ok()
                    .is_some_and(|m| m.file_type().is_file())
        })
        .map(|p| {
            let mtime = fs::metadata(&p)
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            (mtime, p)
        })
        .collect();
    xctestruns.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    for (_, xcr_path) in xctestruns {
        let Ok((dict, _)) = read_plist_preserving_format(&xcr_path) else {
            continue;
        };
        // FormatVersion 2: TestConfigurations[*].TestTargets[*]
        if let Some(configs) = dict.get("TestConfigurations").and_then(|v| v.as_array()) {
            for cfg in configs {
                let Some(targets) = cfg
                    .as_dictionary()
                    .and_then(|d| d.get("TestTargets"))
                    .and_then(|v| v.as_array())
                else {
                    continue;
                };
                for target_val in targets {
                    let Some(td) = target_val.as_dictionary() else {
                        continue;
                    };
                    if xctestrun_target_matches_spec(None, td, spec)
                        && let Some(raw_app) = td.get("UITargetAppPath").and_then(|v| v.as_string())
                        && let Some(app_path) =
                            expand_xctestrun_ui_target_app_path(&products_root, raw_app)
                    {
                        return Some(app_path);
                    }
                }
            }
        }
        // FormatVersion 1: top-level `<TargetName>` dictionary entries
        for (k, v) in &dict {
            if k == "__xctestrun_metadata__" {
                continue;
            }
            let Some(td) = v.as_dictionary() else {
                continue;
            };
            if xctestrun_target_matches_spec(Some(k.as_str()), td, spec)
                && let Some(raw_app) = td.get("UITargetAppPath").and_then(|v| v.as_string())
                && let Some(app_path) = expand_xctestrun_ui_target_app_path(&products_root, raw_app)
            {
                return Some(app_path);
            }
        }
    }
    None
}

/// Locate `<product_name>.app` inside `<dd_dir>/Build/Products/<Config>-iphonesimulator/`,
/// inspecting all `*-iphonesimulator` product directories sorted newest-mtime first and strictly
/// confining the resolved `.app` inside `<dd_dir>/Build/Products`.
pub(crate) fn locate_built_simulator_host_app(
    dd_dir: &Path,
    product_name: &str,
) -> Option<PathBuf> {
    if !is_safe_host_app_name(product_name) {
        return None;
    }
    let products_root = dd_dir.join("Build").join("Products");
    if !products_root.is_dir() {
        return None;
    }
    let app_file_name = format!("{product_name}.app");

    let mut config_dirs: Vec<(SystemTime, PathBuf)> = fs::read_dir(&products_root)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            fs::symlink_metadata(p)
                .ok()
                .is_some_and(|m| m.file_type().is_dir())
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with("-iphonesimulator"))
        })
        .map(|p| {
            let mtime = fs::metadata(&p)
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            (mtime, p)
        })
        .collect();
    config_dirs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (_, dir) in config_dirs {
        let cand = dir.join(&app_file_name);
        if let Some(confined) = confine_host_app_inside_products(&products_root, &cand) {
            return Some(confined);
        }
    }
    None
}

/// Resolve the freshly built UI-test host `.app` bundle, preferring `UITargetAppPath` in the
/// generated `.xctestrun` plist and falling back to mtime-sorted `*-iphonesimulator/<product>.app`.
pub(crate) fn resolve_built_ui_test_host_app(
    dd_dir: &Path,
    spec: &UiTestHostAppSpec,
) -> Option<PathBuf> {
    locate_host_app_from_xctestrun(dd_dir, spec)
        .or_else(|| locate_built_simulator_host_app(dd_dir, &spec.host_product_name))
}

fn ensure_ui_test_host_apps_installed_with<FInstall>(
    udid: &str,
    dd_dir: &Path,
    host_apps: &[UiTestHostAppSpec],
    quiet: bool,
    mut install_app: FInstall,
) -> Result<Vec<PathBuf>>
where
    FInstall: FnMut(&str, &Path) -> Result<()>,
{
    let mut installed_paths = Vec::new();
    for spec in host_apps {
        let Some(app_path) = resolve_built_ui_test_host_app(dd_dir, spec) else {
            bail!(
                "UI-test host app '{}.app' for target '{}' (TEST_TARGET_NAME='{}') was not found under '{}'",
                spec.host_product_name,
                spec.ui_test_target,
                spec.host_target_name,
                dd_dir.join("Build").join("Products").display()
            );
        };
        if !quiet {
            eprintln!(
                "xcloom test: installing UI-test host app '{}' onto simulator {udid}",
                app_path.display()
            );
        }
        install_app(udid, &app_path)?;
        installed_paths.push(app_path);
    }
    Ok(installed_paths)
}

fn ensure_ui_test_host_apps_installed(
    udid: &str,
    dd_dir: &Path,
    host_apps: &[UiTestHostAppSpec],
    quiet: bool,
    developer_dir: Option<&Path>,
    untrusted_env: Option<&HashMap<String, String>>,
) -> Result<()> {
    let installed = ensure_ui_test_host_apps_installed_with(
        udid,
        dd_dir,
        host_apps,
        quiet,
        |sim_udid, app_path| {
            let mut cmd = xcloom_core::simctl_runner::SimctlCommand::install(sim_udid, app_path);
            if let Some(env_map) = untrusted_env {
                cmd.clean_env(env_map);
            } else if let Some(dev_dir) = developer_dir {
                cmd.env("DEVELOPER_DIR", dev_dir);
            }
            let inst = cmd.output().with_context(|| {
                format!(
                    "running `xcrun simctl install {sim_udid} {}`",
                    app_path.display()
                )
            })?;
            if !inst.status.success() {
                bail!(
                    "xcrun simctl install failed for UI-test host app '{}': {}",
                    app_path.display(),
                    String::from_utf8_lossy(&inst.stderr).trim()
                );
            }
            Ok(())
        },
    )?;
    if installed.len() != host_apps.len() {
        bail!(
            "expected {} UI-test host app(s) installed on simulator {udid}, installed {}",
            host_apps.len(),
            installed.len()
        );
    }
    Ok(())
}

pub(crate) fn resolve_xcodebuild_test_dirs(
    args: &TestArgs,
    repo_id: &str,
) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let cache_base = args
        .cache_dir
        .clone()
        .unwrap_or_else(xcloom_core::cache_root::cache_root);
    let l1_dir = if args.untrusted_pr {
        cache_base.join("untrusted").join("cas-l1")
    } else {
        cache_base.join("cas-l1")
    };
    let dd_dir = match &args.work_dir {
        Some(w) if args.untrusted_pr => w.join("untrusted").join("derived-data"),
        Some(w) => w.join("derived-data"),
        None if args.untrusted_pr => cache_base.join("local-dd").join("untrusted").join(repo_id),
        None => cache_base.join("local-dd").join(repo_id),
    };
    let work_dir = match &args.work_dir {
        Some(w) if args.untrusted_pr => w.join("untrusted"),
        Some(w) => w.clone(),
        None if args.untrusted_pr => cache_base
            .join("untrusted")
            .join("local-work")
            .join(repo_id),
        None => cache_base.join("local-work").join(repo_id),
    };
    (cache_base, l1_dir, dd_dir, work_dir)
}

pub(crate) fn build_trusted_xcodebuild_test_env(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    effective_dev_dir: &str,
    no_cache: bool,
    wt_cache: &mut worktree_cache::LocalCacheSession,
) -> (HashMap<String, String>, Vec<String>) {
    let mut env = wt_cache.filter_env(std::env::vars());
    env.insert("PATH".into(), DEFAULT_UNTRUSTED_PATH.into());
    if !effective_dev_dir.is_empty() {
        env.insert("DEVELOPER_DIR".into(), effective_dev_dir.to_string());
    }
    let mut user_explicit_keys: HashSet<String> =
        wt_cache.policy().env_pass.iter().cloned().collect();
    if let Some(cfg) = vcfg {
        for (k, v) in &cfg.build_env {
            user_explicit_keys.insert(k.clone());
            env.insert(k.clone(), v.clone());
        }
    }
    let warnings = apply_framework_env(repo_real, &mut env, &user_explicit_keys)
        .map(|res| collect_framework_env_warnings(&res))
        .unwrap_or_default();
    if no_cache {
        env.insert(XCLOOM_DIRECT_NO_CACHE_ENV.into(), "1".into());
    }
    (env, warnings)
}

pub(crate) fn append_xcodebuild_test_extra_args(
    argv: &mut Vec<String>,
    cloned_sp_dir: Option<&Path>,
    vcfg: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
    include_build_settings: bool,
) {
    if let Some(sp) = cloned_sp_dir.filter(|p| !p.as_os_str().is_empty())
        && !argv.iter().any(|a| a == "-clonedSourcePackagesDirPath")
    {
        argv.push("-clonedSourcePackagesDirPath".to_string());
        argv.push(sp.to_string_lossy().into_owned());
    }
    if include_build_settings
        && !untrusted_pr
        && let Some(cfg) = vcfg
    {
        for (k, v) in cfg
            .build_settings
            .iter()
            .chain(cfg.build_only_settings.iter())
        {
            let prefix = format!("{k}=");
            if !argv.iter().any(|a| a.starts_with(&prefix)) {
                argv.push(format!("{k}={v}"));
            }
        }
    }
}

fn spawn_xcodebuild_cmd(
    repo_real: &Path,
    argv: &[String],
    no_cache: bool,
    developer_dir: Option<&Path>,
    build_env: Option<&HashMap<String, String>>,
    action_label: &str,
) -> Result<std::process::Output> {
    let mut cmd = Command::new("/usr/bin/xcodebuild");
    cmd.current_dir(repo_real).args(argv);
    if let Some(env_map) = build_env {
        apply_clean_build_env(&mut cmd, env_map);
    } else {
        if let Some(dev_dir) = developer_dir {
            cmd.env("DEVELOPER_DIR", dev_dir);
        }
        if no_cache {
            cmd.env(XCLOOM_DIRECT_NO_CACHE_ENV, "1");
        }
    }
    super::test_reporting::run_test_process(cmd, &format!("`xcodebuild {action_label}`"))
}

/// Execute the `xcodebuild` path of `xcloom test`, enforcing `--untrusted-pr` security checks and
/// pre-installing standalone `bundle.ui-testing` host `.app` bundles on iOS Simulators.
///
/// Caller (`execute_test_suite_single_pass`) has already invoked
/// `validate_local_untrusted_pr_inputs` when `args.untrusted_pr` is enabled.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_xcodebuild_test_pass(
    args: &TestArgs,
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    test_platform: ApplePlatform,
    effective_filters: &[String],
    fallback_reason: Option<String>,
    t0: Instant,
) -> Result<StructuredTestReport> {
    let effective_dev_dir = args
        .developer_dir
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(select_developer_dir);

    let repo_id = repo_id_for_dir(repo_real);
    let (cache_base, l1_dir, base_dd_dir, work_dir) = resolve_xcodebuild_test_dirs(args, &repo_id);
    let no_cache = args.no_cache || direct_no_cache_env_enabled();
    let _no_cache_dd_tmp = no_cache.then(tempfile::tempdir).transpose()?;
    let dd_dir = _no_cache_dd_tmp
        .as_ref()
        .map(|t| t.path().to_path_buf())
        .unwrap_or(base_dd_dir);
    fs::create_dir_all(&dd_dir)?;
    fs::create_dir_all(&work_dir)?;

    let mut wt_cache =
        worktree_cache::LocalCacheSession::new(repo_real, &dd_dir, &cache_base, &l1_dir);
    wt_cache.set_untrusted_pr(args.untrusted_pr);

    let (build_env, fw_warnings) = if args.untrusted_pr {
        (
            build_untrusted_test_env(args.developer_dir.as_deref()),
            Vec::new(),
        )
    } else {
        build_trusted_xcodebuild_test_env(
            repo_real,
            vcfg,
            &effective_dev_dir,
            no_cache,
            &mut wt_cache,
        )
    };
    if !args.json {
        for w in &fw_warnings {
            eprintln!("xcloom test: warning: {w}");
        }
    }

    let hint = args.requested_scheme(vcfg).unwrap_or_default();
    let DiscoveredXcodeTarget {
        container_args,
        scheme,
        ..
    } = discover_test_target(repo_real, vcfg, hint, test_platform, Some(&build_env))?;

    if args.untrusted_pr {
        validate_untrusted_container_and_scheme(repo_real, &container_args, &scheme)?;
        #[cfg(target_os = "macos")]
        {
            let audit_dest = test_platform.xcode_destination();
            let mut show_args = build_xcodebuild_test_audit_args(
                &container_args,
                &scheme,
                &dd_dir,
                Some(audit_dest),
                test_platform.xcodebuild_unsigned_overrides(),
            );
            append_xcodebuild_test_extra_args(
                &mut show_args,
                args.cloned_source_packages_dir.as_deref(),
                None,
                true,
                false,
            );
            xcloom_worker::run_and_audit_expanded_xcode_build_settings(
                repo_real,
                &show_args,
                test_platform,
                &build_env,
                "in local `--untrusted-pr` test",
            )?;
        }
    }

    let (cas_handle, sock_tmp, _sock_lock, cache_flags) = if no_cache {
        (None, None, None, Vec::new())
    } else {
        fs::create_dir_all(&l1_dir)?;
        let st = short_unix_socket_tempdir()?;
        let (sock_path, sock_lock) = if args.untrusted_pr {
            (st.path().join("c.sock"), None)
        } else {
            worktree_cache::stable_cas_socket(&dd_dir, st.path())
        };
        let cas_store = HybridCasStore::new(l1_dir.clone(), dd_dir.join("cas-tmp"), None)?;
        let handle = start_unix_cas_server(&sock_path, cas_store)?;
        let xc_major = xcode_major_version(&effective_dev_dir);
        let env_pairs = handle.xcode_build_env_for(xc_major);
        let mut plan_extra = vec!["test".to_string()];
        append_xcodebuild_test_extra_args(
            &mut plan_extra,
            args.cloned_source_packages_dir.as_deref(),
            vcfg,
            args.untrusted_pr,
            false,
        );
        let flags = wt_cache.prepare(
            &container_args,
            &env_pairs,
            xc_major,
            &build_env,
            (!args.untrusted_pr).then_some(vcfg).flatten(),
            &plan_extra,
        );
        (Some(handle), Some(st), sock_lock, flags)
    };

    let container_path = match container_args.as_slice() {
        [flag, rel] if flag == "-project" || flag == "-workspace" => Some(repo_real.join(rel)),
        _ => super::run_helpers::discover_repo_container_path(repo_real, vcfg),
    };
    let confine_root = super::run_helpers::resolve_cli_confine_root(
        repo_real,
        container_path.as_deref(),
        vcfg,
        args.untrusted_pr,
    );
    let resolved_configuration = super::run_helpers::resolve_cli_configuration(
        &args.configuration,
        vcfg,
        container_path.as_deref(),
        Some(&scheme),
        "test",
        Some(&confine_root),
    );
    let ui_test_config = resolved_configuration.as_deref().unwrap_or("Debug");

    let sim_defaults = super::run_helpers::merge_sim_repo_defaults(
        (!args.udid.trim().is_empty()).then_some(args.udid.as_str()),
        args.device_type.as_deref(),
        args.runtime.as_deref(),
        args.min_os.as_deref(),
        args.stock,
        vcfg,
    );
    let ui_test_selection = resolve_selected_ui_test_selection(
        repo_real,
        &container_args,
        &scheme,
        ui_test_config,
        test_platform,
        effective_filters,
        vcfg,
        args.untrusted_pr,
    );
    let auto_stock_note = if test_platform == ApplePlatform::IosSimulator {
        should_auto_stock_simulator_for_ui_tests(
            sim_defaults.stock,
            &ui_test_selection.ui_test_targets,
            fallback_reason.as_deref(),
        )
    } else {
        None
    };
    if let Some(ref note) = auto_stock_note
        && !args.json
    {
        eprintln!("xcloom test: note: {note}");
    }
    let effective_stock = sim_defaults.stock || auto_stock_note.is_some();

    let mut slim_source: Option<xcloom_sim::SlimPlanSource> = None;
    let sim_session = if test_platform == ApplePlatform::IosSimulator {
        // Nothing is built yet when the simulator is leased: the repository is the source.
        let resolved = xcloom_sim::resolve_slim_plan(xcloom_sim::SlimPlanInputs {
            explicit: effective_stock.then_some(None),
            project_dir: Some(repo_real),
            ..Default::default()
        });
        for w in &resolved.warnings {
            eprintln!("xcloom: {w}");
        }
        slim_source = Some(resolved.source);
        let slim_plan = resolved.plan;
        Some(lease_sim_for_xcodebuild_test(
            &args.udid,
            sim_defaults.device_type.as_deref(),
            sim_defaults.runtime.as_deref(),
            sim_defaults.min_os.as_deref(),
            !effective_stock,
            slim_plan,
            args.lease_token.as_deref(),
            args.skip_warm_caller_lease,
        )?)
    } else {
        None
    };
    let dest = match &sim_session {
        Some(s) => format!("platform=iOS Simulator,id={}", s.udid),
        None => "platform=macOS".to_string(),
    };

    let xc_filter_plan =
        format_xcodebuild_filter_args(effective_filters, &args.swift_testing_filter_ids);
    for msg in &xc_filter_plan.diagnostics {
        if !args.json {
            eprintln!("xcloom test: note: {msg}");
        }
    }

    let allow_untrusted_plugins = !args.untrusted_pr;
    let unsigned_overrides = test_platform.xcodebuild_unsigned_overrides();
    let ui_test_host_apps = ui_test_selection.host_apps;
    let explicit_xcodebuild_cfg = args.requested_configuration(vcfg);

    // Snapshot pre-existing DiagnosticReports BEFORE running tests so prior crashes within the
    // lookback window never falsely fail a passing test run.
    let crash_baseline = super::test_crashes::TestCrashBaseline::capture();
    let mut run_dir = TestRunDir::create(&cache_base, TEST_RUNS_KEEP)
        .context("creating the test run artifact directory")?;
    let result_bundle = run_dir.result_bundle_path()?;
    let result_bundle_args = [
        "-resultBundlePath".to_string(),
        result_bundle.to_string_lossy().into_owned(),
    ];
    if !no_cache {
        wt_cache.begin_build();
    }
    let t_run = Instant::now();

    let staged = sim_session
        .as_ref()
        .filter(|_| !ui_test_host_apps.is_empty());
    let config = container_path
        .as_deref()
        .and_then(|container| {
            xcloom_direct::xcscheme::container_test_config(container, &scheme, &confine_root)
        })
        .unwrap_or_default();
    let run_action = |argv: &[String], action: &str| {
        spawn_xcodebuild_cmd(
            repo_real,
            argv,
            no_cache,
            args.developer_dir.as_deref(),
            Some(&build_env),
            action,
        )
    };
    let build_args = if staged.is_some() {
        build_xcodebuild_build_for_testing_args
    } else {
        build_xcodebuild_test_args
    };
    let mut test_args = build_args(
        &container_args,
        &scheme,
        explicit_xcodebuild_cfg.as_deref(),
        &dest,
        &dd_dir,
        sim_session.is_some(),
        unsigned_overrides,
        &xc_filter_plan.only_testing_args,
        no_cache,
        &[],
        allow_untrusted_plugins,
    );
    test_args.extend(cache_flags.iter().cloned());
    append_xcodebuild_test_extra_args(
        &mut test_args,
        args.cloned_source_packages_dir.as_deref(),
        vcfg,
        args.untrusted_pr,
        true,
    );
    if staged.is_none() {
        test_args.extend(result_bundle_args.iter().cloned());
    }
    let mut output = run_action(&test_args, &test_args[0])?;
    let staged_build_failed = staged.is_some() && !output.status.success();
    if let Some(sess) = staged
        && output.status.success()
    {
        ensure_ui_test_host_apps_installed(
            &sess.udid,
            &dd_dir,
            &ui_test_host_apps,
            args.json,
            args.developer_dir.as_deref(),
            args.untrusted_pr.then_some(&build_env),
        )?;
        let mut twb_args = build_xcodebuild_test_without_building_args(
            &container_args,
            &scheme,
            explicit_xcodebuild_cfg.as_deref(),
            &dest,
            &dd_dir,
            true,
            unsigned_overrides,
            &xc_filter_plan.only_testing_args,
            allow_untrusted_plugins,
        );
        append_xcodebuild_test_extra_args(
            &mut twb_args,
            args.cloned_source_packages_dir.as_deref(),
            vcfg,
            args.untrusted_pr,
            false,
        );
        twb_args.extend(result_bundle_args.iter().cloned());
        output = run_action(&twb_args, "test-without-building")?;
    }
    let exit_ok = output.status.success();
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    if !no_cache {
        let _ = wt_cache.after_build(&work_dir, &combined, &build_env, exit_ok);
    }
    drop(cas_handle);
    drop(_sock_lock);
    drop(sock_tmp);

    let crashes = super::test_crashes::collect_xcodebuild_test_crashes(
        &scheme,
        t_run.elapsed().as_secs_f64(),
        &crash_baseline,
    );
    let st_index =
        swift_testing_index_for_repo(repo_real, args, vcfg, test_platform, &config.testable_names);
    let mut rep = parse_test_output(
        "xcodebuild",
        exit_ok,
        &combined,
        t0.elapsed().as_secs_f64(),
        crashes,
        Some(&st_index),
    );
    super::test_reporting::save_test_log(&mut rep, &mut run_dir, &combined);
    let mut enum_argv = build_xcodebuild_test_without_building_args(
        &container_args,
        &scheme,
        explicit_xcodebuild_cfg.as_deref(),
        &dest,
        &dd_dir,
        sim_session.is_some(),
        unsigned_overrides,
        &[],
        allow_untrusted_plugins,
    );
    append_xcodebuild_test_extra_args(
        &mut enum_argv,
        args.cloned_source_packages_dir.as_deref(),
        vcfg,
        args.untrusted_pr,
        false,
    );
    let retry_inputs =
        (!exit_ok || args.only_failed || args.retry_flakes > 0).then(|| config.retry_inputs());
    let enumerate = EnumerateRequest {
        repo_real,
        argv: enum_argv,
        output: run_dir.path().join("enumerate-tests.json"),
        staged: staged.map(|_| (dd_dir.join("Build/Products"), scheme.as_str())),
        config,
        only_testing: &xc_filter_plan.only_testing_args,
        no_cache,
        developer_dir: args.developer_dir.as_deref(),
        build_env: Some(&build_env),
    };
    if staged_build_failed {
        rep.test_build_failed = true;
        rep.completeness.artifacts = Some(run_dir.artifacts());
    } else {
        apply_result_bundle(&mut rep, exit_ok, &result_bundle, &run_dir, enumerate);
    }
    rep.retained_runs.push(run_dir);
    if let Some(inputs) = retry_inputs {
        rep.completeness.configuration_inputs = inputs;
    }
    rep.engine = Some("xcodebuild".to_string());
    rep.engine_fallback_reason = fallback_reason;
    rep.slim_plan = sim_session.as_ref().and_then(|s| s.applied_slim_plan());
    if let Some(sess) = sim_session {
        let mut sim_rep = sess.finish_with_keep(args.shutdown_after, args.keep_sim)?;
        sim_rep.slim_source = slim_source;
        rep.record_simulator(sim_rep, args.shutdown_after);
    }
    if let Some(note) = auto_stock_note {
        rep.diagnostics.push(test_level_diagnostic("note", note));
    }
    for msg in xc_filter_plan.diagnostics {
        rep.diagnostics.push(test_level_diagnostic("warning", msg));
    }
    Ok(rep)
}

/// `xcodebuild test-without-building -enumerate-tests` for the expected test list.
struct EnumerateRequest<'a> {
    repo_real: &'a Path,
    argv: Vec<String>,
    output: PathBuf,
    /// Only build-for-testing writes a manifest. Plain test may leave an old one in place.
    staged: Option<(PathBuf, &'a str)>,
    config: xcloom_direct::ResolvedSchemeTestConfig,
    /// The run's `-only-testing:` ids; xcodebuild ignores them while enumerating.
    only_testing: &'a [String],
    no_cache: bool,
    developer_dir: Option<&'a Path>,
    build_env: Option<&'a HashMap<String, String>>,
}

fn enumeration_targets(
    staged: Option<(PathBuf, &str)>,
    mut config: xcloom_direct::ResolvedSchemeTestConfig,
) -> Result<Vec<Vec<xcresult::XctestrunTarget>>> {
    if let Some((dir, scheme)) = staged {
        let path = xcresult::newest_xctestrun(&dir, scheme)
            .with_context(|| format!("no {scheme}_*.xctestrun under {}", dir.display()))?;
        return xcresult::decode_xctestrun(
            &fs::read(&path).with_context(|| format!("reading {}", path.display()))?,
        );
    }
    if config.testable_names.is_empty() || !config.unsupported_issues.is_empty() {
        bail!("cannot establish the current scheme's test selection");
    }
    let mut targets = Vec::with_capacity(config.testable_names.len());
    for name in config.testable_names {
        let rules = config
            .per_target_selection
            .remove(&name)
            .unwrap_or_default();
        targets.push(xcresult::XctestrunTarget {
            name,
            skip: rules.skipped_tests,
            only: rules.selected_tests,
        });
    }
    Ok(vec![targets])
}

impl EnumerateRequest<'_> {
    fn run(self) -> Result<Vec<TestId>> {
        let configs = enumeration_targets(self.staged, self.config)?;
        let mut argv = self.argv;
        argv.extend([
            "-enumerate-tests".to_string(),
            "-test-enumeration-format".to_string(),
            "json".to_string(),
            "-test-enumeration-output-path".to_string(),
            self.output.to_string_lossy().into_owned(),
        ]);
        let out = spawn_xcodebuild_cmd(
            self.repo_real,
            &argv,
            self.no_cache,
            self.developer_dir,
            self.build_env,
            "test-without-building -enumerate-tests",
        )?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let tail: Vec<&str> = stderr.lines().rev().take(3).collect();
            bail!(
                "`xcodebuild -enumerate-tests` exited with {}: {}",
                out.status,
                tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
            );
        }
        let json = fs::read_to_string(&self.output)
            .with_context(|| format!("reading {}", self.output.display()))?;
        let enumerated = xcresult::decode_enumeration(&json)?;
        xcresult::scheme_tests(enumerated, &configs)
    }
}

/// Take counts and per-test results from the run's result bundle, checked against the
/// enumerated test list.
fn apply_result_bundle(
    rep: &mut StructuredTestReport,
    exit_ok: bool,
    result_bundle: &Path,
    run_dir: &TestRunDir,
    enumerate: EnumerateRequest<'_>,
) {
    let source = XcresultSource {
        bundle: result_bundle,
    };
    let developer_dir = enumerate.developer_dir;
    let ran_build = enumerate.staged.is_none();
    let loaded = source.load(developer_dir).map(|mut results| {
        xcresult::check_configurations(&mut results, &enumerate.config.active_configurations);
        results
    });
    apply_loaded_result_bundle(
        rep,
        exit_ok,
        loaded,
        enumerate.only_testing,
        || enumerate.run(),
        run_dir.artifacts(),
    );
    if ran_build && !exit_ok && rep.executed == 0 && !rep.completeness.is_incomplete() {
        rep.test_build_failed = source.confirms_build_failure(developer_dir);
    }
}

/// [`apply_result_bundle`] once the bundle was read. A passing run fails as incomplete when its
/// bundle cannot be read, or holds no results while the expected test list is unavailable. A
/// failing run whose console reported tests fails as incomplete when its bundle cannot be read:
/// the console may have lost results (a crashed test prints none). A run that failed before any
/// test reported (a build error) keeps the console's explanation.
fn apply_loaded_result_bundle(
    rep: &mut StructuredTestReport,
    exit_ok: bool,
    loaded: Result<xcloom_core::test_results::RunResults>,
    only_testing: &[String],
    enumerate: impl FnOnce() -> Result<Vec<TestId>>,
    artifacts: xcloom_core::test_results::TestRunArtifacts,
) {
    match loaded {
        Ok(results) if exit_ok || !results.cases.is_empty() => {
            let expected = match enumerate() {
                Ok(ids) => {
                    if results.cases.is_empty() {
                        rep.suggested_test_id = xcresult::suggested_escaped_id(&ids, only_testing);
                    }
                    Some(xcresult::select(ids, only_testing, &[]))
                }
                Err(err) if results.cases.is_empty() => {
                    return mark_unverifiable(
                        rep,
                        format!(
                            "xcodebuild reported success, its result bundle holds no test results, and the expected test list is unavailable: {err:#}"
                        ),
                        Some(artifacts),
                    );
                }
                Err(err) => {
                    rep.diagnostics.push(test_level_diagnostic(
                        "warning",
                        format!(
                            "expected test list unavailable; the result bundle is checked against its own totals only: {err:#}"
                        ),
                    ));
                    None
                }
            };
            apply_authoritative(
                rep,
                AuthoritativeRun {
                    results: &results,
                    expected: expected.as_deref(),
                    exit_ok,
                    artifacts: Some(artifacts),
                },
            );
        }
        Err(err) if exit_ok => mark_unverifiable(
            rep,
            format!("xcodebuild reported success but its result bundle could not be read: {err:#}"),
            Some(artifacts),
        ),
        Err(err) if rep.executed > 0 => mark_unverifiable(
            rep,
            format!(
                "the run failed and its result bundle could not be read; the console reported {} test result(s), which may not be all of them: {err:#}",
                rep.executed
            ),
            Some(artifacts),
        ),
        // The run failed before any test reported (a build error): the console explains it.
        _ => rep.completeness.artifacts = Some(artifacts),
    }
}

#[cfg(test)]
#[path = "test_xcodebuild_tests.rs"]
mod tests;
