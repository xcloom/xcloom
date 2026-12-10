//! `xcodebuild test` + SwiftPM `--untrusted-pr` hardening and standalone `bundle.ui-testing`
//! host `.app` installation on clean iOS Simulators.

use super::test_reporting::{apply_authoritative, mark_unverifiable, AuthoritativeRun};
use crate::devux::test_sim::lease_sim_for_xcodebuild_test;
use crate::devux::{parse_test_output, StructuredTestReport, TestArgs};
use crate::test_extras_cli::{
    build_xcodebuild_build_for_testing_args, build_xcodebuild_test_args,
    build_xcodebuild_test_without_building_args, format_xcodebuild_filter_args,
    scheme_testable_names, swift_testing_index_for_repo, test_level_diagnostic,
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
    resolve_scheme_blueprint_name, resolve_scheme_testable_names,
    resolve_trusted_project_confine_root, substitute_build_variables, PbxProject,
    ResolvedPbxTarget, XCLOOM_DIRECT_NO_CACHE_ENV,
};
use xcloom_worker::{
    apply_clean_build_env, apply_framework_env, build_scrubbed_untrusted_build_env,
    collect_framework_env_warnings, discover_xcode_target_with_env, select_developer_dir,
    short_unix_socket_tempdir, validate_local_untrusted_pr_inputs, worktree_cache,
    xcode_major_version, xcodebuild_plugin_validation_args,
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

/// Configure a `swift test` subprocess environment, clearing host secrets under `--untrusted-pr`.
pub(crate) fn configure_swift_test_env(
    cmd: &mut Command,
    untrusted_pr: bool,
    developer_dir: Option<&Path>,
) {
    if untrusted_pr {
        let env = build_untrusted_test_env(developer_dir);
        apply_clean_build_env(cmd, &env);
    }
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

fn filter_target_segment(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let first_slash = trimmed.split('/').next().unwrap_or(trimmed).trim();
    let first_dot = first_slash.split('.').next().unwrap_or(first_slash).trim();
    (!first_dot.is_empty()).then_some(first_dot)
}

fn select_active_ui_test_targets<'a>(
    proj: &'a PbxProject,
    target_hint: Option<&str>,
    testable_names: &[String],
    filters: &[String],
) -> Vec<&'a ResolvedPbxTarget> {
    let all_ui_tests: Vec<&ResolvedPbxTarget> =
        proj.targets.iter().filter(|t| t.is_ui_test()).collect();
    if all_ui_tests.is_empty() {
        return Vec::new();
    }
    let scheme_ui_tests = proj.select_ui_test_targets(target_hint, testable_names);
    if filters.is_empty() {
        return scheme_ui_tests;
    }
    let unit_tests = proj.select_unit_test_targets(target_hint, testable_names);
    let mut matched: Vec<&ResolvedPbxTarget> = Vec::new();
    let mut has_unscoped_filter = false;
    for raw in filters {
        let Some(seg) = filter_target_segment(raw) else {
            continue;
        };
        if let Some(ui_t) = all_ui_tests
            .iter()
            .copied()
            .find(|t| t.name == seg || t.product_name == seg)
        {
            if !matched.iter().any(|m| m.id == ui_t.id) {
                matched.push(ui_t);
            }
            continue;
        }
        let targets_known_unit = unit_tests
            .iter()
            .any(|t| t.name == seg || t.product_name == seg);
        if !targets_known_unit {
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
            let testables = if !scheme.trim().is_empty() {
                resolve_scheme_testable_names(&proj_dir, scheme.trim(), Some(&confine))
            } else {
                Vec::new()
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
    let _no_cache_dd_tmp = if no_cache {
        Some(tempfile::tempdir()?)
    } else {
        None
    };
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

    let (container_args, scheme) =
        discover_xcode_target_with_env(repo_real, &args.scheme, Some(&build_env))?;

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
    let ui_test_selection = if test_platform == ApplePlatform::IosSimulator {
        resolve_selected_ui_test_selection(
            repo_real,
            &container_args,
            &scheme,
            ui_test_config,
            test_platform,
            effective_filters,
            vcfg,
            args.untrusted_pr,
        )
    } else {
        UiTestSelection::default()
    };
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
    let explicit_xcodebuild_cfg = if !args.configuration.trim().is_empty() {
        Some(args.configuration.trim().to_string())
    } else {
        super::run_helpers::explicit_repo_configuration_for_mode(vcfg, "test")
    };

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

    let (exit_ok, combined) =
        if let (Some(sess), false) = (&sim_session, ui_test_host_apps.is_empty()) {
            let mut bft_args = build_xcodebuild_build_for_testing_args(
                &container_args,
                &scheme,
                explicit_xcodebuild_cfg.as_deref(),
                &dest,
                &dd_dir,
                true,
                unsigned_overrides,
                &xc_filter_plan.only_testing_args,
                no_cache,
                &[],
                allow_untrusted_plugins,
            );
            bft_args.extend(cache_flags.iter().cloned());
            append_xcodebuild_test_extra_args(
                &mut bft_args,
                args.cloned_source_packages_dir.as_deref(),
                vcfg,
                args.untrusted_pr,
                true,
            );
            let bft_out = spawn_xcodebuild_cmd(
                repo_real,
                &bft_args,
                no_cache,
                args.developer_dir.as_deref(),
                Some(&build_env),
                "build-for-testing",
            )?;
            if !bft_out.status.success() {
                (
                    false,
                    format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&bft_out.stdout),
                        String::from_utf8_lossy(&bft_out.stderr)
                    ),
                )
            } else {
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
                let twb_out = spawn_xcodebuild_cmd(
                    repo_real,
                    &twb_args,
                    no_cache,
                    args.developer_dir.as_deref(),
                    Some(&build_env),
                    "test-without-building",
                )?;
                (
                    twb_out.status.success(),
                    format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&twb_out.stdout),
                        String::from_utf8_lossy(&twb_out.stderr)
                    ),
                )
            }
        } else {
            let mut test_args = build_xcodebuild_test_args(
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
            test_args.extend(result_bundle_args.iter().cloned());
            let out = spawn_xcodebuild_cmd(
                repo_real,
                &test_args,
                no_cache,
                args.developer_dir.as_deref(),
                Some(&build_env),
                "test",
            )?;
            (
                out.status.success(),
                format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
            )
        };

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
    let testables = scheme_testable_names(repo_real, &confine_root, &container_args, &scheme);
    let st_index = swift_testing_index_for_repo(repo_real, args, &testables);
    let mut rep = parse_test_output(
        "xcodebuild",
        exit_ok,
        &combined,
        t0.elapsed().as_secs_f64(),
        crashes,
        Some(&st_index),
    );
    if let Err(err) = run_dir.write_raw_log(&combined) {
        rep.diagnostics.push(test_level_diagnostic(
            "warning",
            format!("could not keep the raw test log: {err:#}"),
        ));
    }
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
    let enumerate = EnumerateRequest {
        repo_real,
        argv: enum_argv,
        output: run_dir.path().join("enumerate-tests.json"),
        products_dir: dd_dir.join("Build/Products"),
        scheme: &scheme,
        only_testing: &xc_filter_plan.only_testing_args,
        no_cache,
        developer_dir: args.developer_dir.as_deref(),
        build_env: Some(&build_env),
    };
    apply_result_bundle(&mut rep, exit_ok, &result_bundle, &run_dir, &enumerate);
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
    /// Where the run's `.xctestrun` file is; its skip and selection lists apply on top of the
    /// enumeration, which ignores them.
    products_dir: PathBuf,
    scheme: &'a str,
    /// The run's `-only-testing:` ids; xcodebuild ignores them while enumerating.
    only_testing: &'a [String],
    no_cache: bool,
    developer_dir: Option<&'a Path>,
    build_env: Option<&'a HashMap<String, String>>,
}

impl EnumerateRequest<'_> {
    fn run(&self) -> Result<Vec<TestId>> {
        let mut argv = self.argv.clone();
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
        let xctestrun =
            xcresult::newest_xctestrun(&self.products_dir, self.scheme).with_context(|| {
                format!(
                    "no {}_*.xctestrun under {} names the scheme's test selection",
                    self.scheme,
                    self.products_dir.display()
                )
            })?;
        let configs = xcresult::decode_xctestrun(
            &fs::read(&xctestrun).with_context(|| format!("reading {}", xctestrun.display()))?,
        )?;
        let enumerated = xcresult::decode_enumeration(&json)?;
        Ok(xcresult::select(
            xcresult::apply_xctestrun(enumerated, &configs),
            self.only_testing,
            &[],
        ))
    }
}

/// Take counts and per-test results from the run's result bundle, checked against the
/// enumerated test list.
fn apply_result_bundle(
    rep: &mut StructuredTestReport,
    exit_ok: bool,
    result_bundle: &Path,
    run_dir: &TestRunDir,
    enumerate: &EnumerateRequest<'_>,
) {
    let loaded = XcresultSource {
        bundle: result_bundle,
    }
    .load(enumerate.developer_dir);
    apply_loaded_result_bundle(
        rep,
        exit_ok,
        loaded,
        || enumerate.run(),
        run_dir.artifacts(),
    );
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
    enumerate: impl FnOnce() -> Result<Vec<TestId>>,
    artifacts: xcloom_core::test_results::TestRunArtifacts,
) {
    match loaded {
        Ok(results) if exit_ok || !results.cases.is_empty() => {
            let expected = match enumerate() {
                Ok(ids) => Some(ids),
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
mod tests {
    use super::*;

    const ONE_FAILED: &str = "Test Case '-[AuthTests testRefresh]' failed (0.042 seconds).\n";

    fn loaded_report(
        exit_ok: bool,
        console: &str,
        loaded: Result<xcloom_core::test_results::RunResults>,
        enumerate: Result<Vec<TestId>>,
    ) -> StructuredTestReport {
        let mut rep = parse_test_output("xcodebuild", exit_ok, console, 1.0, Vec::new(), None);
        apply_loaded_result_bundle(&mut rep, exit_ok, loaded, || enumerate, Default::default());
        rep
    }

    #[test]
    fn a_passing_run_without_results_or_expected_list_is_incomplete() {
        let empty = xcloom_core::test_results::RunResults::empty(
            xcloom_core::test_results::ResultSource::Xcresult,
        );
        let rep = loaded_report(
            true,
            "",
            Ok(empty),
            Err(anyhow::anyhow!("enumerate failed")),
        );
        assert!(!rep.ok);
        assert!(rep.completeness.is_incomplete(), "{:?}", rep.completeness);
    }

    #[test]
    fn a_failing_run_with_an_unreadable_bundle_is_incomplete_once_tests_reported() {
        let rep = loaded_report(
            false,
            ONE_FAILED,
            Err(anyhow::anyhow!("bundle unreadable")),
            Ok(Vec::new()),
        );
        assert!(rep.completeness.is_incomplete(), "{:?}", rep.completeness);
        // A build error: no test reported, the console explains the failure.
        let rep = loaded_report(
            false,
            "error: build failed\n",
            Err(anyhow::anyhow!("no bundle")),
            Ok(Vec::new()),
        );
        assert!(!rep.completeness.is_incomplete());
    }

    fn write_sample_ui_test_xcodeproj(root: &Path, include_test_target_name: bool) -> PathBuf {
        let xp = root.join("Scamp.xcodeproj");
        fs::create_dir_all(&xp).unwrap();
        let test_target_line = if include_test_target_name {
            "\t\t\t\tTEST_TARGET_NAME = ScampApp;\n"
        } else {
            ""
        };
        let pbx = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		100000000000000000000001 /* ScampApp */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 200000000000000000000001;
			buildPhases = ();
			dependencies = ();
			name = ScampApp;
			productName = Scamp;
			productType = "com.apple.product-type.application";
		}};
		100000000000000000000002 /* ScampTests */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 200000000000000000000002;
			buildPhases = ();
			dependencies = ();
			name = ScampTests;
			productName = ScampTests;
			productType = "com.apple.product-type.bundle.unit-test";
		}};
		100000000000000000000003 /* ScampIntentTests */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 200000000000000000000003;
			buildPhases = ();
			dependencies = (400000000000000000000001);
			name = ScampIntentTests;
			productName = ScampIntentTests;
			productType = "com.apple.product-type.bundle.ui-testing";
		}};
		400000000000000000000001 = {{
			isa = PBXTargetDependency;
			target = 100000000000000000000001;
		}};
		200000000000000000000001 = {{
			isa = XCConfigurationList;
			buildConfigurations = (300000000000000000000001);
			defaultConfigurationName = Debug;
		}};
		200000000000000000000002 = {{
			isa = XCConfigurationList;
			buildConfigurations = (300000000000000000000002);
			defaultConfigurationName = Debug;
		}};
		200000000000000000000003 = {{
			isa = XCConfigurationList;
			buildConfigurations = (300000000000000000000003);
			defaultConfigurationName = Debug;
		}};
		300000000000000000000001 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_BUNDLE_IDENTIFIER = app.scamp.ios;
				PRODUCT_NAME = Scamp;
				SDKROOT = iphoneos;
			}};
			name = Debug;
		}};
		300000000000000000000002 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_BUNDLE_IDENTIFIER = app.scamp.ios.tests;
				PRODUCT_NAME = ScampTests;
				SDKROOT = iphoneos;
			}};
			name = Debug;
		}};
		300000000000000000000003 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_BUNDLE_IDENTIFIER = app.scamp.ios.intenttests;
				PRODUCT_NAME = ScampIntentTests;
				SDKROOT = iphoneos;
{test_target_line}			}};
			name = Debug;
		}};
		900000000000000000000001 = {{
			isa = PBXProject;
			buildConfigurationList = 200000000000000000000001;
			targets = (
				100000000000000000000001,
				100000000000000000000002,
				100000000000000000000003,
			);
		}};
	}};
	rootObject = 900000000000000000000001;
}}
"#
        );
        fs::write(xp.join("project.pbxproj"), pbx).unwrap();
        xp
    }

    #[test]
    fn extracts_ui_test_host_app_product_name_and_bundle_id_from_pbxproj() {
        let td = tempfile::tempdir().unwrap();
        let _xp = write_sample_ui_test_xcodeproj(td.path(), true);
        let container = vec!["-project".to_string(), "Scamp.xcodeproj".to_string()];

        // Selecting the UI-testing target extracts `Scamp` (PRODUCT_NAME of `ScampApp`).
        let specs = resolve_selected_ui_test_host_apps(
            td.path(),
            &container,
            "ScampApp",
            ApplePlatform::IosSimulator,
            &["ScampIntentTests".to_string()],
            None,
            false,
        );
        assert_eq!(
            specs,
            vec![UiTestHostAppSpec {
                ui_test_target: "ScampIntentTests".to_string(),
                host_target_name: "ScampApp".to_string(),
                host_product_name: "Scamp".to_string(),
                bundle_id_hint: Some("app.scamp.ios".to_string()),
            }]
        );

        // Selecting ONLY the unit-test target does NOT activate the UI-test host pre-install path.
        let unit_only = resolve_selected_ui_test_host_apps(
            td.path(),
            &container,
            "ScampApp",
            ApplePlatform::IosSimulator,
            &["ScampTests".to_string()],
            None,
            false,
        );
        assert!(unit_only.is_empty());

        // Selection still records the `bundle.ui-testing` target even when `TEST_TARGET_NAME` is absent,
        // and auto-stock triggers on either selected UI-test targets or a `bundle.ui-testing` fallback reason.
        let note_selected = should_auto_stock_simulator_for_ui_tests(
            false,
            &["ScampIntentTests".to_string()],
            None,
        );
        assert!(note_selected
            .as_deref()
            .is_some_and(|n| n.contains("ScampIntentTests") && n.contains("stock mode")));
        assert!(should_auto_stock_simulator_for_ui_tests(
            true,
            &["ScampIntentTests".to_string()],
            Some("bundle.ui-testing target unsupported"),
        )
        .is_none());
        let note_fallback = should_auto_stock_simulator_for_ui_tests(
            false,
            &[],
            Some(
                "target ScampIntentTests has product type com.apple.product-type.bundle.ui-testing",
            ),
        );
        assert!(note_fallback
            .as_deref()
            .is_some_and(|n| n.contains("bundle.ui-testing") && n.contains("stock mode")));
        assert!(should_auto_stock_simulator_for_ui_tests(false, &[], None).is_none());

        // macOS platform never activates the iOS Simulator host pre-install path.
        let mac_specs = resolve_selected_ui_test_host_apps(
            td.path(),
            &container,
            "ScampApp",
            ApplePlatform::MacOs,
            &["ScampIntentTests".to_string()],
            None,
            false,
        );
        assert!(mac_specs.is_empty());
    }

    #[test]
    fn skips_ui_test_host_install_when_test_target_name_is_absent() {
        let td = tempfile::tempdir().unwrap();
        let _xp = write_sample_ui_test_xcodeproj(td.path(), false);
        let container = vec!["-project".to_string(), "Scamp.xcodeproj".to_string()];

        let specs = resolve_selected_ui_test_host_apps(
            td.path(),
            &container,
            "ScampApp",
            ApplePlatform::IosSimulator,
            &["ScampIntentTests".to_string()],
            None,
            false,
        );
        assert!(specs.is_empty());
    }

    #[test]
    fn locates_built_simulator_host_app_via_xctestrun_and_confined_fallback() {
        let td = tempfile::tempdir().unwrap();
        let dd = td.path().join("dd");
        let products = dd.join("Build/Products");
        let staging_app = products.join("Staging-iphonesimulator/Scamp.app");
        fs::create_dir_all(&staging_app).unwrap();
        let canon_staging = fs::canonicalize(&staging_app).unwrap();
        assert_eq!(
            locate_built_simulator_host_app(&dd, "Scamp"),
            Some(canon_staging.clone())
        );

        // Traversal names are rejected before filesystem lookup.
        assert_eq!(locate_built_simulator_host_app(&dd, "../Scamp"), None);

        // FormatVersion 1 `.xctestrun` with `__TESTROOT__` wins over fallback scanning.
        let custom_app = products.join("Custom-iphonesimulator/Scamp.app");
        fs::create_dir_all(&custom_app).unwrap();
        let canon_custom = fs::canonicalize(&custom_app).unwrap();
        fs::write(
            products.join("Scamp_iphonesimulator-arm64.xctestrun"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>ScampIntentTests</key>
  <dict>
    <key>UITargetAppPath</key>
    <string>__TESTROOT__/Custom-iphonesimulator/Scamp.app</string>
  </dict>
</dict></plist>
"#,
        )
        .unwrap();
        let spec = UiTestHostAppSpec {
            ui_test_target: "ScampIntentTests".to_string(),
            host_target_name: "ScampApp".to_string(),
            host_product_name: "Scamp".to_string(),
            bundle_id_hint: Some("app.scamp.ios".to_string()),
        };
        assert_eq!(
            resolve_built_ui_test_host_app(&dd, &spec),
            Some(canon_custom)
        );

        // `.xctestrun` pointing outside `Build/Products` is rejected (confine check),
        // falling back to the confined simulator product.
        let outside_app = td.path().join("Outside.app");
        fs::create_dir_all(&outside_app).unwrap();
        fs::write(
            products.join("Scamp_iphonesimulator-arm64.xctestrun"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>TestConfigurations</key>
  <array><dict>
    <key>TestTargets</key>
    <array><dict>
      <key>BlueprintName</key><string>ScampIntentTests</string>
      <key>UITargetAppPath</key><string>{}</string>
    </dict></array>
  </dict></dict></array>
</dict></plist>
"#,
                outside_app.display()
            ),
        )
        .unwrap();
        assert_eq!(locate_host_app_from_xctestrun(&dd, &spec), None);
        assert!(resolve_built_ui_test_host_app(&dd, &spec)
            .unwrap()
            .starts_with(fs::canonicalize(&products).unwrap()));
    }

    #[test]
    fn untrusted_test_env_scrubs_secrets_and_spm_policy_refuses_host_eval() {
        let env = build_untrusted_test_env_from(
            vec![
                ("HOME".into(), "/Users/tester".into()),
                ("ASC_PRIVATE_KEY".into(), "secret-asc".into()),
                ("GH_TOKEN".into(), "dummy-gh-token-for-scrub-test".into()),
                ("XCLOOM_TOKEN".into(), "xcl_secret".into()),
                ("SWIFTPM_ENABLE_PLUGINS".into(), "1".into()),
                ("AWS_SECRET_ACCESS_KEY".into(), "aws".into()),
            ],
            Some(Path::new("/Applications/Xcode.app/Contents/Developer")),
        );
        assert_eq!(env.get("HOME").map(String::as_str), Some("/Users/tester"));
        assert_eq!(
            env.get("DEVELOPER_DIR").map(String::as_str),
            Some("/Applications/Xcode.app/Contents/Developer")
        );
        assert!(env.contains_key("PATH"));
        assert!(!env.contains_key("ASC_PRIVATE_KEY"));
        assert!(!env.contains_key("GH_TOKEN"));
        assert!(!env.contains_key("XCLOOM_TOKEN"));
        assert!(!env.contains_key("SWIFTPM_ENABLE_PLUGINS"));
        assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));

        let td = tempfile::tempdir().unwrap();
        fs::write(
            td.path().join("Package.swift"),
            "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Demo\")\n",
        )
        .unwrap();
        let err = enforce_untrusted_swiftpm_test_policy(td.path(), None, false).unwrap_err();
        assert!(
            format!("{err:#}").contains("--untrusted-pr"),
            "unexpected error: {err:#}"
        );

        let audit = build_xcodebuild_test_audit_args(
            &["-project".into(), "Demo.xcodeproj".into()],
            "Demo",
            Path::new("/tmp/untrusted-dd"),
            Some("generic/platform=iOS Simulator"),
            &["CODE_SIGNING_ALLOWED=NO"],
        );
        assert_eq!(audit[0], "test");
        assert!(audit
            .windows(2)
            .any(|w| w == ["-derivedDataPath", "/tmp/untrusted-dd"]));
        assert!(audit
            .windows(2)
            .any(|w| w == ["-destination", "generic/platform=iOS Simulator"]));
        assert!(audit.contains(&"-disableAutomaticPackageResolution".to_string()));
        assert!(audit.contains(&"-onlyUsePackageVersionsFromResolvedFile".to_string()));
        assert!(audit.contains(&"-skipPackageUpdates".to_string()));
        assert!(audit.contains(&"ENABLE_USER_SCRIPT_SANDBOXING=YES".to_string()));
        assert!(!audit.contains(&"-skipPackagePluginValidation".to_string()));
        assert!(!audit.contains(&"-skipMacroValidation".to_string()));
    }

    #[test]
    fn host_app_preinstall_always_installs_fresh_build_and_errors_when_missing() {
        let td = tempfile::tempdir().unwrap();
        let dd = td.path().join("dd");
        let app_dir = dd.join("Build/Products/Debug-iphonesimulator/Scamp.app");
        fs::create_dir_all(&app_dir).unwrap();
        let canon_app = fs::canonicalize(&app_dir).unwrap();

        let specs = vec![UiTestHostAppSpec {
            ui_test_target: "ScampIntentTests".to_string(),
            host_target_name: "ScampApp".to_string(),
            host_product_name: "Scamp".to_string(),
            bundle_id_hint: None,
        }];

        // Always installs freshly built host app (never skips on reused simulators).
        let mut installed = Vec::new();
        let res = ensure_ui_test_host_apps_installed_with(
            "SIM-REUSED",
            &dd,
            &specs,
            true,
            |udid, path| {
                installed.push((udid.to_string(), path.to_path_buf()));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            installed,
            vec![("SIM-REUSED".to_string(), canon_app.clone())]
        );
        assert_eq!(res, vec![canon_app]);

        // Missing host `.app` fails explicitly instead of silently continuing.
        let empty_dd = td.path().join("empty-dd");
        fs::create_dir_all(empty_dd.join("Build/Products")).unwrap();
        let missing_err = ensure_ui_test_host_apps_installed_with(
            "SIM-CLEAN",
            &empty_dd,
            &specs,
            true,
            |_udid, _path| Ok(()),
        )
        .unwrap_err();
        let msg = format!("{missing_err:#}");
        assert!(
            msg.contains("Scamp.app") && msg.contains("ScampIntentTests"),
            "expected clear missing-host-app error naming target and bundle, got: {msg}"
        );
    }
}
