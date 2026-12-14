//! Direct test engine preflight eligibility (`preflight_direct_macos_test_eligibility*`),
//! test filter classification, and test-bundle delegation graph planning.

use super::super::cocoapods::check_cocoapods_resources_scripts_for_uncompiled;
use super::super::hybrid_delegate::plan_hybrid_delegation;
use super::super::hybrid_delegate::DelegationPlan;
use super::super::toolchain::{macos_direct_target_arch, target_supports_platform};
use super::app::{
    detect_preflight_project_kind, load_preflight_pbx_project, map_spm_product_check_outcome,
    preflight_standalone_spm_eligibility, LoadedPreflightProject, PreflightPbxLoadSpec,
    StandaloneSpmPreflightInput, StandaloneSpmPreflightMode,
};
use super::validation::{
    check_target_xcframeworks_for_preflight, detect_unknown_scheme_error,
    filter_direct_plan_unsupported_inputs, format_unsupported_preflight_reason,
    missing_resource_tool,
};
use super::{DirectAutoPreflight, DirectInvalidInputKind};
use crate::pbxproj_build::{LinuxProjectKind, PbxProject, ResolvedPbxTarget};
use crate::product_spec::live::{check_active_xcode, ActiveXcodeSpecs};
use crate::spm_graph::{verify_pbx_spm_products_for_platform, PbxSpmVerifyOptions};
use crate::unsupported::UnsupportedInput;
use crate::xcodegen::xcodegen_scheme_unsupported_inputs;
use crate::xcscheme::{scheme_file_unsupported_inputs_for_platform, SchemeUse};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};

/// Fast, subprocess-free preflight checking whether `--engine auto` can run `xcloom test` on
/// macOS through the native direct test engine (`build_macos_direct_tests`).
pub fn preflight_direct_macos_test_eligibility(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    platform: ApplePlatform,
    cloned_source_packages_dirs: &[PathBuf],
    allow_run_scripts: bool,
    project_path: Option<&Path>,
) -> DirectAutoPreflight {
    preflight_direct_macos_test_eligibility_with_filters(
        repo_real,
        vcfg,
        scheme,
        platform,
        cloned_source_packages_dirs,
        allow_run_scripts,
        project_path,
        &[],
    )
}

/// Classification of a single test filter token for Direct Engine target validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectTestFilterSpec {
    pub raw: String,
    /// `true` when supplied via Apple's `--only-testing` flag (leading segment MUST name a test
    /// target, except Swift Testing IDs). `false` when supplied via `--filter` (which also accepts
    /// bare `ClassName` / `ClassName/testMethod` without a target prefix unless it names a known
    /// non-Direct test target or has `>= 3` segments).
    pub strict_target_prefix: bool,
}

impl DirectTestFilterSpec {
    pub fn only_testing(raw: impl Into<String>) -> Self {
        Self {
            raw: raw.into(),
            strict_target_prefix: true,
        }
    }

    pub fn filter(raw: impl Into<String>) -> Self {
        Self {
            raw: raw.into(),
            strict_target_prefix: false,
        }
    }
}

/// Returns `true` when `id` syntactically looks like a Swift Testing (`@Test`) identifier rather
/// than an `XCTestCase` target/class/method filter (e.g. `RateSuite/rateLimit()`,
/// `Outer/Inner/test()`, parameterized `run(value:)`, display names with whitespace/quotes, or
/// 3+-segment identifiers whose leaf does not start with `test`).
pub fn looks_like_swift_testing_id(id: &str) -> bool {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return false;
    }
    let leaf = trimmed
        .split('/')
        .map(str::trim)
        .rfind(|s| !s.is_empty())
        .unwrap_or(trimmed);
    if leaf.ends_with("()")
        || leaf.contains('(')
        || leaf.contains(')')
        || trimmed.contains(char::is_whitespace)
        || trimmed.contains('"')
    {
        return true;
    }
    let seg_count = trimmed
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .count();
    seg_count >= 3 && !leaf.starts_with("test")
}

/// Extract the first non-empty `/`-delimited segment of a test filter specifier.
pub fn filter_first_path_segment(raw: &str) -> Option<&str> {
    raw.trim().split('/').map(str::trim).find(|s| !s.is_empty())
}

/// Check whether `raw`'s leading target component matches any alias in `(name, product_name,
/// module_name)`. Checks the full first `/`-segment BEFORE falling back to the prefix before `.`
/// so dotted target names like `App.Tests` match cleanly alongside legacy `CoreTests.MathTests/test`.
pub fn filter_matches_target_aliases(raw: &str, aliases: (&str, &str, &str)) -> bool {
    let Some(first_slash) = filter_first_path_segment(raw) else {
        return false;
    };
    let matches_seg = |seg: &str| {
        (!aliases.0.is_empty() && seg == aliases.0)
            || (!aliases.1.is_empty() && seg == aliases.1)
            || (!aliases.2.is_empty() && seg == aliases.2)
    };
    if matches_seg(first_slash) {
        return true;
    }
    if let Some((before_dot, _)) = first_slash.split_once('.') {
        let dot_trim = before_dot.trim();
        if !dot_trim.is_empty() && matches_seg(dot_trim) {
            return true;
        }
    }
    false
}

/// Canonical display name for an unmatched filter's leading target component.
pub fn filter_unmatched_target_label(raw: &str) -> Option<&str> {
    let first_slash = filter_first_path_segment(raw)?;
    if raw.contains('/')
        && let Some((before_dot, _)) = first_slash.split_once('.')
    {
        let dot_trim = before_dot.trim();
        if !dot_trim.is_empty() {
            return Some(dot_trim);
        }
    }
    Some(first_slash)
}

pub(in crate::direct_macos) fn collect_known_non_direct_test_target_aliases(
    proj: &PbxProject,
    selected_unit_tests: &[&ResolvedPbxTarget],
    all_ui_tests: &[&ResolvedPbxTarget],
    testable_names: &[String],
) -> Vec<(String, String, String)> {
    let mut out: Vec<(String, String, String)> = Vec::new();
    let is_selected_or_ui = |name: &str| {
        selected_unit_tests
            .iter()
            .any(|t| t.name == name || t.product_name == name || t.module_name == name)
            || all_ui_tests
                .iter()
                .any(|t| t.name == name || t.product_name == name || t.module_name == name)
    };
    // 1. Excluded PBX unit-test targets (e.g. not in scheme or different platform).
    for t in &proj.targets {
        if t.product_type == "com.apple.product-type.bundle.unit-test"
            && !selected_unit_tests.iter().any(|s| s.id == t.id)
        {
            out.push((
                t.name.clone(),
                t.product_name.clone(),
                t.module_name.clone(),
            ));
        }
    }
    // 2. Local SwiftPM package `testTarget`s (cannot be built by PBX Direct test runner).
    //    Collect package dirs from BOTH `proj.local_spm_packages` (pbxproj XCLocalSwiftPackageReference)
    //    AND `target.swift_package_products[*].package_dir` (XcodeGen local packages).
    let mut local_pkg_dirs: BTreeSet<&Path> = proj
        .local_spm_packages
        .iter()
        .map(PathBuf::as_path)
        .collect();
    for t in &proj.targets {
        for dep in &t.swift_package_products {
            if let Some(pkg_dir) = dep.package_dir.as_deref() {
                local_pkg_dirs.insert(pkg_dir);
            }
        }
    }
    for pkg_dir in local_pkg_dirs {
        for name in crate::pbxproj_build::discover_local_spm_test_target_names(pkg_dir) {
            if !is_selected_or_ui(&name) {
                let c99 = crate::pbxproj_build::c99_ext_identifier(&name);
                out.push((name.clone(), name, c99));
            }
        }
    }
    // 3. Scheme testables not matching any PBX unit/UI test target (e.g. remote SPM test targets).
    for tn in testable_names {
        let trimmed = tn.trim();
        if !trimmed.is_empty() && !is_selected_or_ui(trimmed) {
            let c99 = crate::pbxproj_build::c99_ext_identifier(trimmed);
            out.push((trimmed.to_string(), trimmed.to_string(), c99));
        }
    }
    out
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(in crate::direct_macos) struct DirectPbxFilterResolution {
    pub(in crate::direct_macos) requested_ui_tests: Vec<String>,
    pub(in crate::direct_macos) unmatched_targets: Vec<String>,
}

/// Unified filter classification shared by `--engine auto` preflight AND explicit `--engine direct`
/// build validation:
/// - Resolves `name`, `product_name`, and `module_name` aliases symmetrically (checking full first
///   `/`-segment before `.` splitting).
/// - Exempts Swift Testing IDs (`looks_like_swift_testing_id` or membership in
///   `known_swift_testing_ids`, regardless of 1, 2, or 3+ segments) from unmatched-target errors.
/// - Distinguishes strict `--only-testing` (leading segment is a target name) from permissive
///   `--filter` (bare 1- or 2-segment class/method filters pass through unless they match a known
///   non-Direct test target, while 3+-segment filters with unknown target fail closed).
/// - Never misattributes an unmatched `--only-testing` target on a mixed Unit+UI scheme to
///   `bundle.ui-testing`.
pub(in crate::direct_macos) fn classify_pbx_direct_test_filters(
    proj: &PbxProject,
    selected_unit_tests: &[&ResolvedPbxTarget],
    scheme_ui_tests: &[&ResolvedPbxTarget],
    testable_names: &[String],
    platform: ApplePlatform,
    filter_specs: &[DirectTestFilterSpec],
    known_swift_testing_ids: &BTreeSet<String>,
) -> DirectPbxFilterResolution {
    let all_ui_tests: Vec<&ResolvedPbxTarget> = proj
        .targets
        .iter()
        .filter(|t| t.is_ui_test() && target_supports_platform(t, platform))
        .collect();
    if filter_specs.is_empty() {
        return DirectPbxFilterResolution {
            requested_ui_tests: scheme_ui_tests.iter().map(|t| t.name.clone()).collect(),
            unmatched_targets: Vec::new(),
        };
    }
    let known_non_direct = collect_known_non_direct_test_target_aliases(
        proj,
        selected_unit_tests,
        &all_ui_tests,
        testable_names,
    );
    let mut requested_ui_tests: Vec<String> = Vec::new();
    let mut unmatched_targets: Vec<String> = Vec::new();
    let mut has_unscoped_filter = false;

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
        // 1. Explicit UI-testing target match (all 3 aliases: name, product_name, module_name).
        if let Some(ui_t) = all_ui_tests.iter().find(|t| {
            filter_matches_target_aliases(
                trimmed,
                (
                    t.name.as_str(),
                    t.product_name.as_str(),
                    t.module_name.as_str(),
                ),
            )
        }) {
            if !requested_ui_tests.contains(&ui_t.name) {
                requested_ui_tests.push(ui_t.name.clone());
            }
            continue;
        }
        // 2. Selected Direct unit-test target match (all 3 aliases).
        if selected_unit_tests.iter().any(|t| {
            filter_matches_target_aliases(
                trimmed,
                (
                    t.name.as_str(),
                    t.product_name.as_str(),
                    t.module_name.as_str(),
                ),
            )
        }) {
            continue;
        }
        // 3. Known non-Direct test target (excluded PBX unit test, local SPM testTarget, or
        //    non-Direct scheme testable) — rejected even via permissive `--filter`!
        if let Some((non_direct_name, _, _)) = known_non_direct.iter().find(|(n, p, m)| {
            filter_matches_target_aliases(trimmed, (n.as_str(), p.as_str(), m.as_str()))
        }) {
            if !unmatched_targets.contains(non_direct_name) {
                unmatched_targets.push(non_direct_name.clone());
            }
            continue;
        }
        // 4. Swift Testing IDs (1-, 2-, or 3+-segment like `RateSuite/rateLimit()`,
        //    `Outer/Inner/test()`, display names, or recorded `known_swift_testing_ids`) are
        //    exempt from target-name rejection!
        if looks_like_swift_testing_id(trimmed) || known_swift_testing_ids.contains(trimmed) {
            has_unscoped_filter = true;
            continue;
        }
        // 5. Strict `--only-testing` OR 3+-segment `Target/Class/method` requires a valid target;
        //    NEVER treat an unmatched target as `has_unscoped_filter` (avoids misattributing
        //    `--only-testing MissingTarget` to `bundle.ui-testing` on mixed Unit+UI schemes!).
        if spec.strict_target_prefix || segs.len() >= 3 {
            if let Some(label) = filter_unmatched_target_label(trimmed)
                && !unmatched_targets.iter().any(|u| u == label)
            {
                unmatched_targets.push(label.to_string());
            }
            continue;
        }
        // 6. Permissive 1- or 2-segment `--filter` (`AuthTests`, `AuthTests/testLogin`): allow
        //    passing through as an unscoped class/method filter.
        has_unscoped_filter = true;
    }

    if requested_ui_tests.is_empty() && unmatched_targets.is_empty() && has_unscoped_filter {
        requested_ui_tests = scheme_ui_tests.iter().map(|t| t.name.clone()).collect();
    }
    DirectPbxFilterResolution {
        requested_ui_tests,
        unmatched_targets,
    }
}

/// Filter-aware variant of [`preflight_direct_macos_test_eligibility`]: detects
/// `com.apple.product-type.bundle.ui-testing` targets (such as XCUITest and iOS 27
/// `AppIntentsTesting` targets) in the scheme or requested filters so `--engine auto` delegates
/// them to `xcodebuild` instead of skipping or failing them under the unit-test direct runner.
#[allow(clippy::too_many_arguments)]
pub fn preflight_direct_macos_test_eligibility_with_filters(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    platform: ApplePlatform,
    cloned_source_packages_dirs: &[PathBuf],
    allow_run_scripts: bool,
    project_path: Option<&Path>,
    filters: &[String],
) -> DirectAutoPreflight {
    let specs: Vec<DirectTestFilterSpec> = filters
        .iter()
        .map(|f| DirectTestFilterSpec::only_testing(f.clone()))
        .collect();
    preflight_direct_macos_test_eligibility_with_specs(
        repo_real,
        vcfg,
        scheme,
        platform,
        cloned_source_packages_dirs,
        allow_run_scripts,
        project_path,
        &specs,
        &BTreeSet::new(),
        None,
        None,
    )
}

/// Spec-aware preflight distinguishing strict `--only-testing` from permissive `--filter` and
/// honoring known Swift Testing IDs consistently across Pass 1 and `--retry-flakes` passes.
/// `developer_dir` and `cache_dir` are the ones the test build gets
/// (`MacosDirectTestBuildOptions`), so both compare the same Xcode's compiler specifications.
#[allow(clippy::too_many_arguments)]
pub fn preflight_direct_macos_test_eligibility_with_specs(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    platform: ApplePlatform,
    cloned_source_packages_dirs: &[PathBuf],
    allow_run_scripts: bool,
    project_path: Option<&Path>,
    filter_specs: &[DirectTestFilterSpec],
    known_swift_testing_ids: &BTreeSet<String>,
    developer_dir: Option<&Path>,
    cache_dir: Option<&Path>,
) -> DirectAutoPreflight {
    if !matches!(platform, ApplePlatform::IosSimulator | ApplePlatform::MacOs) {
        return DirectAutoPreflight::Fallback {
            reason: format!(
                "direct test engine supports ios-simulator and macos (requested '{}')",
                platform.as_str()
            ),
        };
    }
    let (resolved_kind, resolved_path) = match detect_preflight_project_kind(
        repo_real,
        vcfg,
        project_path,
        "no supported direct-engine test project detected",
    ) {
        Ok(pair) => pair,
        Err(early) => return early,
    };

    if resolved_kind == LinuxProjectKind::SwiftPackage {
        return preflight_standalone_spm_eligibility(StandaloneSpmPreflightInput {
            repo_real,
            resolved_path: &resolved_path,
            vcfg,
            scheme,
            platform,
            untrusted_pr: !allow_run_scripts,
            cloned_source_packages_dirs,
            mode: StandaloneSpmPreflightMode::Test {
                filter_specs,
                known_swift_testing_ids,
            },
        });
    }

    let LoadedPreflightProject {
        proj,
        target_hint,
        testable_names,
        scheme_file,
        scheme_root,
    } = match load_preflight_pbx_project(
        &PreflightPbxLoadSpec {
            resolved_kind,
            resolved_path: &resolved_path,
            repo_real,
            vcfg,
            scheme,
            configuration: "Debug",
            platform,
            untrusted_pr: !allow_run_scripts,
            for_tests: true,
        },
        None,
        None,
    ) {
        Ok(loaded) => loaded,
        Err(early) => return early,
    };

    if let Some(reason) = detect_unknown_scheme_error(resolved_kind, &resolved_path, &proj, scheme)
    {
        return DirectAutoPreflight::InvalidInput {
            kind: DirectInvalidInputKind::UnknownScheme,
            reason,
        };
    }
    let mut scheme_issues = scheme_file_unsupported_inputs_for_platform(
        scheme_file.as_deref(),
        scheme_root.as_deref(),
        SchemeUse::Test,
        Some(platform),
    );
    if scheme_issues.is_empty() {
        let exec_meta = crate::xctestplan::resolve_scheme_test_execution_for_project(
            scheme_file.as_deref(),
            scheme_root.as_deref(),
            &proj,
            "",
            None,
        );
        scheme_issues.extend(exec_meta.unsupported_issues);
    }
    if !scheme_issues.is_empty() {
        return DirectAutoPreflight::Fallback {
            reason: format_unsupported_preflight_reason(
                "unsupported direct-engine test input",
                &scheme_issues,
                false,
            ),
        };
    }

    let selected: Vec<&ResolvedPbxTarget> = proj
        .select_unit_test_targets(target_hint.as_deref(), &testable_names)
        .into_iter()
        .filter(|t| target_supports_platform(t, platform))
        .collect();
    let scheme_ui_tests: Vec<&ResolvedPbxTarget> = proj
        .select_ui_test_targets(target_hint.as_deref(), &testable_names)
        .into_iter()
        .filter(|t| target_supports_platform(t, platform))
        .collect();
    let resolution = classify_pbx_direct_test_filters(
        &proj,
        &selected,
        &scheme_ui_tests,
        &testable_names,
        platform,
        filter_specs,
        known_swift_testing_ids,
    );
    if !resolution.requested_ui_tests.is_empty() {
        return DirectAutoPreflight::Fallback {
            reason: format!(
                "test selection includes com.apple.product-type.bundle.ui-testing target(s) [{}], which require xcodebuild",
                resolution.requested_ui_tests.join(", ")
            ),
        };
    }
    if selected.is_empty() {
        return DirectAutoPreflight::Fallback {
            reason: "no com.apple.product-type.bundle.unit-test target found for platform"
                .to_string(),
        };
    }
    if !resolution.unmatched_targets.is_empty() {
        let avail: Vec<&str> = selected.iter().map(|t| t.name.as_str()).collect();
        return DirectAutoPreflight::Fallback {
            reason: format!(
                "requested --only-testing target(s) [{}] not found in direct unit-test targets [{}]; falling back to xcodebuild",
                resolution.unmatched_targets.join(", "),
                avail.join(", ")
            ),
        };
    }

    let mut all_targets: Vec<&ResolvedPbxTarget> = Vec::new();
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    for tt in &selected {
        if let Ok(order) = proj.topological_build_order(&tt.id) {
            for t in order {
                if (t.id == tt.id || target_supports_platform(t, platform))
                    && seen_ids.insert(t.id.as_str())
                {
                    all_targets.push(t);
                }
            }
        }
        if let Some(host_app) = proj.resolve_host_app_target_for_test(tt) {
            if !target_supports_platform(host_app, platform) {
                return DirectAutoPreflight::Fallback {
                    reason: format!(
                        "test target '{}' references host app '{}' which does not support platform '{}'",
                        tt.name,
                        host_app.name,
                        platform.as_str()
                    ),
                };
            }
            if let Ok(order) = proj.topological_build_order(&host_app.id) {
                for t in order {
                    if (t.id == host_app.id || target_supports_platform(t, platform))
                        && seen_ids.insert(t.id.as_str())
                    {
                        all_targets.push(t);
                    }
                }
            }
        }
    }

    if !allow_run_scripts {
        for t in &all_targets {
            if !t.shell_script_phases.is_empty() {
                return DirectAutoPreflight::Fallback {
                    reason: format!(
                        "target '{}' contains shell script build phase '{}' disallowed when allow_run_scripts is false",
                        t.name, t.shell_script_phases[0].name
                    ),
                };
            }
            if t.is_aggregate() {
                return DirectAutoPreflight::Fallback {
                    reason: format!(
                        "target '{}' is an aggregate target disallowed when allow_run_scripts is false",
                        t.name
                    ),
                };
            }
        }
    }

    let specs = check_active_xcode(developer_dir, cache_dir);
    let mut test_remaining: Vec<UnsupportedInput> = Vec::new();
    if resolved_kind == LinuxProjectKind::XcodeGen {
        test_remaining.extend(xcodegen_scheme_unsupported_inputs(
            &resolved_path,
            &proj.source_root,
            scheme,
            &all_targets,
            SchemeUse::Test,
        ));
    }
    let mut delegated_ids: BTreeSet<String> = BTreeSet::new();
    let eligibility_ctx = super::super::eligibility::EligibilityContext {
        untrusted_source_build: !allow_run_scripts || xcloom_core::config::is_untrusted_pr_env(),
        developer_dir,
    };
    for tt in &selected {
        let plan = plan_test_bundle_graph(
            &proj,
            tt,
            platform,
            allow_run_scripts,
            allow_run_scripts && resolved_kind != LinuxProjectKind::XcodeGen,
            &specs,
            eligibility_ctx,
        );
        test_remaining.extend(plan.remaining);
        delegated_ids.extend(plan.delegated_ids);
    }
    if !test_remaining.is_empty() {
        return DirectAutoPreflight::Fallback {
            reason: format_unsupported_preflight_reason(
                "unsupported direct-engine test build rule",
                &test_remaining,
                false,
            ),
        };
    }

    if let Some(reason) =
        check_cocoapods_resources_scripts_for_uncompiled(&proj, &all_targets, "Debug", None)
    {
        return DirectAutoPreflight::Fallback { reason };
    }

    if let Some(reason) = missing_resource_tool(&all_targets, developer_dir) {
        return DirectAutoPreflight::Fallback {
            reason: reason.replacen("project contains", "test target graph contains", 1),
        };
    }

    let mut test_extra_settings = BTreeMap::new();
    if allow_run_scripts && let Some(cfg) = vcfg {
        for (k, v) in &cfg.build_settings {
            test_extra_settings.insert(k.clone(), v.clone());
        }
        for (k, v) in &cfg.build_only_settings {
            test_extra_settings.insert(k.clone(), v.clone());
        }
    }
    let target_arch = macos_direct_target_arch(platform, &test_extra_settings);
    if let Some(reason) = check_target_xcframeworks_for_preflight(
        &all_targets,
        &delegated_ids,
        platform,
        &target_arch,
        allow_run_scripts,
        false,
    ) {
        return DirectAutoPreflight::Fallback { reason };
    }

    map_spm_product_check_outcome(
        verify_pbx_spm_products_for_platform(
            &proj,
            &all_targets,
            cloned_source_packages_dirs,
            allow_run_scripts,
            PbxSpmVerifyOptions {
                platform: Some(platform),
                target_arch: Some(&target_arch),
                swift_version_hint: None,
                cache_dir,
                developer_dir,
                allow_deferred_local_packages: false,
            },
        ),
        resolved_kind,
    )
}

/// The targets of a build the engine assembles itself, which delegation never hands to
/// xcodebuild and whose Copy Files items it places: the root (an app, or a test bundle) and,
/// for a test bundle, every application in its graph (`build_macos_direct_tests` builds each
/// through `build_macos_direct`: the `TEST_HOST` and any other app the tests depend on).
pub(in crate::direct_macos) fn assembled_targets<'a>(
    root: &'a ResolvedPbxTarget,
    order: &[&'a ResolvedPbxTarget],
) -> Vec<&'a ResolvedPbxTarget> {
    let mut out = vec![root];
    if root.is_unit_test() {
        out.extend(
            order.iter().copied().filter(|t| {
                t.id != root.id && t.product_type == "com.apple.product-type.application"
            }),
        );
    }
    out
}

/// The unsupported inputs of one test bundle's build graph (the bundle and its dependencies, its
/// `TEST_HOST` app and the app's dependencies) after Layer 2 delegation, the same plan an app
/// build makes: dependency targets with issues go to `xcodebuild -target` when every issue is on
/// such a target; the bundle and its host app (which the engine assembles) never do. The test
/// preflight and `build_macos_direct_tests` both use it.
pub(in crate::direct_macos) fn plan_test_bundle_graph(
    proj: &PbxProject,
    test_target: &ResolvedPbxTarget,
    platform: ApplePlatform,
    allow_run_scripts: bool,
    allow_delegation: bool,
    specs: &ActiveXcodeSpecs,
    ctx: super::super::eligibility::EligibilityContext<'_>,
) -> DelegationPlan {
    let host_app = proj.resolve_host_app_target_for_test(test_target);
    let mut order: Vec<&ResolvedPbxTarget> = Vec::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for root in std::iter::once(test_target).chain(host_app) {
        if let Ok(graph) = proj.topological_build_order(&root.id) {
            for t in graph {
                if (t.id == root.id || target_supports_platform(t, platform))
                    && seen.insert(t.id.as_str())
                {
                    order.push(t);
                }
            }
        }
    }
    let issues: Vec<UnsupportedInput> = filter_direct_plan_unsupported_inputs(
        proj,
        test_target,
        &order,
        allow_run_scripts,
        platform,
        specs,
        ctx,
    )
    .into_iter()
    .filter(|u| u.category != "main-target")
    .collect();
    let assembled = assembled_targets(test_target, &order);
    plan_hybrid_delegation(&assembled, &order, issues, allow_delegation)
}
