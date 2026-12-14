//! App build preflight eligibility checks (`preflight_direct_macos_eligibility*`) and
//! shared preflight PBX project loading.

use super::super::appintents::{
    developer_dir_has_appintents_processor, target_sources_use_appintents,
    target_sources_use_appintents_cached,
};
use super::super::cocoapods::{
    check_cocoapods_preflight_readiness, check_cocoapods_resources_scripts_for_uncompiled,
};
use super::super::hybrid_delegate::plan_hybrid_delegation;
use super::super::toolchain::{
    macos_direct_target_arch, probe_macos_direct_toolchain_with_cache, target_supports_platform,
};
use super::super::watch::{collect_watchos_companion_targets, extend_plan_targets_with_watch};
use super::pbx_cache::{
    explain_confine_root_error, resolve_trusted_project_confine_root,
    standalone_spm_effective_source_packages_dirs,
};
use super::validation::{
    archive_or_build_mode_reason, check_target_xcframeworks_for_preflight,
    detect_unknown_configuration_error, detect_unknown_scheme_error,
    filter_direct_plan_unsupported_inputs, format_unsupported_preflight_reason,
    missing_resource_tool, resolve_preflight_project_candidate,
};
use super::{DirectAutoPreflight, DirectInvalidInputKind, DirectTestFilterSpec};
use crate::pbxproj_build::{detect_project_kind, LinuxProjectKind, PbxProject, ResolvedPbxTarget};
use crate::product_spec::live::check_active_xcode;
use crate::spm_graph::{
    verify_pbx_spm_products_for_platform, PbxSpmVerifyOptions, SpmProductCheckOutcome,
    StatHashCache,
};
use crate::xcodegen::xcodegen_scheme_unsupported_inputs;
use crate::xcscheme::{
    scheme_file_has_build_pre_shell_actions, scheme_file_unsupported_inputs_for_build, SchemeUse,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};

pub(super) struct PreflightPbxLoadSpec<'a> {
    pub(super) resolved_kind: LinuxProjectKind,
    pub(super) resolved_path: &'a Path,
    pub(super) repo_real: &'a Path,
    pub(super) vcfg: Option<&'a XCLoomRepoConfig>,
    pub(super) scheme: &'a str,
    pub(super) configuration: &'a str,
    pub(super) platform: ApplePlatform,
    pub(super) untrusted_pr: bool,
    pub(super) for_tests: bool,
}

pub(super) struct LoadedPreflightProject {
    pub(super) proj: PbxProject,
    pub(super) target_hint: Option<String>,
    pub(super) testable_names: Vec<String>,
    pub(super) scheme_file: Option<PathBuf>,
    pub(super) scheme_root: Option<PathBuf>,
}

pub(super) fn load_preflight_pbx_project(
    spec: &PreflightPbxLoadSpec<'_>,
    cached_parse_params: Option<(String, BTreeMap<String, String>, &Path)>,
    loaded_stat_cache: Option<&StatHashCache>,
) -> std::result::Result<LoadedPreflightProject, DirectAutoPreflight> {
    let label = if spec.for_tests {
        "direct test preflight"
    } else {
        "direct preflight"
    };
    let kind_label = match spec.resolved_kind {
        LinuxProjectKind::XcWorkspace => ".xcworkspace",
        LinuxProjectKind::XcodeProj => ".xcodeproj",
        LinuxProjectKind::XcodeGen => "project.yml",
        LinuxProjectKind::SwiftPackage | LinuxProjectKind::Auto => unreachable!(),
    };
    let confine_canon = super::super::pbx_compile::resolve_trusted_container_confine_root(
        spec.resolved_kind,
        spec.resolved_path,
        spec.repo_real,
        spec.vcfg,
        spec.untrusted_pr,
    );
    let empty_settings = BTreeMap::new();
    let (sdk_version, extra_build_settings, cache) =
        if let (Some((sdk_ver, eff, cdir)), Some(sc)) = (&cached_parse_params, loaded_stat_cache) {
            (sdk_ver.as_str(), eff, Some((*cdir, sc)))
        } else {
            ("26.0", &empty_settings, None)
        };
    let loaded = super::super::pbx_compile::load_direct_pbx_project(
        &super::super::pbx_compile::DirectProjectLoadSpec {
            resolved_kind: spec.resolved_kind,
            resolved_project_path: spec.resolved_path,
            raw_project_path: spec.resolved_path,
            workspace_confine_root: confine_canon.as_deref(),
            scheme_or_target: Some(spec.scheme),
            configuration: spec.configuration,
            platform: spec.platform,
            sdk_version,
            extra_build_settings: if spec.resolved_kind == LinuxProjectKind::XcodeGen {
                &empty_settings
            } else {
                extra_build_settings
            },
            cache,
            allow_untrusted_plugins: !spec.untrusted_pr,
            allow_run_scripts: !spec.untrusted_pr,
            bypass_pbx_cache: false,
            for_tests: spec.for_tests,
            explain_confine_errors: false,
            use_trusted_workspace_confine_fallback: false,
        },
    )
    .map_err(|e| {
        let reason = if let Some(unsupported) = crate::unsupported::DirectUnsupportedError::find(&e)
        {
            unsupported.reason().to_owned()
        } else if spec.resolved_kind == LinuxProjectKind::XcodeGen
            || (spec.resolved_kind == LinuxProjectKind::XcWorkspace && spec.for_tests)
        {
            format!("failed to parse {kind_label} for {label} ({e})")
        } else {
            format!(
                "failed to parse {kind_label} for {label} ({})",
                explain_confine_root_error(&e)
            )
        };
        DirectAutoPreflight::Fallback { reason }
    })?;
    Ok(LoadedPreflightProject {
        proj: loaded.proj,
        target_hint: loaded.effective_target_hint,
        testable_names: loaded.testable_names,
        scheme_file: loaded.scheme_file,
        scheme_root: confine_canon,
    })
}

/// Fast, subprocess-free preflight checking whether `--engine auto` can run this local macOS build
/// through the native direct engine (`direct_macos.rs`) or must fall back explicitly to `xcodebuild`.
#[allow(clippy::too_many_arguments)]
pub fn preflight_direct_macos_eligibility(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    platform: ApplePlatform,
    configuration: &str,
    mode: &str,
    untrusted_pr: bool,
    has_direct_device_signing: bool,
    has_xcodebuild_override: bool,
    cloned_source_packages_dirs: &[PathBuf],
) -> DirectAutoPreflight {
    preflight_direct_macos_eligibility_with_developer_dir(
        repo_real,
        vcfg,
        scheme,
        platform,
        configuration,
        mode,
        untrusted_pr,
        has_direct_device_signing,
        has_xcodebuild_override,
        cloned_source_packages_dirs,
        None,
        None,
    )
}

/// Same as [`preflight_direct_macos_eligibility`], checking toolchain tools (`mapc`,
/// `appintentsmetadataprocessor`) against an explicitly resolved `DEVELOPER_DIR` and evaluating an
/// optional explicit `-workspace`/`-project` container path so preflight and the direct build
/// always inspect the exact same container and Xcode installation.
#[allow(clippy::too_many_arguments)]
pub fn preflight_direct_macos_eligibility_with_developer_dir(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    platform: ApplePlatform,
    configuration: &str,
    mode: &str,
    untrusted_pr: bool,
    has_direct_device_signing: bool,
    has_xcodebuild_override: bool,
    cloned_source_packages_dirs: &[PathBuf],
    developer_dir: Option<&Path>,
    project_path: Option<&Path>,
) -> DirectAutoPreflight {
    preflight_direct_macos_eligibility_with_cache(
        repo_real,
        vcfg,
        scheme,
        platform,
        configuration,
        mode,
        untrusted_pr,
        has_direct_device_signing,
        has_xcodebuild_override,
        cloned_source_packages_dirs,
        developer_dir,
        project_path,
        None,
        &BTreeMap::new(),
    )
}

/// Same as [`preflight_direct_macos_eligibility_with_developer_dir`], additionally sharing the
/// probed toolchain metadata and in-process/on-disk `pbx-plan-v5` cache (`cache_dir` +
/// `extra_build_settings`) with `build_macos_direct` so large `.xcodeproj`/`.xcworkspace` graphs
/// (`Wikipedia-iOS`, `Signal-iOS`) are parsed ONCE instead of twice.
#[allow(clippy::too_many_arguments)]
pub fn preflight_direct_macos_eligibility_with_cache(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    scheme: &str,
    platform: ApplePlatform,
    configuration: &str,
    mode: &str,
    untrusted_pr: bool,
    has_direct_device_signing: bool,
    has_xcodebuild_override: bool,
    cloned_source_packages_dirs: &[PathBuf],
    developer_dir: Option<&Path>,
    project_path: Option<&Path>,
    cache_dir: Option<&Path>,
    extra_build_settings: &BTreeMap<String, String>,
) -> DirectAutoPreflight {
    if let Some(reason) = archive_or_build_mode_reason(mode, platform, has_direct_device_signing) {
        return DirectAutoPreflight::Fallback { reason };
    }
    if has_xcodebuild_override {
        return DirectAutoPreflight::Fallback {
            reason: "custom xcodebuild binary override specified".to_string(),
        };
    }
    if platform == ApplePlatform::Ios && !has_direct_device_signing {
        return DirectAutoPreflight::Fallback {
            // `build`, `run`, `hot` and `preview` all reach this; only some have
            // `--adhoc-inspect`, so the reason names the signing inputs and no flag.
            reason: "iphoneos device build has no signing certificate and profile in the XCLoom cache or on the command line, so xcodebuild signs it with the Keychain".to_string(),
        };
    }
    let (resolved_kind, resolved_path) = match detect_preflight_project_kind(
        repo_real,
        vcfg,
        project_path,
        "no supported direct-engine project detected",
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
            untrusted_pr,
            cloned_source_packages_dirs,
            mode: StandaloneSpmPreflightMode::Build {
                configuration,
                cache_dir,
                developer_dir,
            },
        });
    }

    let PreflightCachedToolchain {
        swift_version_hint,
        resolved_dev_dir_hint,
        loaded_stat_cache,
        mut cached_parse_params,
    } = probe_preflight_cached_toolchain(
        platform,
        developer_dir,
        cache_dir,
        vcfg,
        extra_build_settings,
    );

    let t_pf_total = std::time::Instant::now();
    let t_pf_pbx = std::time::Instant::now();
    let LoadedPreflightProject {
        proj,
        target_hint,
        scheme_file,
        scheme_root,
        ..
    } = match load_preflight_pbx_project(
        &PreflightPbxLoadSpec {
            resolved_kind,
            resolved_path: &resolved_path,
            repo_real,
            vcfg,
            scheme,
            configuration,
            platform,
            untrusted_pr,
            for_tests: false,
        },
        cached_parse_params.take(),
        loaded_stat_cache.as_ref(),
    ) {
        Ok(loaded) => loaded,
        Err(early) => return early,
    };

    let pf_pbx_ms = t_pf_pbx.elapsed().as_millis();
    if let Some(reason) =
        detect_unknown_configuration_error(resolved_kind, &resolved_path, &proj, configuration)
    {
        return DirectAutoPreflight::InvalidInput {
            kind: DirectInvalidInputKind::UnknownConfiguration,
            reason,
        };
    }

    let app_target = match proj.select_application_target(target_hint.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            if let Some(reason) =
                detect_unknown_scheme_error(resolved_kind, &resolved_path, &proj, scheme)
            {
                return DirectAutoPreflight::InvalidInput {
                    kind: DirectInvalidInputKind::UnknownScheme,
                    reason,
                };
            }
            return DirectAutoPreflight::Fallback {
                reason: format!("unable to resolve application target for direct preflight ({e})"),
            };
        }
    };
    let full_order = match proj.topological_build_order(&app_target.id) {
        Ok(o) => o,
        Err(e) => {
            return DirectAutoPreflight::Fallback {
                reason: format!("unable to resolve build graph for direct preflight ({e})"),
            };
        }
    };
    let (_, watchos_owned_ids) = collect_watchos_companion_targets(&proj, app_target, platform);
    let build_order: Vec<&ResolvedPbxTarget> = full_order
        .into_iter()
        .filter(|t| t.id == app_target.id || target_supports_platform(t, platform))
        .collect();
    let plan_targets_with_watch =
        extend_plan_targets_with_watch(&proj, &build_order, &watchos_owned_ids);

    // Check `--untrusted-pr` script/rule/legacy gates across both iOS and watchOS companion targets.
    for t in &plan_targets_with_watch {
        if untrusted_pr && !t.shell_script_phases.is_empty() {
            return DirectAutoPreflight::Fallback {
                reason: format!(
                    "target '{}' contains shell script build phase '{}' disallowed under --untrusted-pr",
                    t.name, t.shell_script_phases[0].name
                ),
            };
        }
    }

    let specs = check_active_xcode(resolved_dev_dir_hint.as_deref(), cache_dir);
    let eligibility_ctx = super::super::eligibility::EligibilityContext {
        untrusted_source_build: untrusted_pr || xcloom_core::config::is_untrusted_pr_env(),
        developer_dir: resolved_dev_dir_hint.as_deref(),
    };
    let mut plan_issues = filter_direct_plan_unsupported_inputs(
        &proj,
        app_target,
        &plan_targets_with_watch,
        !untrusted_pr,
        platform,
        &specs,
        eligibility_ctx,
    );
    let scheme_use = if mode == "archive" {
        SchemeUse::Archive
    } else {
        SchemeUse::Build
    };
    let trusted_build_scheme_actions = !untrusted_pr && !xcloom_core::config::is_untrusted_pr_env();
    plan_issues.extend(scheme_file_unsupported_inputs_for_build(
        scheme_file.as_deref(),
        scheme_root.as_deref(),
        scheme_use,
        trusted_build_scheme_actions,
    ));
    let has_trusted_build_pre_actions = trusted_build_scheme_actions
        && scheme_file_has_build_pre_shell_actions(scheme_file.as_deref(), scheme_root.as_deref());
    if resolved_kind == LinuxProjectKind::XcodeGen {
        plan_issues.extend(xcodegen_scheme_unsupported_inputs(
            &resolved_path,
            &proj.source_root,
            scheme,
            &build_order,
            scheme_use,
        ));
    }

    // Layer 2 — Per-Target Hybrid Delegation: if every remaining unsupported input belongs
    // strictly to delegatable non-app dependency targets on a trusted build, stay Eligible!
    let delegation = plan_hybrid_delegation(
        &[app_target],
        &build_order,
        plan_issues,
        !untrusted_pr && resolved_kind != LinuxProjectKind::XcodeGen,
    );
    if !delegation.remaining.is_empty() {
        return DirectAutoPreflight::Fallback {
            reason: format_unsupported_preflight_reason(
                "unsupported direct-engine build rule",
                &delegation.remaining,
                untrusted_pr,
            ),
        };
    }

    if let Some(reason) = check_cocoapods_resources_scripts_for_uncompiled(
        &proj,
        &build_order,
        configuration,
        developer_dir,
    ) {
        return DirectAutoPreflight::Fallback { reason };
    }

    // Check Xcode tool availability for Layer 1 native compilers.
    if let Some(reason) = missing_resource_tool(&build_order, developer_dir) {
        return DirectAutoPreflight::Fallback { reason };
    }

    let target_arch = macos_direct_target_arch(platform, extra_build_settings);
    if let Some(reason) = check_target_xcframeworks_for_preflight(
        &build_order,
        &delegation.delegated_ids,
        platform,
        &target_arch,
        !untrusted_pr,
        has_trusted_build_pre_actions,
    ) {
        return DirectAutoPreflight::Fallback { reason };
    }

    // When any target in `build_order` imports `AppIntents`, require `appintentsmetadataprocessor`
    // in the resolved Xcode toolchain so `--engine auto` falls back cleanly rather than omitting
    // `Metadata.appintents`. Check tool availability first (~0.01 ms stat) so we only scan Swift
    // sources when `appintentsmetadataprocessor` is actually absent.
    let t_pf_ai = std::time::Instant::now();
    let missing_appintents_tool = !developer_dir_has_appintents_processor(developer_dir);
    let uses_appintents = missing_appintents_tool
        && build_order.iter().any(|t| {
            let swift_refs: Vec<&crate::pbxproj_build::PbxSourceFile> = t
                .sources
                .iter()
                .filter(|s| s.language == crate::pbxproj_build::SourceLanguage::Swift)
                .collect();
            if let Some(sc) = loaded_stat_cache.as_ref() {
                target_sources_use_appintents_cached(&swift_refs, &[], sc)
            } else {
                target_sources_use_appintents(&swift_refs, &[])
            }
        });
    let pf_ai_ms = t_pf_ai.elapsed().as_millis();
    if uses_appintents {
        return DirectAutoPreflight::Fallback {
            reason: "project imports AppIntents, and 'appintentsmetadataprocessor' is unavailable in DEVELOPER_DIR".to_string(),
        };
    }

    // Verify every SwiftPM product referenced by build targets resolves to an in-scope local
    // package or pre-seeded SourcePackages checkout (including package-less product deps).
    let t_pf_spm = std::time::Instant::now();
    let spm_outcome = verify_pbx_spm_products_for_platform(
        &proj,
        &build_order,
        cloned_source_packages_dirs,
        !untrusted_pr,
        PbxSpmVerifyOptions {
            platform: Some(platform),
            target_arch: Some(&target_arch),
            swift_version_hint: swift_version_hint.as_deref(),
            cache_dir,
            developer_dir: resolved_dev_dir_hint.as_deref(),
            allow_deferred_local_packages: has_trusted_build_pre_actions,
        },
    );
    if let Some(sc) = loaded_stat_cache.as_ref() {
        sc.save_if_dirty();
    }
    if crate::direct_profile_enabled() {
        eprintln!(
            "[direct-profile] preflight_breakdown pbx_ms={} appintents_ms={} spm_verify_ms={} total_ms={}",
            pf_pbx_ms,
            pf_ai_ms,
            t_pf_spm.elapsed().as_millis(),
            t_pf_total.elapsed().as_millis()
        );
    }
    map_spm_product_check_outcome(spm_outcome, resolved_kind)
}

pub(super) fn detect_preflight_project_kind(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    project_path: Option<&Path>,
    missing_label: &str,
) -> Result<(LinuxProjectKind, PathBuf), DirectAutoPreflight> {
    let project_candidate = resolve_preflight_project_candidate(repo_real, vcfg, project_path);
    if let Err(reason) = check_cocoapods_preflight_readiness(repo_real, &project_candidate) {
        return Err(DirectAutoPreflight::Fallback { reason });
    }
    detect_project_kind(&project_candidate, LinuxProjectKind::Auto).map_err(|e| {
        DirectAutoPreflight::Fallback {
            reason: format!("{missing_label} ({e})"),
        }
    })
}

pub(super) enum StandaloneSpmPreflightMode<'a> {
    Build {
        configuration: &'a str,
        cache_dir: Option<&'a Path>,
        developer_dir: Option<&'a Path>,
    },
    Test {
        filter_specs: &'a [DirectTestFilterSpec],
        known_swift_testing_ids: &'a BTreeSet<String>,
    },
}

pub(super) struct StandaloneSpmPreflightInput<'a> {
    pub(super) repo_real: &'a Path,
    pub(super) resolved_path: &'a Path,
    pub(super) vcfg: Option<&'a XCLoomRepoConfig>,
    pub(super) scheme: &'a str,
    pub(super) platform: ApplePlatform,
    pub(super) untrusted_pr: bool,
    pub(super) cloned_source_packages_dirs: &'a [PathBuf],
    pub(super) mode: StandaloneSpmPreflightMode<'a>,
}

pub(super) fn preflight_standalone_spm_eligibility(
    input: StandaloneSpmPreflightInput<'_>,
) -> DirectAutoPreflight {
    let (for_tests, cache_dir, developer_dir, swift_ver_hint) = match input.mode {
        StandaloneSpmPreflightMode::Build {
            configuration,
            cache_dir,
            developer_dir,
        } => {
            if !matches!(
                input.platform,
                ApplePlatform::MacOs | ApplePlatform::IosSimulator
            ) {
                return DirectAutoPreflight::Fallback {
                    reason: format!(
                        "standalone Package.swift direct build supports macos and ios-simulator (requested '{}')",
                        input.platform.as_str()
                    ),
                };
            }
            let cfg_trimmed = configuration.trim();
            if !cfg_trimmed.is_empty()
                && !cfg_trimmed.eq_ignore_ascii_case("debug")
                && !cfg_trimmed.eq_ignore_ascii_case("release")
            {
                return DirectAutoPreflight::InvalidInput {
                    kind: DirectInvalidInputKind::UnknownConfiguration,
                    reason: format!(
                        "configuration '{}' not supported for standalone Package.swift (available: [\"Debug\", \"Release\"])",
                        cfg_trimmed
                    ),
                };
            }
            let swift_ver_hint = cache_dir.and_then(|cdir| {
                probe_macos_direct_toolchain_with_cache(input.platform, developer_dir, Some(cdir))
                    .ok()
                    .map(|tc| tc.swift_version)
                    .filter(|s| !s.is_empty())
            });
            (false, cache_dir, developer_dir, swift_ver_hint)
        }
        StandaloneSpmPreflightMode::Test { .. } => {
            if input.untrusted_pr {
                return DirectAutoPreflight::Fallback {
                    reason:
                        "standalone Package.swift tests under --untrusted-pr require trusted mode"
                            .to_string(),
                };
            }
            (true, None, None, None)
        }
    };
    let pkg_root = if input.resolved_path.is_file() {
        input
            .resolved_path
            .parent()
            .unwrap_or(input.resolved_path)
            .to_path_buf()
    } else {
        input.resolved_path.to_path_buf()
    };
    let confine_canon = resolve_trusted_project_confine_root(
        input.repo_real,
        &pkg_root,
        input.vcfg,
        input.untrusted_pr,
    );
    let eff_sp_dirs =
        standalone_spm_effective_source_packages_dirs(&pkg_root, input.cloned_source_packages_dirs);
    match crate::spm_graph::verify_standalone_spm_package_with_options(
        &crate::spm_graph::StandaloneSpmVerifyRequest {
            pkg_root: &pkg_root,
            confine_root: &confine_canon,
            scheme: input.scheme,
            platform: input.platform,
            for_tests,
            cloned_source_packages_dirs: &eff_sp_dirs,
            allow_untrusted_plugins: !input.untrusted_pr,
            swift_version_hint: swift_ver_hint.as_deref(),
            cache_dir,
            developer_dir,
        },
    ) {
        crate::spm_graph::StandaloneSpmVerifyOutcome::Ok { root_test_targets } => {
            if let StandaloneSpmPreflightMode::Test {
                filter_specs,
                known_swift_testing_ids,
            } = input.mode
                && !filter_specs.is_empty()
            {
                let mod_names: Vec<String> = root_test_targets
                    .iter()
                    .map(|n| crate::pbxproj_build::c99_ext_identifier(n))
                    .collect();
                let aliases: Vec<(&str, &str, &str)> = root_test_targets
                    .iter()
                    .zip(mod_names.iter())
                    .map(|(n, m)| (n.as_str(), n.as_str(), m.as_str()))
                    .collect();
                if let Err(e) =
                    super::super::tests_build::validate_direct_filter_specs_against_aliases(
                        &aliases,
                        filter_specs,
                        known_swift_testing_ids,
                    )
                {
                    return DirectAutoPreflight::Fallback {
                        reason: format!("{e:#}"),
                    };
                }
            }
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::SwiftPackage,
            }
        }
        crate::spm_graph::StandaloneSpmVerifyOutcome::MissingRemoteCheckouts(ids) => {
            DirectAutoPreflight::NeedsRemoteSpmResolve {
                project_kind: LinuxProjectKind::SwiftPackage,
                missing_identities: ids,
            }
        }
        crate::spm_graph::StandaloneSpmVerifyOutcome::UnknownScheme(reason) => {
            DirectAutoPreflight::InvalidInput {
                kind: DirectInvalidInputKind::UnknownScheme,
                reason,
            }
        }
        crate::spm_graph::StandaloneSpmVerifyOutcome::Fallback(reason) => {
            DirectAutoPreflight::Fallback { reason }
        }
    }
}

struct PreflightCachedToolchain<'a> {
    swift_version_hint: Option<String>,
    resolved_dev_dir_hint: Option<PathBuf>,
    loaded_stat_cache: Option<StatHashCache>,
    cached_parse_params: Option<(String, BTreeMap<String, String>, &'a Path)>,
}

/// Align `(sdk_version, BUILD_MACHINE_OS_BUILD)` with `load_app_project` when `cache_dir` is
/// supplied by probing `MacosDirectToolchain` once (memoized in-process) so `build_macos_direct`
/// hits the in-process `PbxProject` cache in 0 ms.
fn probe_preflight_cached_toolchain<'a>(
    platform: ApplePlatform,
    developer_dir: Option<&Path>,
    cache_dir: Option<&'a Path>,
    vcfg: Option<&XCLoomRepoConfig>,
    extra_build_settings: &BTreeMap<String, String>,
) -> PreflightCachedToolchain<'a> {
    let mut swift_version_hint: Option<String> = None;
    let mut resolved_dev_dir_hint: Option<PathBuf> = developer_dir.map(Path::to_path_buf);
    let mut loaded_stat_cache: Option<StatHashCache> = None;
    let cached_parse_params = cache_dir.and_then(|cdir| {
        probe_macos_direct_toolchain_with_cache(platform, developer_dir, Some(cdir))
            .ok()
            .map(|tc| {
                let mut eff = extra_build_settings.clone();
                if !tc.host_os_build.is_empty() && !eff.contains_key("BUILD_MACHINE_OS_BUILD") {
                    eff.insert("BUILD_MACHINE_OS_BUILD".into(), tc.host_os_build);
                }
                if let Some(tid) = vcfg.map(|c| c.team_id.trim()).filter(|s| !s.is_empty()) {
                    eff.entry("DEVELOPMENT_TEAM".into())
                        .or_insert_with(|| tid.to_string());
                }
                if !tc.swift_version.is_empty() {
                    swift_version_hint = Some(tc.swift_version);
                }
                if tc.developer_dir.is_dir() {
                    resolved_dev_dir_hint = Some(tc.developer_dir);
                }
                loaded_stat_cache = Some(StatHashCache::load(cdir));
                (tc.sdk_version, eff, cdir)
            })
    });
    PreflightCachedToolchain {
        swift_version_hint,
        resolved_dev_dir_hint,
        loaded_stat_cache,
        cached_parse_params,
    }
}

pub(super) fn map_spm_product_check_outcome(
    outcome: SpmProductCheckOutcome,
    resolved_kind: LinuxProjectKind,
) -> DirectAutoPreflight {
    match outcome {
        SpmProductCheckOutcome::Ok => DirectAutoPreflight::Eligible {
            project_kind: resolved_kind,
        },
        SpmProductCheckOutcome::MissingRemoteCheckouts(missing_identities) => {
            DirectAutoPreflight::NeedsRemoteSpmResolve {
                project_kind: resolved_kind,
                missing_identities,
            }
        }
        SpmProductCheckOutcome::Fallback(reason) => DirectAutoPreflight::Fallback { reason },
    }
}
