//! Direct Engine parity inspection helpers for `xcloom verify parity` (`--fast` and `--full`).
//!
//! Computes the canonical 5-bucket per-setting ownership table (`Modeled`, `Indirect`,
//! `NoProductEffect`, `Guarded`, `Unmodeled`), extracts Xcode `.xcspec` `Type` and enum `Values`
//! metadata for deterministic `--redact-report` output, and emits structured `fallbacks[]` rows
//! from the single rule table in [`crate::unsupported`].

use super::eligibility::{
    effective_target_platform, own_value, unmodeled_settings_for_platform, EligibilityContext,
};
use super::hybrid_delegate::plan_hybrid_delegation;
use super::pbx_compile::{
    load_direct_pbx_project, resolve_trusted_container_confine_root, DirectProjectLoadSpec,
};
use super::preflight::{
    filter_direct_plan_unsupported_inputs, preflight_direct_macos_eligibility_with_cache,
    resolve_preflight_project_candidate, DirectAutoPreflight, DirectInvalidInputKind,
};
use super::setting_registry::{self, Handling, Owner};
use super::toolchain::{probe_macos_direct_toolchain_with_cache, target_supports_platform};
use crate::pbxproj_build::{detect_project_kind, LinuxProjectKind, ResolvedPbxTarget};
use crate::product_spec::live::{active_certified_rules, check_active_xcode, ActiveXcodeSpecs};
use crate::product_spec::tool_options::TOOL_OPTIONS;
use crate::product_spec::xcspec::SpecValue;
use crate::spm_graph::StatHashCache;
use crate::unsupported::{
    structured_fallback_from_direct, structured_fallback_from_unsupported,
    structured_fallbacks_from_reason, StructuredFallback,
};
use crate::xcodegen::xcodegen_scheme_unsupported_inputs;
use crate::xcscheme::{scheme_file_unsupported_inputs, SchemeUse};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};

pub use xcloom_core::parity_types::{
    SettingOwnershipBucket, SettingOwnershipCounts, SettingOwnershipEntry, XcspecOptionTypeInfo,
};

/// Input parameters for read-only Direct Engine parity inspection.
pub struct DirectParityInspectRequest<'a> {
    pub repo_real: &'a Path,
    pub vcfg: Option<&'a XCLoomRepoConfig>,
    pub scheme: &'a str,
    pub platform: ApplePlatform,
    pub configuration: &'a str,
    pub mode: &'a str,
    pub untrusted_pr: bool,
    pub has_direct_device_signing: bool,
    pub cloned_source_packages_dirs: &'a [PathBuf],
    pub developer_dir: Option<&'a Path>,
    pub project_path: Option<&'a Path>,
    pub cache_dir: Option<&'a Path>,
    pub extra_build_settings: &'a BTreeMap<String, String>,
}

/// Complete read-only parity preflight & setting ownership report for a repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectParityInspectReport {
    pub project_kind: String,
    pub resolved_project_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_target: Option<String>,
    #[serde(default)]
    pub build_order_targets: Vec<String>,
    #[serde(default)]
    pub delegated_targets: Vec<String>,
    pub direct_eligible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_input_kind: Option<DirectInvalidInputKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    pub xcode_spec_status: String,
    #[serde(default)]
    pub setting_ownership: Vec<SettingOwnershipEntry>,
    pub ownership_counts: SettingOwnershipCounts,
    #[serde(default)]
    pub fallbacks: Vec<StructuredFallback>,
    #[serde(default)]
    pub evaluated_settings_by_target: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub xcspec_types: BTreeMap<String, XcspecOptionTypeInfo>,
}

fn owner_label(owner: Owner) -> &'static str {
    match owner {
        Owner::Engine => "Engine",
        Owner::Clang => "Clang",
        Owner::AssetCatalog => "AssetCatalog",
        Owner::Swift => "Swift",
        Owner::Link => "Link",
        Owner::Metal => "Metal",
        Owner::Entitlements => "Entitlements",
        Owner::Signing => "Signing",
        Owner::InfoPlist => "InfoPlist",
        Owner::SourceFilter => "SourceFilter",
        Owner::Codegen => "Codegen",
        Owner::Arch => "Arch",
    }
}

/// Classify a build setting name into its Direct Engine ownership bucket and owner module.
pub fn classify_setting_ownership(name: &str) -> (SettingOwnershipBucket, Option<&'static str>) {
    match setting_registry::lookup(name) {
        Some(Handling::Modeled(owner)) => {
            (SettingOwnershipBucket::Modeled, Some(owner_label(owner)))
        }
        Some(Handling::Indirect(owner)) => {
            (SettingOwnershipBucket::Indirect, Some(owner_label(owner)))
        }
        Some(Handling::Guarded(owner)) => {
            (SettingOwnershipBucket::Guarded, Some(owner_label(owner)))
        }
        Some(Handling::NoProductEffect) => (SettingOwnershipBucket::NoProductEffect, None),
        None => (SettingOwnershipBucket::Unmodeled, None),
    }
}

fn extract_enum_values(dict: &BTreeMap<String, SpecValue>, is_enum: bool) -> Vec<String> {
    let mut vals = BTreeSet::new();
    if let Some(SpecValue::Array(items)) = dict.get("Values") {
        for item in items {
            match item {
                SpecValue::String(s) => {
                    let t = s.trim();
                    if !t.is_empty() {
                        vals.insert(t.to_string());
                    }
                }
                SpecValue::Dict(d) => {
                    if let Some(s) = d.get("Value").and_then(SpecValue::as_str) {
                        let t = s.trim();
                        if !t.is_empty() {
                            vals.insert(t.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if is_enum && let Some(SpecValue::Dict(cla)) = dict.get("CommandLineArgs") {
        for k in cla.keys() {
            let t = k.trim();
            if !t.is_empty() && !t.starts_with("<<") {
                vals.insert(t.to_string());
            }
        }
    }
    vals.into_iter().collect()
}

/// Load the active Xcode's `.xcspec` `Type` and enum `Values` metadata for every guarded tool
/// option (falling back to compiled-in `TOOL_OPTIONS` tool names when no Xcode rules are active).
pub fn xcspec_option_type_map(
    developer_dir: Option<&Path>,
    cache_dir: Option<&Path>,
) -> BTreeMap<String, XcspecOptionTypeInfo> {
    let mut out = BTreeMap::new();
    for &(name, _default, tool, _hash, _conds) in TOOL_OPTIONS {
        out.insert(
            name.to_string(),
            XcspecOptionTypeInfo {
                option_type: None,
                enum_values: Vec::new(),
                tool: Some(tool.to_string()),
            },
        );
    }
    if let Some(rules) = active_certified_rules(developer_dir, cache_dir) {
        for (name, entry) in &rules.options {
            let opt_type = entry.option_type().map(str::to_string);
            let is_enum = opt_type
                .as_deref()
                .is_some_and(|t| matches!(t.to_ascii_lowercase().as_str(), "enum" | "enumeration"));
            let enum_values = entry
                .primary_dict()
                .map(|d| extract_enum_values(d, is_enum))
                .unwrap_or_default();
            out.insert(
                name.clone(),
                XcspecOptionTypeInfo {
                    option_type: opt_type,
                    enum_values,
                    tool: Some(entry.tool.clone()),
                },
            );
        }
    }
    out
}

fn project_kind_label(kind: LinuxProjectKind) -> &'static str {
    match kind {
        LinuxProjectKind::XcodeProj => "xcodeproj",
        LinuxProjectKind::XcWorkspace => "xcworkspace",
        LinuxProjectKind::XcodeGen => "xcodegen",
        LinuxProjectKind::SwiftPackage => "swift_package",
        LinuxProjectKind::Auto => "auto",
    }
}

fn xcode_spec_status_label(specs: &ActiveXcodeSpecs) -> &'static str {
    match specs {
        ActiveXcodeSpecs::NoXcode => "no_xcode",
        #[cfg(any(test, feature = "test-support"))]
        ActiveXcodeSpecs::TestAssumeMatched => "test_assumed",
        ActiveXcodeSpecs::Unreadable { .. } => "unreadable",
        ActiveXcodeSpecs::Compared {
            drift,
            spec_block_drift,
            ..
        } => {
            if drift.is_empty() && spec_block_drift.is_empty() {
                "matched"
            } else {
                "drifted"
            }
        }
    }
}

fn push_unique_fallback(out: &mut Vec<StructuredFallback>, item: StructuredFallback) {
    if !out
        .iter()
        .any(|f| f.code == item.code && f.target == item.target && f.reason == item.reason)
    {
        out.push(item);
    }
}

/// Inspect a repository read-only for Direct Engine parity preflight, setting ownership, and
/// 3-category PR fallback attribution.
pub fn inspect_direct_parity_preflight(
    req: &DirectParityInspectRequest<'_>,
) -> Result<DirectParityInspectReport> {
    let preflight = preflight_direct_macos_eligibility_with_cache(
        req.repo_real,
        req.vcfg,
        req.scheme,
        req.platform,
        req.configuration,
        req.mode,
        req.untrusted_pr,
        req.has_direct_device_signing,
        false,
        req.cloned_source_packages_dirs,
        req.developer_dir,
        req.project_path,
        req.cache_dir,
        req.extra_build_settings,
    );

    let direct_eligible = matches!(preflight, DirectAutoPreflight::Eligible { .. });
    let invalid_input_kind = match &preflight {
        DirectAutoPreflight::InvalidInput { kind, .. } => Some(*kind),
        DirectAutoPreflight::Eligible { .. }
        | DirectAutoPreflight::NeedsRemoteSpmResolve { .. }
        | DirectAutoPreflight::Fallback { .. } => None,
    };
    let fallback_reason = preflight.fallback_reason();

    let mut resolved_dev_dir_hint: Option<PathBuf> = req.developer_dir.map(Path::to_path_buf);
    let mut loaded_stat_cache: Option<StatHashCache> = None;
    let mut cached_parse_params: Option<(String, BTreeMap<String, String>, &Path)> =
        if let Some(cdir) = req.cache_dir {
            probe_macos_direct_toolchain_with_cache(req.platform, req.developer_dir, Some(cdir))
                .ok()
                .map(|tc| {
                    let mut eff = req.extra_build_settings.clone();
                    if !tc.host_os_build.is_empty() && !eff.contains_key("BUILD_MACHINE_OS_BUILD") {
                        eff.insert("BUILD_MACHINE_OS_BUILD".into(), tc.host_os_build);
                    }
                    if let Some(tid) = req.vcfg.map(|c| c.team_id.trim()).filter(|s| !s.is_empty())
                    {
                        eff.entry("DEVELOPMENT_TEAM".into())
                            .or_insert_with(|| tid.to_string());
                    }
                    if tc.developer_dir.is_dir() {
                        resolved_dev_dir_hint = Some(tc.developer_dir);
                    }
                    loaded_stat_cache = Some(StatHashCache::load(cdir));
                    (tc.sdk_version, eff, cdir)
                })
        } else {
            None
        };

    let specs = check_active_xcode(resolved_dev_dir_hint.as_deref(), req.cache_dir);
    let xcode_spec_status = xcode_spec_status_label(&specs).to_string();
    let xcspec_types = xcspec_option_type_map(resolved_dev_dir_hint.as_deref(), req.cache_dir);

    let project_candidate =
        resolve_preflight_project_candidate(req.repo_real, req.vcfg, req.project_path);
    let (resolved_kind, resolved_path) =
        match detect_project_kind(&project_candidate, LinuxProjectKind::Auto) {
            Ok(pair) => pair,
            Err(_) => {
                let mut fallbacks = Vec::new();
                if invalid_input_kind.is_none()
                    && let Some(reason) = fallback_reason.as_deref()
                {
                    for fb in structured_fallbacks_from_reason(reason) {
                        push_unique_fallback(&mut fallbacks, fb);
                    }
                }
                return Ok(DirectParityInspectReport {
                    project_kind: "unknown".to_string(),
                    resolved_project_path: project_candidate.display().to_string(),
                    app_target: None,
                    build_order_targets: Vec::new(),
                    delegated_targets: Vec::new(),
                    direct_eligible,
                    invalid_input_kind,
                    fallback_reason,
                    xcode_spec_status,
                    setting_ownership: Vec::new(),
                    ownership_counts: SettingOwnershipCounts::default(),
                    fallbacks,
                    evaluated_settings_by_target: BTreeMap::new(),
                    xcspec_types,
                });
            }
        };

    let mut report = DirectParityInspectReport {
        project_kind: project_kind_label(resolved_kind).to_string(),
        resolved_project_path: resolved_path.display().to_string(),
        app_target: None,
        build_order_targets: Vec::new(),
        delegated_targets: Vec::new(),
        direct_eligible,
        invalid_input_kind,
        fallback_reason: fallback_reason.clone(),
        xcode_spec_status,
        setting_ownership: Vec::new(),
        ownership_counts: SettingOwnershipCounts::default(),
        fallbacks: Vec::new(),
        evaluated_settings_by_target: BTreeMap::new(),
        xcspec_types: xcspec_types.clone(),
    };

    if resolved_kind == LinuxProjectKind::SwiftPackage {
        if invalid_input_kind.is_none()
            && let Some(reason) = fallback_reason.as_deref()
        {
            for fb in structured_fallbacks_from_reason(reason) {
                push_unique_fallback(&mut report.fallbacks, fb);
            }
        }
        return Ok(report);
    }

    let parsed_container = if matches!(
        resolved_kind,
        LinuxProjectKind::XcWorkspace | LinuxProjectKind::XcodeProj | LinuxProjectKind::XcodeGen
    ) {
        let confine_canon = resolve_trusted_container_confine_root(
            resolved_kind,
            &resolved_path,
            req.repo_real,
            req.vcfg,
            req.untrusted_pr,
        );
        let empty_settings = BTreeMap::new();
        let cached = cached_parse_params.take();
        let (sdk_version, extra_build_settings, cache) =
            if let (Some((sdk_ver, eff, cdir)), Some(sc)) = (&cached, loaded_stat_cache.as_ref()) {
                (sdk_ver.as_str(), eff, Some((*cdir, sc)))
            } else {
                (
                    "26.0",
                    if resolved_kind == LinuxProjectKind::XcodeProj {
                        req.extra_build_settings
                    } else {
                        &empty_settings
                    },
                    None,
                )
            };
        load_direct_pbx_project(&DirectProjectLoadSpec {
            resolved_kind,
            resolved_project_path: &resolved_path,
            raw_project_path: &resolved_path,
            workspace_confine_root: confine_canon.as_deref(),
            scheme_or_target: Some(req.scheme),
            configuration: req.configuration,
            platform: req.platform,
            sdk_version,
            extra_build_settings: if resolved_kind == LinuxProjectKind::XcodeGen {
                &empty_settings
            } else {
                extra_build_settings
            },
            cache,
            allow_untrusted_plugins: !req.untrusted_pr,
            allow_run_scripts: !req.untrusted_pr,
            bypass_pbx_cache: false,
            for_tests: false,
            explain_confine_errors: false,
            use_trusted_workspace_confine_fallback: false,
        })
        .ok()
        .map(|l| {
            (
                l.proj,
                l.effective_target_hint,
                l.scheme_file,
                confine_canon,
            )
        })
    } else {
        None
    };

    let Some((proj, target_hint, scheme_file, scheme_root)) = parsed_container else {
        if invalid_input_kind.is_none()
            && let Some(reason) = fallback_reason.as_deref()
        {
            for fb in structured_fallbacks_from_reason(reason) {
                push_unique_fallback(&mut report.fallbacks, fb);
            }
        }
        return Ok(report);
    };

    let Ok(app_target) = proj.select_application_target(target_hint.as_deref()) else {
        if invalid_input_kind.is_none()
            && let Some(reason) = fallback_reason.as_deref()
        {
            for fb in structured_fallbacks_from_reason(reason) {
                push_unique_fallback(&mut report.fallbacks, fb);
            }
        }
        return Ok(report);
    };
    report.app_target = Some(app_target.name.clone());

    let build_order: Vec<&ResolvedPbxTarget> = match proj.topological_build_order(&app_target.id) {
        Ok(full_order) => full_order
            .into_iter()
            .filter(|t| t.id == app_target.id || target_supports_platform(t, req.platform))
            .collect(),
        Err(_) => vec![app_target],
    };
    report.build_order_targets = build_order.iter().map(|t| t.name.clone()).collect();

    let eligibility_ctx = EligibilityContext {
        untrusted_source_build: req.untrusted_pr || xcloom_core::config::is_untrusted_pr_env(),
        developer_dir: resolved_dev_dir_hint.as_deref(),
    };
    let mut plan_issues = filter_direct_plan_unsupported_inputs(
        &proj,
        app_target,
        &build_order,
        !req.untrusted_pr,
        req.platform,
        &specs,
        eligibility_ctx,
    );
    let scheme_use = if req.mode == "archive" {
        SchemeUse::Archive
    } else {
        SchemeUse::Build
    };
    plan_issues.extend(scheme_file_unsupported_inputs(
        scheme_file.as_deref(),
        scheme_root.as_deref(),
        scheme_use,
    ));
    if resolved_kind == LinuxProjectKind::XcodeGen {
        plan_issues.extend(xcodegen_scheme_unsupported_inputs(
            &resolved_path,
            &proj.source_root,
            req.scheme,
            &build_order,
            scheme_use,
        ));
    }

    let delegation = plan_hybrid_delegation(
        &[app_target],
        &build_order,
        plan_issues,
        !req.untrusted_pr && resolved_kind != LinuxProjectKind::XcodeGen,
    );
    if invalid_input_kind.is_none() {
        for t in &build_order {
            if delegation.delegated_ids.contains(&t.id) {
                report.delegated_targets.push(t.name.clone());
                push_unique_fallback(
                    &mut report.fallbacks,
                    structured_fallback_from_direct(&crate::perf_audit::DirectFallback {
                        category: crate::perf_audit::DirectFallbackCategory::DelegatedTarget,
                        target: t.name.clone(),
                        reason: format!(
                            "non-app dependency target '{}' delegated to xcodebuild while app stays on Direct Engine",
                            t.name
                        ),
                    }),
                );
            }
        }
        for u in &delegation.remaining {
            push_unique_fallback(
                &mut report.fallbacks,
                structured_fallback_from_unsupported(u, req.untrusted_pr)?,
            );
        }
        // Always merge preflight-level fallbacks (e.g. `device-signing-required`, `remote-swift-package`,
        // `missing-xcode-tool`, `untrusted-pr-script`) even when `delegation.remaining` is non-empty.
        if let Some(reason) = fallback_reason.as_deref() {
            let is_bracketed_rule_summary = reason
                .contains("unsupported direct-engine build rule [")
                && !delegation.remaining.is_empty();
            if !is_bracketed_rule_summary {
                for fb in structured_fallbacks_from_reason(reason) {
                    push_unique_fallback(&mut report.fallbacks, fb);
                }
            }
        }
    }

    let tool_option_names: BTreeSet<&str> = TOOL_OPTIONS.iter().map(|(n, _, _, _, _)| *n).collect();

    for target in &build_order {
        let eff_platform = effective_target_platform(target, req.platform);
        report
            .evaluated_settings_by_target
            .insert(target.name.clone(), target.build_settings.clone());

        let active_unmodeled: BTreeMap<String, String> =
            unmodeled_settings_for_platform(target, eff_platform)
                .into_iter()
                .collect();
        let active_owner_issues: BTreeSet<String> = Owner::ALL
            .iter()
            .flat_map(|o| o.issues_with_context(target, eff_platform, eligibility_ctx))
            .map(|(name, _)| name)
            .collect();

        let mut candidate_keys: BTreeSet<String> = BTreeSet::new();
        for key in target.build_settings.keys() {
            if setting_registry::lookup(key).is_some()
                || tool_option_names.contains(key.as_str())
                || active_unmodeled.contains_key(key)
                || active_owner_issues.contains(key)
            {
                candidate_keys.insert(key.clone());
            }
        }
        for key in active_unmodeled.keys() {
            candidate_keys.insert(key.clone());
        }

        for key in candidate_keys {
            let value = active_unmodeled
                .get(&key)
                .cloned()
                .or_else(|| own_value(target, &key))
                .unwrap_or_default();
            if value.is_empty() && !active_unmodeled.contains_key(&key) {
                continue;
            }
            let (ownership, owner) = classify_setting_ownership(&key);
            let triggers_fallback = match ownership {
                SettingOwnershipBucket::Unmodeled => active_unmodeled.contains_key(&key),
                SettingOwnershipBucket::Guarded
                | SettingOwnershipBucket::Modeled
                | SettingOwnershipBucket::Indirect => active_owner_issues.contains(&key),
                SettingOwnershipBucket::NoProductEffect => false,
            };
            let spec_info = xcspec_types.get(&key);
            report.ownership_counts.record(ownership);
            report.setting_ownership.push(SettingOwnershipEntry {
                target: target.name.clone(),
                setting: key,
                value,
                ownership,
                owner: owner.map(str::to_string),
                xcspec_type: spec_info.and_then(|s| s.option_type.clone()),
                tool: spec_info.and_then(|s| s.tool.clone()),
                triggers_fallback,
            });
        }
    }

    Ok(report)
}

#[cfg(test)]
#[path = "parity_inspect_tests.rs"]
mod tests;
