//! Real read-only preflight planning and human rendering for `xcloom test --local --dry-run`.

use super::AffectedSelection;
use crate::devux::test_direct_helpers::{can_auto_resolve_xcodeproj_spm, LocalTestProjectLayout};
use crate::devux::{StructuredTestReport, TestArgs};
use anyhow::Result;
use std::path::Path;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_direct::{
    preflight_direct_macos_test_eligibility_with_specs, DirectAutoPreflight, DirectTestFilterSpec,
};
use xcloom_worker::{resolve_local_build_engine, LocalBuildEngine};

pub(super) fn plan_local_test_dry_run(
    args: &TestArgs,
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    layout: LocalTestProjectLayout,
    initial_filters: Vec<String>,
    filter_specs: &[DirectTestFilterSpec],
    affected_report: Option<AffectedSelection>,
) -> Result<StructuredTestReport> {
    let standalone_spm = layout.standalone_spm;
    let project = layout.project_rel;
    let package = layout.package_rel;

    let platform = layout.platform;
    let requested_engine = resolve_local_build_engine(args.engine.as_deref())?;
    let sp_dirs = crate::devux::test_source_packages_dirs(args, repo_real, vcfg);
    let resolved_project_path = layout.resolved_project_path;

    let mut missing_spm: Option<(xcloom_direct::LinuxProjectKind, Vec<String>)> = None;
    let mut fallback_reason: Option<String> = None;

    let auto_fallback_engine = || {
        if standalone_spm {
            if platform == ApplePlatform::IosSimulator && !args.untrusted_pr {
                "xcodebuild"
            } else {
                "swiftpm"
            }
        } else {
            "xcodebuild"
        }
    };

    let selected_engine = if std::env::consts::OS != "macos" {
        match requested_engine {
            LocalBuildEngine::Direct => "direct",
            _ if standalone_spm => "swiftpm",
            _ => "xcodebuild",
        }
    } else if requested_engine == LocalBuildEngine::Xcodebuild {
        if standalone_spm && platform != ApplePlatform::IosSimulator {
            "swiftpm"
        } else {
            "xcodebuild"
        }
    } else {
        let pf = preflight_direct_macos_test_eligibility_with_specs(
            repo_real,
            vcfg,
            &args.scheme,
            platform,
            &sp_dirs,
            !args.untrusted_pr,
            Some(&resolved_project_path),
            filter_specs,
            &args.swift_testing_filter_ids,
            args.developer_dir.as_deref(),
            None,
        );
        match pf {
            DirectAutoPreflight::NeedsRemoteSpmResolve {
                project_kind,
                missing_identities,
            } if !args.untrusted_pr
                && xcloom_worker::direct_auto_resolve_spm_enabled()
                && (project_kind == xcloom_direct::LinuxProjectKind::SwiftPackage
                    || can_auto_resolve_xcodeproj_spm(
                        repo_real,
                        vcfg,
                        &args.scheme,
                        args.untrusted_pr,
                    )) =>
            {
                missing_spm = Some((project_kind, missing_identities));
                "direct"
            }
            _ if requested_engine == LocalBuildEngine::Direct => "direct",
            DirectAutoPreflight::Eligible { .. } => "direct",
            DirectAutoPreflight::InvalidInput { reason, .. } => {
                fallback_reason = Some(reason);
                "direct"
            }
            other => {
                fallback_reason = other.fallback_reason();
                auto_fallback_engine()
            }
        }
    };

    let filter_desc = if initial_filters.is_empty() {
        "all tests".to_string()
    } else {
        format!("filter {}", initial_filters.join(", "))
    };
    let target_desc = if let Some(ref pkg) = package {
        if args.scheme.trim().is_empty() {
            pkg.clone()
        } else {
            format!("{} in {pkg}", args.scheme.trim())
        }
    } else if let Some(ref proj) = project {
        if args.scheme.trim().is_empty() {
            proj.clone()
        } else {
            format!("scheme {} ({proj})", args.scheme.trim())
        }
    } else if !args.scheme.trim().is_empty() {
        format!("scheme {}", args.scheme.trim())
    } else {
        repo_real.display().to_string()
    };

    let engine_pending_resolution =
        requested_engine == LocalBuildEngine::Auto && missing_spm.is_some();
    let mut would_run = Vec::new();
    if let Some((kind, missing)) = missing_spm {
        let resolver_cmd = if kind == xcloom_direct::LinuxProjectKind::SwiftPackage {
            "swift package resolve"
        } else {
            "xcodebuild -resolvePackageDependencies"
        };
        would_run.push(format!(
            "resolve {} remote SwiftPM package(s) ({}) into shared SourcePackages snapshot via `{resolver_cmd}`",
            missing.len(),
            missing.join(", ")
        ));
    }
    match selected_engine {
        "direct" if engine_pending_resolution => {
            let fallback = match auto_fallback_engine() {
                "swiftpm" => "swift test",
                _ => "xcodebuild test",
            };
            would_run.push(format!(
                "recheck Direct eligibility for {target_desc} on {} after package resolution, then run tests with Direct if supported or `{fallback}` otherwise ({filter_desc})",
                platform.as_str()
            ));
        }
        "direct" => {
            would_run.push(format!(
                "compile & sign test bundles for {target_desc} on {} with XCLoom Direct Engine and local CAS",
                platform.as_str()
            ));
            would_run.push(format!(
                "execute test bundles on {} ({filter_desc})",
                platform.as_str()
            ));
        }
        "swiftpm" => {
            would_run.push(format!(
                "run `swift test` for {target_desc} ({filter_desc})"
            ));
        }
        _ => {
            would_run.push(format!(
                "run `xcodebuild test` for {target_desc} on {} ({filter_desc})",
                platform.as_str()
            ));
        }
    }

    Ok(StructuredTestReport {
        ok: true,
        runner: "dry-run".to_string(),
        engine: Some(selected_engine.to_string()),
        engine_fallback_reason: fallback_reason,
        engine_pending_resolution,
        dry_run: true,
        platform: Some(platform.as_str().to_string()),
        project,
        package,
        would_run,
        selected_filters: initial_filters,
        affected_tests: affected_report,
        ..Default::default()
    })
}

pub(super) fn render_test_dry_run_human(args: &TestArgs, rep: &StructuredTestReport) -> String {
    let mut out = String::new();
    out.push_str("xcloom test --dry-run (local): nothing was built or executed\n");
    if let Some(ref eng) = rep.engine {
        let status = if rep.engine_pending_resolution {
            " (pending SwiftPM resolution)"
        } else {
            ""
        };
        out.push_str(&format!("  {:<10} {eng}{status}\n", "engine"));
    }
    if let Some(ref plat) = rep.platform {
        out.push_str(&format!("  {:<10} {plat}\n", "platform"));
    }
    if let Some(ref proj) = rep.project {
        out.push_str(&format!("  {:<10} {proj}\n", "project"));
    }
    if let Some(ref pkg) = rep.package {
        out.push_str(&format!("  {:<10} {pkg}\n", "package"));
    }
    if !args.scheme.trim().is_empty() {
        out.push_str(&format!("  {:<10} {}\n", "scheme", args.scheme.trim()));
    }
    if let Some(ref fb) = rep.engine_fallback_reason {
        out.push_str(&format!("  {:<10} {fb}\n", "fallback"));
    }
    if !rep.selected_filters.is_empty() {
        out.push_str(&format!(
            "  {:<10} {}\n",
            "filter",
            rep.selected_filters.join(", ")
        ));
    } else {
        out.push_str(&format!("  {:<10} all tests\n", "filter"));
    }
    if !rep.would_run.is_empty() {
        out.push_str("  would run:\n");
        for step in &rep.would_run {
            out.push_str(&format!("    - {step}\n"));
        }
    }
    out
}

#[cfg(test)]
#[path = "test_dry_run_tests.rs"]
mod tests;
