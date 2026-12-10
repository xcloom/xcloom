//! Real read-only preflight planning and human rendering for `xcloom test --local --dry-run`.

use super::AffectedSelection;
use crate::devux::test_direct_helpers::{
    can_auto_resolve_xcodeproj_spm, detect_local_test_project_layout,
};
use crate::devux::{StructuredTestReport, TestArgs};
use anyhow::Result;
use std::collections::BTreeSet;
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
    initial_filters: Vec<String>,
    filter_specs: &[DirectTestFilterSpec],
    affected_report: Option<AffectedSelection>,
) -> Result<StructuredTestReport> {
    let layout = detect_local_test_project_layout(repo_real, vcfg);
    let standalone_spm = layout.standalone_spm;
    let project = layout.project_rel;
    let package = layout.package_rel;

    let platform = if !args.platform.trim().is_empty() {
        args.platform.parse::<ApplePlatform>()?
    } else if standalone_spm {
        ApplePlatform::MacOs
    } else {
        ApplePlatform::IosSimulator
    };

    let requested_engine = resolve_local_build_engine(args.engine.as_deref())?;
    let sp_dirs = crate::devux::test_source_packages_dirs(args, repo_real, vcfg);
    let resolved_project_path = layout.resolved_project_path;

    let mut missing_spm: Option<(xcloom_direct::LinuxProjectKind, Vec<String>)> = None;
    let mut fallback_reason: Option<String> = None;
    let selected_engine: &'static str;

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

    if std::env::consts::OS != "macos" {
        selected_engine = match requested_engine {
            LocalBuildEngine::Direct => "direct",
            _ if standalone_spm => "swiftpm",
            _ => "xcodebuild",
        };
    } else {
        match requested_engine {
            LocalBuildEngine::Direct => {
                selected_engine = "direct";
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
                    // A dry run leaves the cache alone; the comparison is memoized in-process.
                    None,
                );
                if let DirectAutoPreflight::NeedsRemoteSpmResolve {
                    project_kind,
                    missing_identities,
                } = pf
                {
                    let can_resolve = !args.untrusted_pr
                        && xcloom_worker::direct_auto_resolve_spm_enabled()
                        && (project_kind == xcloom_direct::LinuxProjectKind::SwiftPackage
                            || can_auto_resolve_xcodeproj_spm(
                                repo_real,
                                vcfg,
                                &args.scheme,
                                args.untrusted_pr,
                            ));
                    if can_resolve {
                        missing_spm = Some((project_kind, missing_identities));
                    }
                }
            }
            LocalBuildEngine::Xcodebuild => {
                selected_engine = if standalone_spm && platform != ApplePlatform::IosSimulator {
                    "swiftpm"
                } else {
                    "xcodebuild"
                };
            }
            LocalBuildEngine::Auto => {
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
                    DirectAutoPreflight::Eligible { .. } => {
                        selected_engine = "direct";
                    }
                    DirectAutoPreflight::NeedsRemoteSpmResolve {
                        project_kind,
                        missing_identities,
                    } => {
                        let auto_resolve_ok = !args.untrusted_pr
                            && xcloom_worker::direct_auto_resolve_spm_enabled()
                            && (project_kind == xcloom_direct::LinuxProjectKind::SwiftPackage
                                || can_auto_resolve_xcodeproj_spm(
                                    repo_real,
                                    vcfg,
                                    &args.scheme,
                                    args.untrusted_pr,
                                ));
                        if auto_resolve_ok {
                            selected_engine = "direct";
                            missing_spm = Some((project_kind, missing_identities));
                        } else {
                            selected_engine = auto_fallback_engine();
                            fallback_reason = DirectAutoPreflight::NeedsRemoteSpmResolve {
                                project_kind,
                                missing_identities,
                            }
                            .fallback_reason();
                        }
                    }
                    DirectAutoPreflight::InvalidInput { reason, .. } => {
                        selected_engine = "direct";
                        fallback_reason = Some(reason);
                    }
                    DirectAutoPreflight::Fallback { reason } => {
                        selected_engine = auto_fallback_engine();
                        fallback_reason = Some(reason);
                    }
                }
            }
        }
    }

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
        host_launch: None,
        passed: 0,
        failed: 0,
        skipped: 0,
        flaky: 0,
        executed: 0,
        duration_secs: 0.0,
        duration_seconds: 0.0,
        build_seconds: None,
        run_seconds: None,
        cas_hits: None,
        cas_misses: None,
        remote_cas_pulled: None,
        remote_cas_pull_ms: None,
        remote_cas_pushed: None,
        remote_cas_push_ms: None,
        slim_plan: None,
        simulator: None,
        dry_run: true,
        platform: Some(platform.as_str().to_string()),
        project,
        package,
        would_run,
        selected_filters: initial_filters,
        affected_tests: affected_report,
        flake_report: None,
        slim_suspect: None,
        failures: Vec::new(),
        diagnostics: Vec::new(),
        crashes: Vec::new(),
        pass_result: None,
        swift_testing_ids: BTreeSet::new(),
        cloud_upload: None,
        completeness: Default::default(),
    })
}

pub(super) fn render_test_dry_run_human(args: &TestArgs, rep: &StructuredTestReport) -> String {
    let mut out = String::new();
    out.push_str("xcloom test --dry-run (local): nothing was built or executed\n");
    if let Some(ref eng) = rep.engine {
        out.push_str(&format!("  {:<10} {eng}\n", "engine"));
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
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn standalone_spm_test_dry_run_runs_real_preflight_and_renders_structured_plan() {
        let td = tempfile::tempdir().unwrap();
        let pkg = td.path().join("CalcPkg");
        std::fs::create_dir_all(pkg.join("Sources/Calc")).unwrap();
        std::fs::create_dir_all(pkg.join("Tests/CalcTests")).unwrap();
        std::fs::write(pkg.join("Sources/Calc/Calc.swift"), "public let c = 1\n").unwrap();
        std::fs::write(
            pkg.join("Tests/CalcTests/CalcTests.swift"),
            "import XCTest\nfinal class CalcTests: XCTestCase { func testOne() {} }\n",
        )
        .unwrap();
        std::fs::write(
            pkg.join("Package.swift"),
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "CalcPkg",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "Calc"),
        .testTarget(name: "CalcTests", dependencies: ["Calc"]),
    ]
)
"#,
        )
        .unwrap();

        let cli = crate::Cli::try_parse_from([
            "xcloom",
            "test",
            "--local",
            "--dry-run",
            "--repo",
            pkg.to_str().unwrap(),
            "--filter",
            "CalcTests/testOne",
        ])
        .unwrap();
        let crate::Commands::Test(args) = cli.cmd else {
            panic!("expected Test command");
        };
        let rep = plan_local_test_dry_run(
            &args,
            &pkg,
            None,
            vec!["CalcTests/testOne".to_string()],
            &[DirectTestFilterSpec::filter("CalcTests/testOne")],
            None,
        )
        .unwrap();
        assert!(rep.dry_run);
        if cfg!(target_os = "macos") {
            assert_eq!(rep.engine.as_deref(), Some("direct"));
        } else {
            assert_eq!(rep.engine.as_deref(), Some("swiftpm"));
        }
        assert!(rep.engine_fallback_reason.is_none());
        assert_eq!(rep.platform.as_deref(), Some("macos"));
        assert_eq!(rep.package.as_deref(), Some("Package.swift"));
        assert_eq!(rep.selected_filters, vec!["CalcTests/testOne"]);
        assert!(!rep.would_run.is_empty());

        let text = render_test_dry_run_human(&args, &rep);
        if cfg!(target_os = "macos") {
            assert!(text.contains("engine     direct"), "{text}");
        } else {
            assert!(text.contains("engine     swiftpm"), "{text}");
        }
        assert!(text.contains("platform   macos"), "{text}");
        assert!(text.contains("package    Package.swift"), "{text}");
        assert!(text.contains("CalcTests/testOne"), "{text}");
        assert!(text.contains("would run:"), "{text}");

        // Package without testTarget reports fallback to swiftpm explicitly.
        std::fs::write(
            pkg.join("Package.swift"),
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "CalcPkg",
    platforms: [.macOS(.v14)],
    targets: [.target(name: "Calc")]
)
"#,
        )
        .unwrap();
        let rep_fb = plan_local_test_dry_run(&args, &pkg, None, Vec::new(), &[], None).unwrap();
        assert_eq!(rep_fb.engine.as_deref(), Some("swiftpm"));
        if cfg!(target_os = "macos") {
            assert!(
                rep_fb
                    .engine_fallback_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("no testTarget")),
                "expected no testTarget fallback reason, got: {:?}",
                rep_fb.engine_fallback_reason
            );
        } else {
            assert!(rep_fb.engine_fallback_reason.is_none());
        }

        // Standalone SPM + ios-simulator + --untrusted-pr predicts "swiftpm" matching devux.rs.
        let untrusted_cli = crate::Cli::try_parse_from([
            "xcloom",
            "test",
            "--local",
            "--dry-run",
            "--repo",
            pkg.to_str().unwrap(),
            "--platform",
            "ios-simulator",
            "--untrusted-pr",
        ])
        .unwrap();
        let crate::Commands::Test(untrusted_args) = untrusted_cli.cmd else {
            panic!("expected Test command");
        };
        let rep_untrusted =
            plan_local_test_dry_run(&untrusted_args, &pkg, None, Vec::new(), &[], None).unwrap();
        assert_eq!(rep_untrusted.engine.as_deref(), Some("swiftpm"));
    }

    #[test]
    fn dry_run_preserves_strict_only_testing_fallback_parity() {
        use clap::Parser;
        let td = tempfile::tempdir().unwrap();
        let pkg = td.path().join("StrictPkg");
        std::fs::create_dir_all(pkg.join("Sources/Calc")).unwrap();
        std::fs::create_dir_all(pkg.join("Tests/CalcTests")).unwrap();
        std::fs::write(pkg.join("Sources/Calc/Calc.swift"), "public let x = 1\n").unwrap();
        std::fs::write(
            pkg.join("Tests/CalcTests/CalcTests.swift"),
            "import XCTest\nfinal class CalcTests: XCTestCase { func testA() {} }\n",
        )
        .unwrap();
        std::fs::write(
            pkg.join("Package.swift"),
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "StrictPkg",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "Calc"),
        .testTarget(name: "CalcTests", dependencies: ["Calc"]),
    ]
)
"#,
        )
        .unwrap();

        let cli = crate::Cli::try_parse_from([
            "xcloom",
            "test",
            "--local",
            "--dry-run",
            "--repo",
            pkg.to_str().unwrap(),
            "--only-testing",
            "NonExistentTarget/testFoo",
        ])
        .unwrap();
        let crate::Commands::Test(args) = cli.cmd else {
            panic!("expected Test command");
        };
        let strict_specs = vec![DirectTestFilterSpec::only_testing(
            "NonExistentTarget/testFoo",
        )];
        let rep = plan_local_test_dry_run(
            &args,
            &pkg,
            None,
            vec!["NonExistentTarget/testFoo".to_string()],
            &strict_specs,
            None,
        )
        .unwrap();
        // Strict `--only-testing` targeting an unknown target must NOT claim direct eligibility
        // if real execution would fall back or fail on it.
        if cfg!(target_os = "macos") {
            assert_eq!(
                rep.engine.as_deref(),
                Some("swiftpm"),
                "strict --only-testing miss must fall back identically to real execution: {rep:?}"
            );
        }
    }
}
