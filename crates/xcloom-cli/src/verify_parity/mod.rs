//! Thin CLI adapter for `xcloom verify parity --fast | --full`.
//!
//! All signing alignment, `xcodebuild` reference runners, artifact/symbolication parity
//! evaluation, verdict classification, and deterministic privacy-safe redaction live canonically
//! in [`xcloom_pack::verify_parity`]. This file owns CLI flags, build-flow glue, and terminal
//! report rendering.

#[cfg(test)]
mod tests;

use crate::args::{BuildArgs, PlatformValueParser, SigningInputs};
use crate::build_flow::{build_status_is_success_for_wait, run_build_flow};
use crate::output::{CliError, Output};
use crate::project_detect::{choose_scheme, find_container, shared_scheme_names, ContainerKind};
use anyhow::{Context, Result};
use clap::Args;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_core::toolchain::{resolve_xcode_install, ToolchainSelectionPolicy};
use xcloom_direct::{
    classify_setting_ownership, inspect_direct_parity_preflight, DirectParityInspectReport,
    DirectParityInspectRequest, SettingOwnershipBucket,
};
use xcloom_pack::verify_parity::redact::{
    collect_profile_and_plist_ids_into_ctx, collect_sensitive_settings_into_ctx,
    redact_parity_report, write_redacted_report_atomic, RedactionContext,
};
use xcloom_pack::verify_parity::signing::{
    apply_lhs_signing, load_matched_keychainless_signing_context,
    load_project_entitlements_by_bundle_id, plan_full_signing_alignment, FullSigningAlignment,
    LhsSigningRequest, MatchedSigningInput,
};
use xcloom_pack::verify_parity::{
    classify_parity_failure, collect_activity_log_coverage, compute_claims_full_equivalence,
    diff_direct_vs_xcodebuild_settings, evaluate_artifact_parity, evaluate_symbolication_parity,
    find_archived_app, run_native_xcodebuild_archive, run_native_xcodebuild_build,
    run_show_build_settings, ArtifactParityDimension, CompilerSettingsAndPlanDimension,
    SymbolicationParityDimension, VerifyParityReport, XcodebuildParityTarget,
    NATIVE_BUILD_DEBUG_DYLIB_NORMALIZATION_NOTE, SIGNING_ALIGNMENT_UNAVAILABLE_CODE,
};

/// CLI arguments for `xcloom verify parity`.
#[derive(Args, Clone, Debug)]
pub struct VerifyParityArgs {
    /// Repository directory to inspect or build
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Explicit `.xcodeproj` path (overrides auto-detection)
    #[arg(long, value_name = "PATH", conflicts_with = "workspace")]
    pub project: Option<PathBuf>,
    /// Explicit `.xcworkspace` path (overrides auto-detection)
    #[arg(long, value_name = "PATH", conflicts_with = "project")]
    pub workspace: Option<PathBuf>,
    /// Xcode scheme to verify (auto-detected from `.xcloom.json` or container when omitted)
    #[arg(long, value_name = "NAME")]
    pub scheme: Option<String>,
    /// Build configuration (default: `Release` with `--archive`, else `.xcloom.json` or `Debug`)
    #[arg(long, value_name = "CONFIG")]
    pub configuration: Option<String>,
    /// Target platform: ios, ios-simulator, macos, visionos, tvos, or watchos
    #[arg(long, value_parser = PlatformValueParser)]
    pub platform: Option<String>,
    /// Required Xcode version (e.g. `27.2`)
    #[arg(long, value_name = "VERSION")]
    pub xcode: Option<String>,
    /// Fast seconds-level preview (`parity_level: "fast_preview"`, never claims full equivalence; default)
    #[arg(long, conflicts_with = "full")]
    pub fast: bool,
    /// Full 4-dimensional build/artifact/symbolication parity (Direct vs two-run native `xcodebuild` self-diff baseline)
    #[arg(long, conflicts_with = "fast")]
    pub full: bool,
    /// Verify full `.xcarchive` Release parity in `--full` mode (default: `.app` bundle parity)
    #[arg(long)]
    pub archive: bool,
    /// Write a deterministically redacted privacy-safe JSON parity report to `<FILE>`
    #[arg(long = "redact-report", value_name = "FILE")]
    pub redact_report: Option<PathBuf>,
    /// Pre-seeded SwiftPM SourcePackages directory (checkouts/ and artifacts/)
    #[arg(long = "cloned-source-packages-dir", value_name = "DIR")]
    pub cloned_source_packages_dir: Option<PathBuf>,
    /// Evaluate under untrusted-PR restrictions (disallows repo scripts/plugins/macros)
    #[arg(long = "untrusted-pr")]
    pub untrusted_pr: bool,
    #[command(flatten)]
    pub signing: SigningInputs,
    /// Provisioning profile (.mobileprovision / .provisionprofile) for device/archive signing
    #[arg(long)]
    pub profile: Option<PathBuf>,
    /// Extension provisioning profile(s) (repeatable)
    #[arg(long = "extension-profile")]
    pub extension_profile: Vec<PathBuf>,
    /// Apple Developer Team ID
    #[arg(long = "team-id")]
    pub team_id: Option<String>,
    /// Inspect ad-hoc unsigned device output without a signing certificate
    #[arg(long = "adhoc-inspect")]
    pub adhoc_inspect: bool,
    /// Print the parity verification report as JSON
    #[arg(long)]
    pub json: bool,
}

struct ResolvedParityTarget {
    repo_real: PathBuf,
    vcfg: Option<XCLoomRepoConfig>,
    explicit_project: Option<PathBuf>,
    container_flag: Option<(&'static str, PathBuf)>,
    scheme: String,
    configuration: String,
    platform: ApplePlatform,
    mode: &'static str,
    developer_dir: Option<PathBuf>,
    cache_dir: PathBuf,
    has_direct_device_signing: bool,
    untrusted_pr: bool,
}

impl ResolvedParityTarget {
    fn as_xcodebuild_target(&self) -> XcodebuildParityTarget<'_> {
        XcodebuildParityTarget {
            repo_real: &self.repo_real,
            container_flag: self
                .container_flag
                .as_ref()
                .map(|(flag, path)| (*flag, path.as_path())),
            scheme: &self.scheme,
            configuration: &self.configuration,
            platform: self.platform,
            developer_dir: self.developer_dir.as_deref(),
        }
    }
}

fn resolve_parity_target(args: &VerifyParityArgs) -> Result<ResolvedParityTarget> {
    if !args.repo.exists() {
        return Err(CliError::err(
            "repo_not_found",
            format!("repository path does not exist: {}", args.repo.display()),
        ));
    }
    let repo_real = fs::canonicalize(&args.repo).unwrap_or_else(|_| args.repo.clone());
    let vcfg = XCLoomRepoConfig::load_optional(&repo_real)?;

    let explicit_project = args.workspace.as_ref().or(args.project.as_ref()).map(|p| {
        if p.is_absolute() {
            p.clone()
        } else {
            repo_real.join(p)
        }
    });

    let container_flag = if let Some(ref ws) = args.workspace {
        let p = if ws.is_absolute() {
            ws.clone()
        } else {
            repo_real.join(ws)
        };
        Some(("-workspace", p))
    } else if let Some(ref proj) = args.project {
        let p = if proj.is_absolute() {
            proj.clone()
        } else {
            repo_real.join(proj)
        };
        Some(("-project", p))
    } else if let Some(ref cfg) = vcfg
        && !cfg.workspace.trim().is_empty()
    {
        Some(("-workspace", repo_real.join(cfg.workspace.trim())))
    } else if let Some(ref cfg) = vcfg
        && !cfg.project.trim().is_empty()
    {
        Some(("-project", repo_real.join(cfg.project.trim())))
    } else {
        find_container(&repo_real).map(|c| {
            let flag = match c.kind {
                ContainerKind::Workspace => "-workspace",
                ContainerKind::Project => "-project",
            };
            (flag, c.path)
        })
    };

    let mode = if args.archive { "archive" } else { "build" };
    let effective_untrusted_pr = args.untrusted_pr || xcloom_core::config::is_untrusted_pr_env();
    let cache_dir = xcloom_core::cache_root::cache_root();
    fs::create_dir_all(&cache_dir).ok();

    let has_explicit_signing = args.signing.p12.is_some()
        || (args.signing.cert.is_some() && args.signing.key.is_some())
        || args.adhoc_inspect;

    let raw_platform = args
        .platform
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            vcfg.as_ref()
                .map(|c| c.platform.as_str())
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or("");
    let platform = xcloom_worker::resolve_local_build_platform(
        raw_platform,
        vcfg.as_ref().map(|c| c.platform.as_str()),
        mode,
        has_explicit_signing || args.profile.is_some(),
        Some(&repo_real),
    )?;

    let configuration = args
        .configuration
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            vcfg.as_ref()
                .map(|c| c.configuration.resolve(mode))
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| {
            if args.archive {
                "Release".to_string()
            } else {
                "Debug".to_string()
            }
        });

    let scheme = args
        .scheme
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            vcfg.as_ref()
                .map(|c| c.scheme.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            find_container(&repo_real)
                .and_then(|c| choose_scheme(&shared_scheme_names(&c), c.stem()).ok())
                .map(|s| s.scheme)
        })
        .unwrap_or_default();

    let check_store_cache =
        (platform == ApplePlatform::Ios && mode == "build") || mode == "archive";
    let has_direct_device_signing = crate::dry_run::resolve_direct_device_signing_available(
        &crate::dry_run::DirectSigningProbeInput {
            cache_base: &cache_dir,
            repo_real: &repo_real,
            vcfg: vcfg.as_ref(),
            scheme: &scheme,
            configuration: &configuration,
            platform,
            mode,
            team_id: args.team_id.as_deref().unwrap_or(""),
            untrusted_pr: effective_untrusted_pr,
            has_explicit_signing,
            check_store_cache,
        },
    );

    let xcode_req = args
        .xcode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            vcfg.as_ref()
                .map(|c| c.xcode.trim())
                .filter(|s| !s.is_empty())
        });
    let developer_dir = if let Some(req) = xcode_req {
        let policy = if args.archive {
            ToolchainSelectionPolicy::ReleaseAppStore
        } else {
            ToolchainSelectionPolicy::Development
        };
        let resolved = resolve_xcode_install(Some(&repo_real), Some(req), policy)?;
        Some(resolved.developer_dir)
    } else {
        std::env::var_os("DEVELOPER_DIR").map(PathBuf::from)
    };

    Ok(ResolvedParityTarget {
        repo_real,
        vcfg,
        explicit_project,
        container_flag,
        scheme,
        configuration,
        platform,
        mode,
        developer_dir,
        cache_dir,
        has_direct_device_signing,
        untrusted_pr: effective_untrusted_pr,
    })
}

fn default_activity_log_search_roots(
    cache_dir: &Path,
    repo_real: &Path,
    untrusted_pr: bool,
) -> Vec<PathBuf> {
    let local_dd =
        xcloom_worker::default_local_derived_data_dir(cache_dir, repo_real, untrusted_pr);
    let mut roots = vec![
        local_dd,
        cache_dir.join("local-dd"),
        cache_dir.join("derived-data"),
        cache_dir.join("warm-slots"),
    ];
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        roots.push(
            PathBuf::from(home)
                .join("Library")
                .join("Developer")
                .join("Xcode")
                .join("DerivedData"),
        );
    }
    roots
}

fn build_args_for_parity(
    args: &VerifyParityArgs,
    target: &ResolvedParityTarget,
    engine: &str,
    archive_out: Option<PathBuf>,
    out_ipa: Option<PathBuf>,
    cloned_sp_dir: Option<PathBuf>,
) -> BuildArgs {
    let mut ba = BuildArgs {
        repo: target.repo_real.display().to_string(),
        git_ref: "HEAD".to_string(),
        scheme: target.scheme.clone(),
        platform: target.platform.as_str().to_string(),
        configuration: target.configuration.clone(),
        xcode: args.xcode.clone().unwrap_or_default(),
        team_id: args.team_id.clone().unwrap_or_default(),
        local: true,
        dirty: true,
        no_warm_slots: true,
        engine: Some(engine.to_string()),
        p12: args.signing.p12.clone(),
        p12_password_env: args.signing.p12_password_env.clone(),
        cert: args.signing.cert.clone(),
        key: args.signing.key.clone(),
        chain: args.signing.chain.clone(),
        profile: args.profile.clone(),
        extension_profile: args.extension_profile.clone(),
        adhoc_inspect: args.adhoc_inspect,
        archive_out,
        overwrite: true,
        xcode_archive: args.archive && engine == "xcodebuild",
        untrusted_pr: target.untrusted_pr,
        cloned_source_packages_dir: cloned_sp_dir,
        json: true,
        ..BuildArgs::default()
    };
    if let Some(ipa) = out_ipa {
        ba.out = ipa.display().to_string();
    }
    ba
}

fn build_redaction_context(
    args: &VerifyParityArgs,
    target: &ResolvedParityTarget,
    inspect: &DirectParityInspectReport,
    xb_settings: &BTreeMap<String, BTreeMap<String, String>>,
    extra_paths: &[PathBuf],
) -> RedactionContext {
    let mut ctx = RedactionContext {
        repo_paths: vec![args.repo.clone(), target.repo_real.clone()],
        extra_paths: extra_paths.to_vec(),
        team_ids: BTreeSet::new(),
        bundle_ids: BTreeSet::new(),
        target_names: BTreeSet::new(),
        scheme_name: (!target.scheme.is_empty()).then(|| target.scheme.clone()),
        extra_literals: BTreeSet::new(),
    };
    ctx.extra_paths.push(target.cache_dir.clone());
    if let Some(ref tid) = args.team_id
        && !tid.trim().is_empty()
    {
        ctx.team_ids.insert(tid.trim().to_string());
    }
    if let Some(ref cfg) = target.vcfg {
        if !cfg.team_id.trim().is_empty() {
            ctx.team_ids.insert(cfg.team_id.trim().to_string());
        }
        if !cfg.name.trim().is_empty() {
            ctx.extra_literals.insert(cfg.name.trim().to_string());
        }
    }
    let profile_paths: Vec<PathBuf> = args
        .profile
        .iter()
        .chain(args.extension_profile.iter())
        .cloned()
        .collect();
    collect_sensitive_settings_into_ctx(&inspect.evaluated_settings_by_target, &mut ctx);
    collect_sensitive_settings_into_ctx(xb_settings, &mut ctx);
    collect_profile_and_plist_ids_into_ctx(
        &profile_paths,
        &target.repo_real,
        &inspect.evaluated_settings_by_target,
        &mut ctx,
    );
    ctx
}

/// Entrypoint for `xcloom verify parity`.
pub async fn run_verify_parity_cmd(args: VerifyParityArgs, out: Output) -> Result<()> {
    let as_json = out.json_with(args.json);
    let full_mode = args.full;
    let target = resolve_parity_target(&args)?;
    let xb_target = target.as_xcodebuild_target();

    let scratch_parent = target.cache_dir.join("verify-parity-work");
    fs::create_dir_all(&scratch_parent)?;
    let scratch_dir = tempfile::tempdir_in(&scratch_parent)
        .context("creating isolated verify-parity scratch directory")?;
    let show_settings_dd = scratch_dir.path().join("show-build-settings-dd");

    let cloned_sp_dirs: Vec<PathBuf> = args.cloned_source_packages_dir.iter().cloned().collect();
    let extra_settings = crate::dry_run::resolve_direct_extra_build_settings(
        target.vcfg.as_ref(),
        target.mode,
        args.team_id.as_deref().unwrap_or(""),
    );
    let inspect = inspect_direct_parity_preflight(&DirectParityInspectRequest {
        repo_real: &target.repo_real,
        vcfg: target.vcfg.as_ref(),
        scheme: &target.scheme,
        platform: target.platform,
        configuration: &target.configuration,
        mode: target.mode,
        untrusted_pr: target.untrusted_pr,
        has_direct_device_signing: target.has_direct_device_signing,
        cloned_source_packages_dirs: &cloned_sp_dirs,
        developer_dir: target.developer_dir.as_deref(),
        project_path: target.explicit_project.as_deref(),
        cache_dir: Some(&target.cache_dir),
        extra_build_settings: &extra_settings,
    })?;

    if inspect.project_kind == "unknown" {
        return Err(CliError::err(
            "project_not_found",
            format!(
                "no Xcode project, workspace, XcodeGen spec, or Swift package found under {}",
                target.repo_real.display()
            ),
        ));
    }

    let (show_status, show_err, xb_settings) =
        run_show_build_settings(&xb_target, &show_settings_dd);
    let setting_diffs = diff_direct_vs_xcodebuild_settings(
        &inspect.evaluated_settings_by_target,
        &xb_settings,
        |key| {
            let (bucket, _) = classify_setting_ownership(key);
            matches!(
                bucket,
                SettingOwnershipBucket::Modeled
                    | SettingOwnershipBucket::Indirect
                    | SettingOwnershipBucket::Guarded
            )
            .then_some(bucket)
        },
    );

    let mut activity_log_coverage = collect_activity_log_coverage(
        &default_activity_log_search_roots(
            &target.cache_dir,
            &target.repo_real,
            target.untrusted_pr,
        ),
        Some(&target.repo_real),
        &inspect.build_order_targets,
    );

    let mut notes = Vec::new();
    let mut extra_redaction_paths = vec![scratch_dir.path().to_path_buf()];
    let mut artifact_parity: Option<ArtifactParityDimension> = None;
    let mut symbolication_parity: Option<SymbolicationParityDimension> = None;
    let mut ok = inspect.invalid_input_kind.is_none() && show_status != "failed";

    if !full_mode {
        notes.push(
            "fast preview compares Direct Engine preflight/setting ownership against `xcodebuild -showBuildSettings -json` and opportunistic local `.xcactivitylog` driver lines; run `--full` for 4-dimensional build, artifact, and symbolication equivalence".to_string(),
        );
    } else if ok {
        if target.scheme.trim().is_empty() {
            return Err(CliError::err(
                "scheme_not_detected",
                "unable to resolve scheme for `xcloom verify parity --full`; pass --scheme <NAME>",
            ));
        }

        let has_explicit_signing_and_profile = (args.signing.p12.is_some()
            || (args.signing.cert.is_some() && args.signing.key.is_some()))
            && args.profile.is_some();
        let signing_alignment = plan_full_signing_alignment(
            target.platform,
            args.archive,
            args.adhoc_inspect,
            target.has_direct_device_signing,
            has_explicit_signing_and_profile,
        )
        .map_err(|msg| CliError::err(SIGNING_ALIGNMENT_UNAVAILABLE_CODE, msg))?;
        let matched_signing_ctx =
            if signing_alignment == FullSigningAlignment::MatchedKeychainlessSigning {
                let signing_input = MatchedSigningInput {
                    p12: args.signing.p12.as_deref(),
                    p12_password_env: &args.signing.p12_password_env,
                    cert: args.signing.cert.as_deref(),
                    key: args.signing.key.as_deref(),
                    chain: args.signing.chain.as_deref(),
                    profile: args.profile.as_deref(),
                    extension_profiles: &args.extension_profile,
                    explicit_team_id: args.team_id.as_deref(),
                    config_team_id: target.vcfg.as_ref().map(|c| c.team_id.as_str()),
                };
                Some(
                    load_matched_keychainless_signing_context(&signing_input).map_err(|e| {
                        CliError::err(SIGNING_ALIGNMENT_UNAVAILABLE_CODE, format!("{e:#}"))
                    })?,
                )
            } else {
                None
            };
        let disable_xb_codesign = signing_alignment.disable_xcodebuild_codesign();
        let project_entitlements = load_project_entitlements_by_bundle_id(
            &target.repo_real,
            &inspect.evaluated_settings_by_target,
        );

        let xb1_dd = scratch_dir.path().join("xcodebuild-run1-dd");
        let xb2_dd = scratch_dir.path().join("xcodebuild-run2-dd");
        let direct_local_dd = xcloom_worker::default_local_derived_data_dir(
            &target.cache_dir,
            &target.repo_real,
            target.untrusted_pr,
        );
        let shared_sp_dir = args
            .cloned_source_packages_dir
            .clone()
            .unwrap_or_else(|| scratch_dir.path().join("SourcePackages"));
        fs::create_dir_all(&shared_sp_dir)?;
        extra_redaction_paths.push(xb1_dd.clone());
        extra_redaction_paths.push(xb2_dd.clone());
        extra_redaction_paths.push(direct_local_dd.clone());
        extra_redaction_paths.push(shared_sp_dir.clone());

        let adhoc_team_id = args
            .team_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                target
                    .vcfg
                    .as_ref()
                    .map(|c| c.team_id.trim())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("");

        let (xb1_artifact, xb2_artifact, direct_artifact, is_xcarchive) = if args.archive {
            let direct_arch = scratch_dir.path().join("direct.xcarchive");
            let direct_ipa = scratch_dir.path().join("direct.ipa");
            let xb1_arch = run_native_xcodebuild_archive(
                &xb_target,
                &xb1_dd,
                &scratch_dir.path().join("xb-run1.xcarchive"),
                Some(&shared_sp_dir),
                args.cloned_source_packages_dir.is_some(),
                disable_xb_codesign,
            )?;
            let xb2_arch = run_native_xcodebuild_archive(
                &xb_target,
                &xb2_dd,
                &scratch_dir.path().join("xb-run2.xcarchive"),
                Some(&shared_sp_dir),
                true,
                disable_xb_codesign,
            )?;
            let run1_cov = collect_activity_log_coverage(
                std::slice::from_ref(&xb1_dd),
                None,
                &inspect.build_order_targets,
            );
            if run1_cov.log_found {
                activity_log_coverage = run1_cov;
            }
            if signing_alignment != FullSigningAlignment::NativeDefault {
                for (arch_path, xb_dd) in [(&xb1_arch, &xb1_dd), (&xb2_arch, &xb2_dd)] {
                    let app = find_archived_app(arch_path)?;
                    apply_lhs_signing(
                        &app,
                        &LhsSigningRequest {
                            alignment: signing_alignment,
                            matched_ctx: matched_signing_ctx.as_ref(),
                            derived_data_dir: xb_dd,
                            configuration: &target.configuration,
                            platform: target.platform,
                            adhoc_team_id,
                            project_entitlements: &project_entitlements,
                        },
                    )
                    .map_err(|e| {
                        CliError::err(
                            SIGNING_ALIGNMENT_UNAVAILABLE_CODE,
                            format!("failed to align LHS archive signing: {e:#}"),
                        )
                    })?;
                }
            }
            let sp_for_direct = if shared_sp_dir.join("checkouts").is_dir()
                || shared_sp_dir.join("artifacts").is_dir()
            {
                Some(shared_sp_dir.clone())
            } else {
                args.cloned_source_packages_dir.clone()
            };
            let direct_args = build_args_for_parity(
                &args,
                &target,
                "direct",
                Some(direct_arch.clone()),
                Some(direct_ipa),
                sp_for_direct,
            );
            let direct_doc = Box::pin(run_build_flow(&direct_args, "archive")).await?;
            if !build_status_is_success_for_wait(direct_doc["status"].as_str().unwrap_or(""), false)
                || direct_doc["ok"].as_bool() == Some(false)
            {
                ok = false;
                notes.push(format!(
                    "Direct Engine archive failed: {}",
                    direct_doc["error_summary"]
                        .as_str()
                        .or_else(|| direct_doc["error"]["message"].as_str())
                        .unwrap_or("unknown error")
                ));
                (xb1_arch, xb2_arch, PathBuf::new(), true)
            } else {
                (xb1_arch, xb2_arch, direct_arch, true)
            }
        } else {
            notes.push(NATIVE_BUILD_DEBUG_DYLIB_NORMALIZATION_NOTE.to_string());
            let xb1_app = run_native_xcodebuild_build(
                &xb_target,
                &xb1_dd,
                Some(&shared_sp_dir),
                args.cloned_source_packages_dir.is_some(),
                disable_xb_codesign,
            )?;
            let xb2_app = run_native_xcodebuild_build(
                &xb_target,
                &xb2_dd,
                Some(&shared_sp_dir),
                true,
                disable_xb_codesign,
            )?;
            if signing_alignment != FullSigningAlignment::NativeDefault {
                for (app_path, xb_dd) in [(&xb1_app, &xb1_dd), (&xb2_app, &xb2_dd)] {
                    apply_lhs_signing(
                        app_path,
                        &LhsSigningRequest {
                            alignment: signing_alignment,
                            matched_ctx: matched_signing_ctx.as_ref(),
                            derived_data_dir: xb_dd,
                            configuration: &target.configuration,
                            platform: target.platform,
                            adhoc_team_id,
                            project_entitlements: &project_entitlements,
                        },
                    )
                    .map_err(|e| {
                        CliError::err(
                            SIGNING_ALIGNMENT_UNAVAILABLE_CODE,
                            format!("failed to align LHS app signing: {e:#}"),
                        )
                    })?;
                }
            }
            let run1_cov = collect_activity_log_coverage(
                std::slice::from_ref(&xb1_dd),
                None,
                &inspect.build_order_targets,
            );
            if run1_cov.log_found {
                activity_log_coverage = run1_cov;
            }
            let sp_for_direct = if shared_sp_dir.join("checkouts").is_dir()
                || shared_sp_dir.join("artifacts").is_dir()
            {
                Some(shared_sp_dir.clone())
            } else {
                args.cloned_source_packages_dir.clone()
            };
            let direct_args =
                build_args_for_parity(&args, &target, "direct", None, None, sp_for_direct);
            let direct_doc = Box::pin(run_build_flow(&direct_args, "build")).await?;
            let direct_ok = build_status_is_success_for_wait(
                direct_doc["status"].as_str().unwrap_or(""),
                false,
            ) && direct_doc["ok"].as_bool() != Some(false);
            let direct_app = direct_doc["app_path"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            match (direct_ok, direct_app) {
                (true, Some(app)) if app.exists() => {
                    extra_redaction_paths.push(app.clone());
                    (xb1_app, xb2_app, app, false)
                }
                _ => {
                    ok = false;
                    notes.push(format!(
                        "Direct Engine build failed: {}",
                        direct_doc["error_summary"]
                            .as_str()
                            .or_else(|| direct_doc["error"]["message"].as_str())
                            .unwrap_or("no app_path returned")
                    ));
                    (xb1_app, xb2_app, PathBuf::new(), false)
                }
            }
        };

        if ok && direct_artifact.exists() {
            let art_dim = evaluate_artifact_parity(
                &xb1_artifact,
                &xb2_artifact,
                &direct_artifact,
                is_xcarchive,
                signing_alignment.verify_codesign(),
            )?;
            if !art_dim.equivalent {
                ok = false;
            }
            artifact_parity = Some(art_dim);

            let mut forbidden_rhs_paths = vec![
                direct_local_dd.display().to_string(),
                scratch_dir.path().display().to_string(),
            ];
            if let Ok(canon_dd) = fs::canonicalize(&direct_local_dd) {
                let s = canon_dd.display().to_string();
                if !forbidden_rhs_paths.contains(&s) {
                    forbidden_rhs_paths.push(s);
                }
            }
            let sym_dim = evaluate_symbolication_parity(
                &xb1_artifact,
                &direct_artifact,
                is_xcarchive,
                &forbidden_rhs_paths,
            );
            if !sym_dim.ok {
                ok = false;
            }
            symbolication_parity = Some(sym_dim);
        }
    }

    let claims_full_equivalence = compute_claims_full_equivalence(
        full_mode,
        &show_status,
        artifact_parity.as_ref(),
        symbolication_parity.as_ref(),
    );
    if full_mode && !claims_full_equivalence {
        notes.push(
            "claims_full_equivalence is false because one or more of the 4 parity dimensions did not run with non-zero coverage (for example Debug dwarf builds emit no .dSYM bundles; pass --configuration Release or --archive)".to_string(),
        );
    }

    let failure = classify_parity_failure(
        full_mode,
        inspect
            .invalid_input_kind
            .map(|_| inspect.fallback_reason.as_deref()),
        &show_status,
        artifact_parity.as_ref(),
        symbolication_parity.as_ref(),
        claims_full_equivalence,
        ok,
    );

    let mut report = VerifyParityReport {
        ok,
        parity_level: if full_mode {
            "full_4d".to_string()
        } else {
            "fast_preview".to_string()
        },
        claims_full_equivalence,
        repo: target.repo_real.display().to_string(),
        scheme: target.scheme.clone(),
        configuration: target.configuration.clone(),
        platform: target.platform.as_str().to_string(),
        project_kind: inspect.project_kind.clone(),
        resolved_project_path: inspect.resolved_project_path.clone(),
        direct_eligible: inspect.direct_eligible,
        fallback_reason: inspect.fallback_reason.clone(),
        xcode_spec_status: inspect.xcode_spec_status.clone(),
        build_order_targets: inspect.build_order_targets.clone(),
        delegated_targets: inspect.delegated_targets.clone(),
        compiler_settings_and_plan: CompilerSettingsAndPlanDimension {
            show_build_settings_status: show_status,
            show_build_settings_error: show_err,
            setting_ownership: inspect.setting_ownership.clone(),
            ownership_counts: inspect.ownership_counts.clone(),
            setting_diffs,
            activity_log_coverage,
        },
        artifact_parity,
        symbolication_parity,
        fallbacks: if inspect.invalid_input_kind.is_some() {
            Vec::new()
        } else {
            inspect.fallbacks.clone()
        },
        notes,
        redacted_report_path: None,
    };

    if let Some(ref redact_dest) = args.redact_report {
        let rctx = build_redaction_context(
            &args,
            &target,
            &inspect,
            &xb_settings,
            &extra_redaction_paths,
        );
        let redacted = redact_parity_report(&report, &inspect.xcspec_types, &rctx);
        write_redacted_report_atomic(redact_dest, &redacted)?;
        report.redacted_report_path = Some(redact_dest.display().to_string());
    }

    if as_json {
        crate::output::emit_json_report(&report, failure.as_ref().map(|(c, m)| (*c, m.as_str())))?;
    } else {
        print!("{}", format_human_parity_report(&report));
    }

    if let Some((code, msg)) = failure {
        return Err(CliError::err(code, msg));
    }
    Ok(())
}

/// Render a human-readable multi-line parity summary report for terminal output.
pub(crate) fn format_human_parity_report(report: &VerifyParityReport) -> String {
    let mut out = String::new();
    let status = if report.ok { "PASS" } else { "FAIL" };
    let _ = writeln!(
        out,
        "xcloom verify parity [{status}] (level={}, full_equivalence={}, direct_eligible={})",
        report.parity_level, report.claims_full_equivalence, report.direct_eligible
    );
    let _ = writeln!(
        out,
        "  repo={} scheme={} config={} platform={} kind={}",
        report.repo, report.scheme, report.configuration, report.platform, report.project_kind
    );
    let c = &report.compiler_settings_and_plan.ownership_counts;
    let _ = writeln!(
        out,
        "  settings: Modeled={} Indirect={} NoProductEffect={} Guarded={} Unmodeled={} (showBuildSettings={}, diffs={})",
        c.modeled,
        c.indirect,
        c.no_product_effect,
        c.guarded,
        c.unmodeled,
        report.compiler_settings_and_plan.show_build_settings_status,
        report.compiler_settings_and_plan.setting_diffs.len()
    );
    let _ = writeln!(
        out,
        "  activity log: {}",
        report
            .compiler_settings_and_plan
            .activity_log_coverage
            .coverage_summary
    );
    if let Some(ref ap) = report.artifact_parity {
        let _ = writeln!(
            out,
            "  artifact parity ({}): equivalent={} mismatches={} file_list_mismatches={} self_diff_paths={}",
            ap.kind,
            ap.equivalent,
            ap.mismatch_count,
            ap.file_list_mismatch_count,
            ap.self_diff_baseline_paths.len()
        );
    }
    if let Some(ref sp) = report.symbolication_parity {
        let _ = writeln!(
            out,
            "  symbolication parity: status={} ok={} checked_binaries={}",
            sp.status, sp.ok, sp.checked_binaries
        );
        if let Some(ref sk) = sp.skipped_reason {
            let _ = writeln!(out, "    note: {sk}");
        }
    }
    if !report.fallbacks.is_empty() {
        let _ = writeln!(out, "  fallbacks ({}):", report.fallbacks.len());
        for fb in &report.fallbacks {
            let tgt = fb.target.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "    - [{}] ({}, target={}): {} -> {}",
                fb.code,
                fb.attribution.as_str(),
                tgt,
                fb.reason,
                fb.owner_action
            );
        }
    }
    if let Some(ref rp) = report.redacted_report_path {
        let _ = writeln!(out, "  redacted report: {rp}");
    }
    out
}
