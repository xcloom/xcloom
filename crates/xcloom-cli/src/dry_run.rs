//! `--dry-run` plans for `build`, `archive`, `testflight`, `upload-asc` and `record`.
//!
//! Contract shared by every `--dry-run` in this crate: resolve and print what would happen
//! (project, scheme, destination, commands, external changes), then exit with status 0 without
//! building, uploading, contacting a server, or changing any remote state. Local read-only work
//! (reading `.xcloom.json`, listing files, App Store safety gates on an existing artifact) still runs.

use crate::project_detect;
use crate::BuildArgs;
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_direct::{preflight_direct_macos_eligibility_with_cache, DirectAutoPreflight};
use xcloom_worker::LocalBuildEngine;

/// Where a build would run.
pub(crate) enum Execution {
    LocalMac,
    LocalLinux { toolchain_ready: bool },
    Remote { url: String, slot: String },
}

/// Why the plan runs where it does, naming the flag or `.xcloom.json` key that decided it.
fn execution_reason(
    args: &BuildArgs,
    vcfg: Option<&XCLoomRepoConfig>,
    execution: &Execution,
) -> String {
    let repo_slot = vcfg.map(|c| c.slot.as_str()).unwrap_or("");
    let requested = crate::build_flow::remote_request_reason(args, repo_slot);
    match (execution, requested) {
        (Execution::Remote { .. }, Some(why)) => {
            format!("remote because of {why}; pass --local to build on this machine")
        }
        (Execution::Remote { .. }, None) => "remote".into(),
        (_, _) if args.local => "local because of --local".into(),
        (_, Some(why)) => {
            #[cfg(feature = "cloud-server")]
            {
                format!(
                    "local: {why} asks for the cluster, but no usable cluster login is saved (`xcloom login`)"
                )
            }
            #[cfg(not(feature = "cloud-server"))]
            {
                format!(
                    "local: {why} asks for a remote cluster, but no usable cluster URL/token is configured (set XCLOOM_URL / XCLOOM_TOKEN or pass --url / --token)"
                )
            }
        }
        (_, None) => {
            "local: no --remote, --url, --ssh or --slot, and no \"slot\" in .xcloom.json".into()
        }
    }
}

fn non_empty(s: &str) -> Option<&str> {
    let t = s.trim();
    (!t.is_empty()).then_some(t)
}

/// Resolve the exact `.xcloom.json` + CLI `DEVELOPMENT_TEAM` + `XCLOOM_COMPILATION_MODE` extra
/// build settings passed to Direct Engine preflight and builds. Shared by `dry_run` and
/// `verify parity` so both mirror real build settings verbatim.
pub(crate) fn resolve_direct_extra_build_settings(
    vcfg: Option<&XCLoomRepoConfig>,
    mode: &str,
    team_id: &str,
) -> BTreeMap<String, String> {
    let comp_mode_env = std::env::var("XCLOOM_COMPILATION_MODE").ok();
    let mut extra_settings: BTreeMap<String, String> =
        xcloom_worker::resolve_repo_swift_compiler_settings(vcfg, comp_mode_env.as_deref());
    if let Some(cfg) = vcfg {
        for (k, v) in &cfg.build_settings {
            extra_settings.insert(k.clone(), v.clone());
        }
        if mode != "archive" {
            for (k, v) in &cfg.build_only_settings {
                extra_settings.insert(k.clone(), v.clone());
            }
        } else {
            for (k, v) in &cfg.version_placeholders {
                extra_settings.insert(k.clone(), v.clone());
            }
        }
    }
    let team_hint = non_empty(team_id)
        .or_else(|| vcfg.and_then(|c| non_empty(&c.team_id)))
        .unwrap_or("");
    if !team_hint.is_empty() && !extra_settings.contains_key("DEVELOPMENT_TEAM") {
        extra_settings.insert("DEVELOPMENT_TEAM".into(), team_hint.to_string());
    }
    extra_settings
}

/// Check whether Direct Engine device/archive signing material is available from explicit CLI
/// inputs or the local XCLoom provisioning/signing cache. Shared by `dry_run` and `verify parity`.
pub(crate) struct DirectSigningProbeInput<'a> {
    pub cache_base: &'a Path,
    pub repo_real: &'a Path,
    pub vcfg: Option<&'a XCLoomRepoConfig>,
    pub scheme: &'a str,
    pub configuration: &'a str,
    pub platform: ApplePlatform,
    pub mode: &'a str,
    pub team_id: &'a str,
    pub untrusted_pr: bool,
    pub has_explicit_signing: bool,
    pub check_store_cache: bool,
}

pub(crate) fn resolve_direct_device_signing_available(inp: &DirectSigningProbeInput<'_>) -> bool {
    if inp.has_explicit_signing {
        return true;
    }
    if inp.untrusted_pr || !inp.check_store_cache {
        return false;
    }
    let (store_hit, _) = xcloom_worker::probe_local_direct_device_signing(
        inp.cache_base,
        inp.repo_real,
        inp.vcfg,
        inp.scheme,
        inp.configuration,
        inp.platform,
        inp.mode,
        inp.team_id,
    );
    store_hit
}

#[allow(clippy::too_many_arguments)]
fn resolve_local_mac_dry_run_engine(
    args: &BuildArgs,
    mode: &str,
    repo_dir: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    workspace: Option<&str>,
    project: Option<&str>,
    scheme: Option<&str>,
    platform_enum: ApplePlatform,
    configuration: &str,
    notes: &mut Vec<String>,
) -> (Option<&'static str>, Option<String>, Option<Vec<String>>) {
    let requested_engine = xcloom_worker::resolve_local_build_engine(args.engine.as_deref())
        .unwrap_or_else(|e| {
            notes.push(format!("invalid --engine value ({e}); defaulting to auto"));
            LocalBuildEngine::Auto
        });

    let signs = mode == "archive" || mode == "testflight";
    let switches = xcloom_worker::local_pipeline::XcodebuildOnlySwitches {
        mode: mode.to_string(),
        xcode_archive: args.xcode_archive,
        xcode_export: args.xcode_export,
        allow_asc_writes: args.allow_asc_writes,
        prebuilt_ipa: false,
        archive_path: false,
        config_xcode_archive: vcfg.is_some_and(|c| c.uses_xcode_archive()),
        config_xcode_export: vcfg.is_some_and(|c| c.export.uses_xcode_automatic_export()),
    };
    if switches.xcode_archive || (signs && switches.config_xcode_archive) {
        let reason = (requested_engine == LocalBuildEngine::Auto)
            .then(|| xcloom_worker::local_pipeline::xcodebuild_only_reason(&switches))
            .flatten();
        return (Some("xcodebuild"), reason, None);
    }

    match requested_engine {
        LocalBuildEngine::Xcodebuild => return (Some("xcodebuild"), None, None),
        LocalBuildEngine::Direct => return (Some("direct"), None, None),
        LocalBuildEngine::Auto => {}
    }

    if let Some(reason) = xcloom_worker::local_pipeline::xcodebuild_only_reason(&switches) {
        return (Some("xcodebuild"), Some(reason), None);
    }

    let repo_real = std::fs::canonicalize(repo_dir).unwrap_or_else(|_| repo_dir.to_path_buf());
    let cache_base = xcloom_core::cache_root::cache_root();
    let has_explicit_signing =
        args.p12.is_some() || (args.cert.is_some() && args.key.is_some()) || args.adhoc_inspect;
    let check_store_cache = (platform_enum == ApplePlatform::Ios && mode == "build")
        || (mode == "archive"
            && xcloom_worker::local_pipeline::xcodebuild_only_reason(&switches).is_none());
    let has_direct_device_signing =
        resolve_direct_device_signing_available(&DirectSigningProbeInput {
            cache_base: &cache_base,
            repo_real: &repo_real,
            vcfg,
            scheme: scheme.unwrap_or(""),
            configuration,
            platform: platform_enum,
            mode,
            team_id: &args.team_id,
            untrusted_pr: args.untrusted_pr,
            has_explicit_signing,
            check_store_cache,
        });

    let mut extra_dev_args: Vec<String> = Vec::new();
    if let Some(ref xc_req) =
        crate::build_flow::resolve_required_xcode_version(&args.xcode, vcfg, &repo_real)
    {
        let policy = if signs {
            xcloom_core::toolchain::ToolchainSelectionPolicy::ReleaseAppStore
        } else {
            xcloom_core::toolchain::ToolchainSelectionPolicy::Development
        };
        if let Ok(resolved_xc) = xcloom_core::toolchain::resolve_xcode_install(
            Some(&repo_real),
            Some(xc_req.as_str()),
            policy,
        ) {
            extra_dev_args.push(format!(
                "DEVELOPER_DIR={}",
                resolved_xc.developer_dir.display()
            ));
        }
    }
    let (early_dev_dir, xcode_build) = xcloom_worker::resolve_early_xcode_build_and_dev_dir(
        &repo_real,
        vcfg,
        mode,
        &extra_dev_args,
    );

    let mut sp_dirs: Vec<PathBuf> = Vec::new();
    if let Some(ref p) = args.cloned_source_packages_dir {
        sp_dirs.push(p.clone());
    } else if let Ok(raw) = std::env::var("XCLOOM_SPM_SOURCE_PACKAGES_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            sp_dirs.push(PathBuf::from(trimmed));
        }
    }
    let container_args: Vec<String> = match (workspace, project) {
        (Some(w), _) => vec!["-workspace".into(), w.to_string()],
        (None, Some(p)) => vec!["-project".into(), p.to_string()],
        (None, None) => Vec::new(),
    };
    let dd_dir = std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            xcloom_worker::default_local_derived_data_dir(
                &cache_base,
                &repo_real,
                args.untrusted_pr,
            )
        });
    let dd_sp = dd_dir.join("SourcePackages");
    if dd_sp.is_dir() {
        let resolved_path =
            xcloom_worker::worktree_cache::package_resolved_path(&repo_real, &container_args);
        let expected_spm_key = xcloom_worker::worktree_cache::expected_spm_snapshot_key(
            resolved_path.as_deref(),
            &xcode_build,
        )
        .ok()
        .flatten();
        let dd_sp_valid = match expected_spm_key.as_deref() {
            Some(k) => xcloom_worker::worktree_cache::source_packages_matches_key(&dd_dir, k),
            None => true,
        };
        if dd_sp_valid && !sp_dirs.contains(&dd_sp) {
            sp_dirs.push(dd_sp);
        }
    }
    if !args.untrusted_pr
        && let Some(snap) = xcloom_worker::verified_source_packages_snapshot_in(
            &repo_real,
            vcfg,
            &cache_base,
            early_dev_dir.as_deref(),
        )
        && !sp_dirs.contains(&snap)
    {
        sp_dirs.push(snap);
    }
    let extra_settings = resolve_direct_extra_build_settings(vcfg, mode, &args.team_id);
    let project_hint = workspace.or(project).map(|rel| repo_real.join(rel));

    // Strictly read-only preflight (`cache_dir: None`) — zero writes, zero builds.
    let verdict = preflight_direct_macos_eligibility_with_cache(
        &repo_real,
        vcfg,
        scheme.unwrap_or(""),
        platform_enum,
        configuration,
        mode,
        args.untrusted_pr,
        has_direct_device_signing,
        false,
        &sp_dirs,
        early_dev_dir.as_deref(),
        project_hint.as_deref(),
        None,
        &extra_settings,
    );

    match verdict {
        DirectAutoPreflight::Eligible { .. } => (Some("direct"), None, None),
        DirectAutoPreflight::InvalidInput { reason, .. } => {
            notes.push(reason.clone());
            (None, Some(reason), None)
        }
        DirectAutoPreflight::Fallback { reason } => (Some("xcodebuild"), Some(reason), None),
        DirectAutoPreflight::NeedsRemoteSpmResolve {
            project_kind,
            ref missing_identities,
        } => {
            let auto_resolve_enabled = xcloom_worker::direct_auto_resolve_spm_enabled();
            let is_standalone_spm = project_kind == xcloom_direct::LinuxProjectKind::SwiftPackage;
            let has_container = workspace.is_some() || project.is_some();
            if !args.untrusted_pr
                && auto_resolve_enabled
                && (is_standalone_spm || (scheme.is_some() && has_container))
            {
                (Some("direct"), None, Some(missing_identities.clone()))
            } else {
                (Some("xcodebuild"), verdict.fallback_reason(), None)
            }
        }
    }
}

/// Builds the dry-run plan for `build` / `archive` / `testflight`.
pub(crate) fn build_plan(
    args: &BuildArgs,
    mode: &str,
    repo_dir: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    execution: &Execution,
) -> Result<Value> {
    let mut notes: Vec<String> = Vec::new();

    let detection = project_detect::detect_project(repo_dir);
    let detected = detection.search.container.clone();
    let (workspace, project) = match vcfg {
        Some(c) if non_empty(&c.workspace).is_some() || non_empty(&c.project).is_some() => (
            non_empty(&c.workspace).map(String::from),
            non_empty(&c.project).map(String::from),
        ),
        _ => match &detected {
            Some(c) if c.kind == project_detect::ContainerKind::Workspace => {
                (Some(c.rel.clone()), None)
            }
            Some(c) => (None, Some(c.rel.clone())),
            None => (None, None),
        },
    };
    // An XcodeGen spec without a generated project: the direct engine reads project.yml itself.
    let xcodegen_spec = workspace.is_none()
        && project.is_none()
        && detection.generator == Some(project_detect::XCODEGEN);
    let standalone_spm = workspace.is_none()
        && project.is_none()
        && detection.generator.is_none()
        && xcloom_direct::dir_has_any_spm_manifest(repo_dir);
    let package = standalone_spm.then(|| "Package.swift".to_string());
    let spec = xcodegen_spec.then(|| project_detect::XCODEGEN.spec.to_string());

    let (scheme, scheme_source) = if let Some(s) = non_empty(&args.scheme) {
        (Some(s.to_string()), "flag")
    } else if let Some(s) = vcfg.and_then(|c| non_empty(&c.scheme)) {
        (Some(s.to_string()), ".xcloom.json")
    } else if let Some(c) = &detected {
        let shared = project_detect::shared_scheme_names(c);
        match project_detect::choose_scheme(&shared, c.stem()) {
            Ok(choice) if !choice.guessed => (Some(choice.scheme), "shared_scheme_file"),
            _ => {
                notes.push("scheme not resolved without running `xcodebuild -list`; the build detects it at run time (pass --scheme to fix it)".into());
                (None, "unresolved")
            }
        }
    } else if standalone_spm {
        (None, "package_manifest")
    } else if xcodegen_spec {
        let targets = project_detect::xcodegen_app_targets(repo_dir);
        match targets.as_slice() {
            [only] => (Some(only.clone()), "project.yml application target"),
            _ => {
                notes.push(format!(
                    "project.yml lists {} application targets this plan can read; the build picks the scheme at run time (pass --scheme to fix it)",
                    targets.len()
                ));
                (None, "unresolved")
            }
        }
    } else {
        (None, "unresolved")
    };
    if workspace.is_none() && project.is_none() && !standalone_spm && !xcodegen_spec {
        notes.push(format!(
            "no .xcworkspace/.xcodeproj found locally ({})",
            project_detect::searched_description(repo_dir)
        ));
    }

    let has_explicit_device_signing = args.p12.is_some()
        || (args.cert.is_some() && args.key.is_some())
        || args.profile.is_some()
        || args.adhoc_inspect;
    let local_platform_enum = matches!(execution, Execution::LocalMac)
        .then(|| {
            xcloom_worker::resolve_local_build_platform(
                &args.platform,
                vcfg.map(|c| c.platform.as_str()),
                mode,
                has_explicit_device_signing,
                Some(repo_dir),
            )
        })
        .transpose()?;
    let platform = match local_platform_enum {
        Some(p) => Some(p.as_str().to_string()),
        None => non_empty(&args.platform)
            .map(String::from)
            .or_else(|| vcfg.and_then(|c| non_empty(&c.platform)).map(String::from)),
    };
    let config_project_hint = workspace
        .as_deref()
        .or(project.as_deref())
        .map(|rel| repo_dir.join(rel));
    let configuration = xcloom_worker::resolve_local_configuration_for_project(
        non_empty(&args.configuration),
        mode,
        vcfg,
        repo_dir,
        scheme.as_deref(),
        config_project_hint.as_deref(),
    );
    let xcode = non_empty(&args.xcode).map(String::from).or_else(|| {
        vcfg.and_then(|c| c.xcode_version.as_deref().and_then(non_empty))
            .map(String::from)
    });
    let generator = vcfg
        .and_then(|c| non_empty(&c.project_generator))
        .map(String::from);
    let container_flag = match (&workspace, &project) {
        (Some(w), _) => format!(" -workspace {w}"),
        (None, Some(p)) => format!(" -project {p}"),
        _ => String::new(),
    };
    let scheme_txt = scheme
        .clone()
        .unwrap_or_else(|| "<detected at build time>".into());
    let signs = mode == "archive" || mode == "testflight";
    // `xcodebuild archive` runs only with --xcode-archive or `archive_strategy: xcode-archive`;
    // otherwise an archive is a build plus XCLoom's post-build assembly.
    let xcode_archive =
        signs && (args.xcode_archive || vcfg.is_some_and(|c| c.uses_xcode_archive()));
    let out_ipa = non_empty(&args.out).map(String::from);

    // Without --allow-asc-writes a TestFlight run never uploads. Where it stops mirrors the real
    // run: on a Mac right after the project generator (`run_local_xcodebuild_branch`), on Linux
    // after the build and checks (`finalize_linux_local_build_and_upload`), and on a cluster the
    // signing worker rejects the job (`resolve_remote_asc_policy`).
    let testflight_blocked = mode == "testflight" && !args.allow_asc_writes;
    // Where that real run stops: the plan still lists every step, with this marker in front of
    // the first one the run would not reach.
    let mut stop: Option<(usize, String, &'static str)> = None;

    let mut steps: Vec<String> = Vec::new();
    let mut external: Vec<String> = Vec::new();
    let mut selected_engine: Option<&'static str> = None;
    let mut fallback_reason: Option<String> = None;
    let execution_name = match execution {
        Execution::LocalMac => {
            if let Some(g) = &generator {
                steps.push(format!(
                    "run `{g}` to regenerate the Xcode project, unless .xcloom-gen-stamp shows it is current"
                ));
            } else if xcodegen_spec {
                notes.push(format!(
                    "no .xcodeproj yet: the build reads project.yml without running xcodegen; `xcloom init` runs `{}` and saves it as \"project_generator\" in .xcloom.json",
                    project_detect::XCODEGEN.command
                ));
            }
            if testflight_blocked {
                stop = Some((
                    steps.len(),
                    "stop before building: local TestFlight runs require --allow-asc-writes because the upload writes to App Store Connect".to_string(),
                    "(not run without --allow-asc-writes)",
                ));
            }
            let (eng, fb, missing_spm) = resolve_local_mac_dry_run_engine(
                args,
                mode,
                repo_dir,
                vcfg,
                workspace.as_deref(),
                project.as_deref(),
                scheme.as_deref(),
                local_platform_enum.unwrap_or(ApplePlatform::IosSimulator),
                &configuration,
                &mut notes,
            );
            selected_engine = eng;
            fallback_reason = fb;
            let mut build_steps = Vec::new();
            if let Some(missing) = missing_spm {
                if standalone_spm {
                    build_steps.push(format!(
                        "resolve {} remote SwiftPM package(s) ({}) into shared SourcePackages snapshot via `swift package resolve`",
                        missing.len(),
                        missing.join(", ")
                    ));
                } else {
                    build_steps.push(format!(
                        "resolve {} remote SwiftPM package(s) ({}) via `xcodebuild -resolvePackageDependencies`",
                        missing.len(),
                        missing.join(", ")
                    ));
                }
            }
            let target_txt = format!(
                "{}{}",
                platform
                    .as_deref()
                    .map(|p| format!(" for {p}"))
                    .unwrap_or_default(),
                xcode
                    .as_deref()
                    .map(|x| format!(" using Xcode {x}"))
                    .unwrap_or_default(),
            );
            match eng {
                Some("direct") => {
                    if standalone_spm {
                        let tgt_label = scheme
                            .as_deref()
                            .map(|s| format!("target/product {s} in Package.swift"))
                            .unwrap_or_else(|| "Package.swift".to_string());
                        build_steps.push(format!(
                            "build {tgt_label} ({configuration}){target_txt} with XCLoom Direct Engine and local CAS"
                        ));
                    } else {
                        let from = if xcodegen_spec {
                            " from project.yml"
                        } else {
                            container_flag.as_str()
                        };
                        build_steps.push(format!(
                            "build scheme {scheme_txt}{from} ({configuration}){target_txt} with XCLoom Direct Engine and local CAS"
                        ));
                    }
                }
                Some(_) => {
                    let action = if xcode_archive { "archive" } else { "build" };
                    build_steps.push(format!(
                        "xcodebuild {action} -scheme {scheme_txt}{container_flag} -configuration {configuration}{target_txt} with XCLoom's local compilation cache"
                    ));
                }
                None => {
                    let why = fallback_reason
                        .clone()
                        .unwrap_or_else(|| "invalid build input".to_string());
                    if stop.is_none() {
                        stop = Some((steps.len(), why, "(not run: invalid input)"));
                    }
                }
            }
            if signs && !xcode_archive && eng.is_some() {
                build_steps.push(
                    "assemble the .xcarchive (app, extensions, dSYMs) from the build products"
                        .into(),
                );
            }
            steps.extend(build_steps);
            "local"
        }
        Execution::LocalLinux { toolchain_ready } => {
            #[cfg(feature = "linux-cross")]
            const LINUX_NOT_READY: &str = " (NOT ready: run `xcloom sdk extract-xip` first)";
            #[cfg(not(feature = "linux-cross"))]
            const LINUX_NOT_READY: &str =
                " (NOT ready: Linux iOS cross-build toolchain is not configured)";
            steps.push(format!(
                "cross-compile scheme/target {scheme_txt} with the Linux iOS toolchain{}",
                if *toolchain_ready {
                    ""
                } else {
                    LINUX_NOT_READY
                }
            ));
            "local-linux-cross"
        }
        Execution::Remote { url, slot } => {
            match crate::scanner::scan_repo_manifest(repo_dir, &args.git_ref, args.dirty) {
                Ok((_, manifest, _)) => {
                    let bytes: u64 = manifest.iter().map(|m| m.size).sum();
                    steps.push(format!(
                        "upload the files the cluster does not already have, out of {} tracked files ({:.2} MB) in the working tree",
                        manifest.len(),
                        bytes as f64 / 1e6
                    ));
                }
                Err(e) => notes.push(format!("could not list files to upload: {e:#}")),
            }
            // `mode` is build / archive / testflight; "a build build" read as a typo.
            let job = match mode {
                "build" => "a build".to_string(),
                "archive" => "an archive build".to_string(),
                other => format!("a {other} build"),
            };
            steps.push(format!(
                "create {job} of scheme {scheme_txt} on {url}{}",
                if slot.is_empty() {
                    String::new()
                } else {
                    format!(" (slot {slot})")
                }
            ));
            external.push(format!("upload source files to {url}"));
            external.push(format!("create {job} on {url}"));
            if !args.cancel_group.is_empty() {
                external.push(format!(
                    "cancel older queued/running builds in cancel group `{}`",
                    args.cancel_group
                ));
            }
            "remote"
        }
    };

    if testflight_blocked {
        if execution_name == "remote" {
            stop = Some((
                steps.len(),
                "the signing worker rejects the job before building: TestFlight uploads require --allow-asc-writes".to_string(),
                "(not run without --allow-asc-writes)",
            ));
        }
        notes.push("nothing is uploaded to App Store Connect without --allow-asc-writes; pass it to run every step through the upload".into());
    }
    if signs {
        let output = match out_ipa.as_deref() {
            Some(p) => format!("write an .ipa to {p}"),
            None => default_ipa_destination(
                mode,
                execution_name,
                selected_engine,
                repo_dir,
                scheme.as_deref(),
                args.untrusted_pr,
            ),
        };
        push_signing_step(
            args,
            selected_engine,
            &output,
            &mut steps,
            &mut external,
            &mut notes,
        );
    }
    if mode == "testflight" {
        steps.push(
            "run the App Store Guideline 2.5.2 check on the .ipa (always runs; cannot be skipped)"
                .into(),
        );
        steps.push(if args.skip_preflight {
            "skip the ITMS-* preflight checks (--skip-preflight)".into()
        } else {
            "run the ITMS-* App Store preflight checks on the .ipa".into()
        });
    }
    if testflight_blocked && stop.is_none() {
        stop = Some((
            steps.len(),
            "stop before the upload: TestFlight uploads require --allow-asc-writes".to_string(),
            "(not run without --allow-asc-writes)",
        ));
    }
    if mode == "testflight" {
        steps.push("upload the .ipa to App Store Connect".into());
    }
    if mode == "testflight" && !testflight_blocked {
        external.push("upload a new build to App Store Connect / TestFlight (bundle ID and version from the app's Info.plist)".into());
        if !args.changelog.trim().is_empty() {
            external.push("set the TestFlight \"What to Test\" notes".into());
        }
        if !args.groups.is_empty() {
            external.push(format!(
                "add the build to TestFlight groups: {}",
                args.groups.join(", ")
            ));
        }
        if args.wait || !args.changelog.trim().is_empty() || !args.groups.is_empty() {
            steps.push("wait for App Store Connect to finish processing the build".into());
        }
    }

    let stops_at_step = stop.map(|(at, why, skip_prefix)| {
        for s in steps.iter_mut().skip(at) {
            *s = format!("{skip_prefix} {s}");
        }
        steps.insert(at, format!("STOP: {why}"));
        at
    });

    // Only emit structured `fallbacks[]` when preflight actually selected a non-direct fallback
    // engine; `DirectAutoPreflight::InvalidInput` emits `selected_engine == None` and must never
    // be attributed to an XCLoom fallback rule.
    let structured_fallbacks = if selected_engine.is_some_and(|e| e != "direct") {
        fallback_reason
            .as_deref()
            .map(xcloom_direct::structured_fallbacks_from_reason)
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    Ok(crate::output::json_status_document(
        json!({
            "status": "dry_run",
            "mode": mode,
            "stops_at_step": stops_at_step,
            "repo": repo_dir,
            "execution": execution_name,
            "execution_reason": execution_reason(args, vcfg, execution),
            "configuration": configuration,
            "selected_engine": selected_engine,
            "fallback_reason": fallback_reason,
            "fallbacks": structured_fallbacks,
            "project_kind": detection.kind().map(project_detect::ProjectKind::as_str),
            "workspace": workspace,
            "project": project,
            "package": package,
            "spec": spec,
            "scheme": scheme,
            "scheme_source": scheme_source,
            "platform": platform,
            "xcode": xcode,
            "out": out_ipa,
            "steps": steps,
            "external_changes": external,
            "notes": notes,
        }),
        None,
    ))
}

/// What happens to the signed app without `--out`, as the real run decides it: an xcodebuild run
/// writes `<work dir>/<scheme>.ipa` (kept by `archive`, deleted after a TestFlight upload); a
/// Direct Engine archive writes no `.ipa` at all, only the `.xcarchive`.
fn default_ipa_destination(
    mode: &str,
    execution: &str,
    engine: Option<&str>,
    repo_dir: &Path,
    scheme: Option<&str>,
    untrusted_pr: bool,
) -> String {
    if execution != "local" {
        return "write an .ipa into the build's output directory (pass --out to choose the path)"
            .into();
    }
    if engine == Some("direct") && mode == "archive" {
        return "keep the signed app in the .xcarchive (a Direct Engine archive writes no .ipa without --out <path>.ipa)".into();
    }
    let repo_real = std::fs::canonicalize(repo_dir).unwrap_or_else(|_| repo_dir.to_path_buf());
    let path = xcloom_worker::default_local_work_dir(
        &xcloom_core::cache_root::cache_root(),
        &repo_real,
        untrusted_pr,
    )
    .join(format!("{}.ipa", scheme.unwrap_or("App")));
    if mode == "testflight" {
        format!(
            "write an .ipa to {} (deleted after the upload; pass --out to keep it)",
            path.display()
        )
    } else {
        format!(
            "write an .ipa to {} (pass --out to choose the path)",
            path.display()
        )
    }
}

/// The signing step of an archive / TestFlight plan, following the flags the real run reads:
/// `--adhoc-inspect` (Direct Engine without a certificate) signs ad-hoc; otherwise a certificate
/// from `--p12` / `--cert` or the Keychain plus provisioning profiles, and App Store Connect is
/// contacted only with `--allow-asc-writes` (xcodebuild `-allowProvisioningUpdates`, or XCLoom's
/// own certificate/profile provisioning when no usable local identity or profile exists).
/// `output` says where the signed app goes (`write an .ipa to ...`).
fn push_signing_step(
    args: &BuildArgs,
    engine: Option<&str>,
    output: &str,
    steps: &mut Vec<String>,
    external: &mut Vec<String>,
    notes: &mut Vec<String>,
) {
    let identity = match (&args.p12, &args.cert) {
        (Some(p), _) | (None, Some(p)) => format!("the certificate in {}", p.display()),
        (None, None) => "a Keychain identity".into(),
    };
    let has_cert = args.p12.is_some() || args.cert.is_some();
    if args.adhoc_inspect && !has_cert {
        if engine == Some("direct") {
            steps.push(format!(
                "sign ad-hoc without a certificate or provisioning profile and {output} (inspection only: it cannot be installed on a device or uploaded)"
            ));
            return;
        }
        notes.push(
            "--adhoc-inspect applies only to Direct Engine builds; this build signs normally"
                .into(),
        );
    }
    if args.allow_asc_writes {
        steps.push(format!(
            "sign using {identity} and local provisioning profiles, creating missing ones through App Store Connect, and {output}"
        ));
        external.push("App Store Connect signing (--allow-asc-writes): may create a signing certificate, register the bundle ID and capabilities, and create or renew provisioning profiles when no usable local identity or profile exists".into());
    } else {
        steps.push(format!(
            "sign using {identity} and provisioning profiles already on this Mac (App Store Connect is not contacted for signing; pass --allow-asc-writes to let it create missing certificates and profiles), and {output}"
        ));
    }
}

/// Prints a dry-run plan as text.
pub(crate) fn print_plan_text(plan: &Value) {
    println!(
        "xcloom {} --dry-run ({}): nothing was built, uploaded or changed",
        plan["mode"].as_str().unwrap_or(""),
        plan["execution"].as_str().unwrap_or("")
    );
    for (label, key) in [
        ("runs", "execution_reason"),
        ("workspace", "workspace"),
        ("project", "project"),
        ("package", "package"),
        ("XcodeGen", "spec"),
        ("scheme", "scheme"),
        ("config", "configuration"),
        ("engine", "selected_engine"),
        ("fallback", "fallback_reason"),
        ("platform", "platform"),
        ("xcode", "xcode"),
        ("output", "out"),
    ] {
        if let Some(v) = plan[key].as_str() {
            println!("  {label:<10} {v}");
        }
    }
    if let Some(src) = plan["scheme_source"].as_str() {
        println!("  {:<10} {src}", "scheme from");
    }
    println!("  would run:");
    for s in plan["steps"].as_array().into_iter().flatten() {
        println!("    - {}", s.as_str().unwrap_or(""));
    }
    let ext = plan["external_changes"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if ext.is_empty() {
        println!("  external changes: none");
    } else {
        println!("  external changes:");
        for s in ext {
            println!("    - {}", s.as_str().unwrap_or(""));
        }
    }
    for n in plan["notes"].as_array().into_iter().flatten() {
        println!("  note: {}", n.as_str().unwrap_or(""));
    }
}

#[cfg(test)]
#[path = "dry_run_asc_tests.rs"]
mod asc_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_mac_build_dry_run_defaults_platform_to_ios_simulator() {
        let td = tempfile::tempdir().unwrap();
        let xp = td.path().join("Demo.xcodeproj");
        std::fs::create_dir_all(&xp).unwrap();
        std::fs::write(xp.join("project.pbxproj"), "SDKROOT = iphoneos;\n").unwrap();

        let args = BuildArgs {
            local: true,
            ..Default::default()
        };
        let plan = build_plan(&args, "build", td.path(), None, &Execution::LocalMac).unwrap();
        assert_eq!(plan["platform"].as_str(), Some("ios-simulator"));

        let tf_plan =
            build_plan(&args, "testflight", td.path(), None, &Execution::LocalMac).unwrap();
        assert_eq!(tf_plan["platform"].as_str(), Some("ios"));
        assert_eq!(tf_plan["configuration"].as_str(), Some("Release"));
        assert_eq!(tf_plan["selected_engine"].as_str(), Some("xcodebuild"));
        assert!(tf_plan["fallback_reason"].as_str().is_some());
    }

    #[test]
    fn local_mac_release_dry_run_selects_direct_engine_without_writes() {
        // The fixture must build on the Direct engine whichever Xcode the host has.
        xcloom_direct::product_spec::live::test_specs::assume_matched();
        let td = tempfile::tempdir().unwrap();
        let xp = td.path().join("Demo.xcodeproj");
        let app_dir = td.path().join("Demo");
        std::fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(app_dir.join("App.swift"), "import Foundation\n").unwrap();
        let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		B001 = { isa = PBXBuildFile; fileRef = F001; };
		P001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		G002 = { isa = PBXGroup; children = ( F001, ); path = Demo; sourceTree = "<group>"; };
		G001 = { isa = PBXGroup; children = ( G002, P001, ); sourceTree = "<group>"; };
		S001 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( B001, ); runOnlyForDeploymentPostprocessing = 0; };
		C001 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "$(TARGET_NAME)"; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; GENERATE_INFOPLIST_FILE = YES; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; name = Debug; };
		C002 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "$(TARGET_NAME)"; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; GENERATE_INFOPLIST_FILE = YES; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; SWIFT_OPTIMIZATION_LEVEL = "-Osize"; LLVM_LTO = YES_THIN; }; name = Release; };
		CL01 = { isa = XCConfigurationList; buildConfigurations = ( C001, C002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		T001 = { isa = PBXNativeTarget; buildConfigurationList = CL01; buildPhases = ( S001, ); buildRules = (); dependencies = (); name = Demo; productName = Demo; productReference = P001; productType = "com.apple.product-type.application"; };
		CL00 = { isa = XCConfigurationList; buildConfigurations = ( C001, C002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		PRJ1 = { isa = PBXProject; buildConfigurationList = CL00; compatibilityVersion = "Xcode 14.0"; developmentRegion = en; mainGroup = G001; targets = ( T001, ); };
	};
	rootObject = PRJ1;
}
"#;
        std::fs::write(xp.join("project.pbxproj"), pbxproj).unwrap();
        std::fs::write(
            xp.join("xcshareddata/xcschemes/Demo.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7"><BuildAction><BuildActionEntries><BuildActionEntry buildForRunning="YES"><BuildableReference BlueprintIdentifier="T001" BuildableName="Demo.app" BlueprintName="Demo" ReferencedContainer="container:Demo.xcodeproj"/></BuildActionEntry></BuildActionEntries></BuildAction></Scheme>"#,
        )
        .unwrap();

        let args = BuildArgs {
            local: true,
            configuration: "Release".to_string(),
            engine: Some("auto".to_string()),
            ..Default::default()
        };
        let plan = build_plan(&args, "build", td.path(), None, &Execution::LocalMac).unwrap();
        assert_eq!(plan["configuration"].as_str(), Some("Release"));
        assert_eq!(plan["selected_engine"].as_str(), Some("direct"));
        assert!(plan["fallback_reason"].is_null());
        let steps: Vec<&str> = plan["steps"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            steps
                .iter()
                .any(|s| s.contains("XCLoom Direct Engine") && s.contains("Release")),
            "expected Direct Engine Release step, got {steps:?}"
        );
        assert!(
            !steps.iter().any(|s| s.starts_with("xcodebuild ")),
            "direct dry-run must not print hardcoded xcodebuild step: {steps:?}"
        );

        // Explicit --engine xcodebuild overrides auto cleanly.
        let xc_args = BuildArgs {
            engine: Some("xcodebuild".to_string()),
            ..args.clone()
        };
        let xc_plan = build_plan(&xc_args, "build", td.path(), None, &Execution::LocalMac).unwrap();
        assert_eq!(xc_plan["selected_engine"].as_str(), Some("xcodebuild"));
        assert!(xc_plan["fallback_reason"].is_null());
        assert!(xc_plan["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().is_some_and(
                |s| s.contains("xcodebuild build") && s.contains("-configuration Release")
            )));

        // Verify dry-run wrote zero build/cache files inside the repo.
        assert!(!td.path().join("build").exists());
        assert!(!td.path().join("DerivedData").exists());
    }

    #[test]
    fn standalone_spm_build_dry_run_selects_direct_and_macos_without_missing_project_note() {
        let td = tempfile::tempdir().unwrap();
        let pkg = td.path().join("SoloPkg");
        std::fs::create_dir_all(pkg.join("Sources/SoloPkg")).unwrap();
        std::fs::write(
            pkg.join("Package.swift"),
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "SoloPkg",
    platforms: [.macOS(.v14)],
    products: [.library(name: "SoloPkg", targets: ["SoloPkg"])],
    targets: [.target(name: "SoloPkg")]
)
"#,
        )
        .unwrap();
        std::fs::write(pkg.join("Sources/SoloPkg/Solo.swift"), "public let s = 1\n").unwrap();

        let args = BuildArgs {
            local: true,
            ..Default::default()
        };
        let plan = build_plan(&args, "build", &pkg, None, &Execution::LocalMac).unwrap();
        assert_eq!(plan["platform"].as_str(), Some("macos"));
        assert_eq!(plan["package"].as_str(), Some("Package.swift"));
        assert_eq!(plan["selected_engine"].as_str(), Some("direct"));
        assert!(plan["fallback_reason"].is_null());
        let notes: Vec<&str> = plan["notes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            !notes
                .iter()
                .any(|n| n.contains("no .xcworkspace/.xcodeproj")),
            "standalone Package.swift dry-run should not emit missing container note: {notes:?}"
        );
    }

    #[test]
    fn local_mac_dry_run_respects_archive_strategy_xcode_export_and_allow_asc_writes() {
        let td = tempfile::tempdir().unwrap();
        let xp = td.path().join("Demo.xcodeproj");
        std::fs::create_dir_all(&xp).unwrap();
        std::fs::write(xp.join("project.pbxproj"), "SDKROOT = iphoneos;\n").unwrap();

        let cfg_xc_arch = XCLoomRepoConfig {
            archive_strategy: "xcode-archive".into(),
            ..Default::default()
        };
        let args = BuildArgs {
            local: true,
            ..Default::default()
        };
        let p_arch = build_plan(
            &args,
            "archive",
            td.path(),
            Some(&cfg_xc_arch),
            &Execution::LocalMac,
        )
        .unwrap();
        assert_eq!(p_arch["selected_engine"].as_str(), Some("xcodebuild"));
        assert_eq!(
            p_arch["fallback_reason"].as_str(),
            Some("archive_strategy: xcode-archive in .xcloom.json")
        );

        let args_xc_export = BuildArgs {
            local: true,
            xcode_export: true,
            ..Default::default()
        };
        let p_exp = build_plan(
            &args_xc_export,
            "archive",
            td.path(),
            None,
            &Execution::LocalMac,
        )
        .unwrap();
        assert_eq!(p_exp["selected_engine"].as_str(), Some("xcodebuild"));
        assert!(p_exp["fallback_reason"]
            .as_str()
            .is_some_and(|r| r.contains("xcode-export")));

        let args_asc = BuildArgs {
            local: true,
            allow_asc_writes: true,
            ..Default::default()
        };
        let p_asc =
            build_plan(&args_asc, "archive", td.path(), None, &Execution::LocalMac).unwrap();
        assert_eq!(p_asc["selected_engine"].as_str(), Some("xcodebuild"));
        assert!(p_asc["fallback_reason"]
            .as_str()
            .is_some_and(|r| r.contains("allow-asc-writes")));
    }

    #[test]
    fn invalid_scheme_emits_empty_fallbacks_array() {
        xcloom_direct::product_spec::live::test_specs::assume_matched();
        let td = tempfile::tempdir().unwrap();
        let xp = td.path().join("Demo.xcodeproj");
        let app_dir = td.path().join("Demo");
        std::fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(app_dir.join("App.swift"), "import Foundation\n").unwrap();
        let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		B001 = { isa = PBXBuildFile; fileRef = F001; };
		P001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		G002 = { isa = PBXGroup; children = ( F001, ); path = Demo; sourceTree = "<group>"; };
		G001 = { isa = PBXGroup; children = ( G002, P001, ); sourceTree = "<group>"; };
		S001 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( B001, ); runOnlyForDeploymentPostprocessing = 0; };
		C001 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "$(TARGET_NAME)"; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; GENERATE_INFOPLIST_FILE = YES; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; name = Debug; };
		CL01 = { isa = XCConfigurationList; buildConfigurations = ( C001, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
		T001 = { isa = PBXNativeTarget; buildConfigurationList = CL01; buildPhases = ( S001, ); buildRules = (); dependencies = (); name = Demo; productName = Demo; productReference = P001; productType = "com.apple.product-type.application"; };
		CL00 = { isa = XCConfigurationList; buildConfigurations = ( C001, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
		PRJ1 = { isa = PBXProject; buildConfigurationList = CL00; compatibilityVersion = "Xcode 14.0"; developmentRegion = en; mainGroup = G001; targets = ( T001, ); };
	};
	rootObject = PRJ1;
}
"#;
        std::fs::write(xp.join("project.pbxproj"), pbxproj).unwrap();
        std::fs::write(
            xp.join("xcshareddata/xcschemes/Demo.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7"><BuildAction><BuildActionEntries><BuildActionEntry buildForRunning="YES"><BuildableReference BlueprintIdentifier="T001" BuildableName="Demo.app" BlueprintName="Demo" ReferencedContainer="container:Demo.xcodeproj"/></BuildActionEntry></BuildActionEntries></BuildAction></Scheme>"#,
        )
        .unwrap();

        let args = BuildArgs {
            local: true,
            scheme: "DoesNotExistScheme".to_string(),
            configuration: "Debug".to_string(),
            engine: Some("auto".to_string()),
            ..Default::default()
        };
        let plan = build_plan(&args, "build", td.path(), None, &Execution::LocalMac).unwrap();
        assert!(
            plan["selected_engine"].is_null(),
            "InvalidInput must emit selected_engine: null: {plan}"
        );
        assert!(
            plan["fallbacks"]
                .as_array()
                .is_some_and(|arr| arr.is_empty()),
            "InvalidInput must not emit structured fallbacks: {plan}"
        );
    }

    #[test]
    fn dry_run_infers_scheme_custom_configuration_and_reports_null_engine_on_invalid_config() {
        xcloom_direct::product_spec::live::test_specs::assume_matched();
        let td = tempfile::tempdir().unwrap();
        let xp = td.path().join("ProtonDemo.xcodeproj");
        std::fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
        let app_dir = td.path().join("Demo");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(app_dir.join("App.swift"), "import Foundation\n").unwrap();
        let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		B001 = { isa = PBXBuildFile; fileRef = F001; };
		P001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		G002 = { isa = PBXGroup; children = ( F001, ); path = Demo; sourceTree = "<group>"; };
		G001 = { isa = PBXGroup; children = ( G002, P001, ); sourceTree = "<group>"; };
		S001 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( B001, ); runOnlyForDeploymentPostprocessing = 0; };
		C001 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "$(TARGET_NAME)"; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; GENERATE_INFOPLIST_FILE = YES; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; name = "Debug-QA"; };
		C002 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "$(TARGET_NAME)"; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; GENERATE_INFOPLIST_FILE = YES; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; name = "Release-QA"; };
		CL01 = { isa = XCConfigurationList; buildConfigurations = ( C001, C002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = "Release-QA"; };
		T001 = { isa = PBXNativeTarget; buildConfigurationList = CL01; buildPhases = ( S001, ); buildRules = (); dependencies = (); name = Demo; productName = Demo; productReference = P001; productType = "com.apple.product-type.application"; };
		CL00 = { isa = XCConfigurationList; buildConfigurations = ( C001, C002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = "Release-QA"; };
		PRJ1 = { isa = PBXProject; buildConfigurationList = CL00; compatibilityVersion = "Xcode 14.0"; developmentRegion = en; mainGroup = G001; targets = ( T001, ); };
	};
	rootObject = PRJ1;
}
"#;
        std::fs::write(xp.join("project.pbxproj"), pbxproj).unwrap();
        std::fs::write(
            xp.join("xcshareddata/xcschemes/iOS.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction><BuildActionEntries><BuildActionEntry buildForRunning="YES"><BuildableReference BlueprintIdentifier="T001" BuildableName="Demo.app" BlueprintName="Demo" ReferencedContainer="container:ProtonDemo.xcodeproj"/></BuildActionEntry></BuildActionEntries></BuildAction>
  <LaunchAction buildConfiguration="Debug-QA"/>
  <ArchiveAction buildConfiguration="Release-QA"/>
</Scheme>"#,
        )
        .unwrap();

        // 1. Omitted `--configuration` infers `Debug-QA` from `<LaunchAction>` and selects direct.
        let args = BuildArgs {
            local: true,
            scheme: "iOS".to_string(),
            engine: Some("auto".to_string()),
            ..Default::default()
        };
        let plan = build_plan(&args, "build", td.path(), None, &Execution::LocalMac).unwrap();
        assert_eq!(plan["configuration"].as_str(), Some("Debug-QA"));
        assert_eq!(plan["selected_engine"].as_str(), Some("direct"));
        assert!(plan["fallback_reason"].is_null());

        // 2. Explicit unknown `--configuration Bogus` must NEVER claim `selected_engine: "direct"`.
        let bad_args = BuildArgs {
            configuration: "Bogus".to_string(),
            ..args
        };
        let bad_plan =
            build_plan(&bad_args, "build", td.path(), None, &Execution::LocalMac).unwrap();
        assert_eq!(bad_plan["configuration"].as_str(), Some("Bogus"));
        assert!(
            bad_plan["selected_engine"].is_null(),
            "invalid configuration must emit selected_engine: null, got: {bad_plan}"
        );
        assert!(
            bad_plan["fallbacks"]
                .as_array()
                .is_some_and(|arr| arr.is_empty()),
            "invalid configuration must emit empty fallbacks array, got: {bad_plan}"
        );
        assert!(
            bad_plan["fallback_reason"]
                .as_str()
                .is_some_and(|r| r.contains("Bogus")),
            "expected configuration error in fallback_reason, got: {bad_plan}"
        );
        assert!(
            bad_plan["steps"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s.as_str().is_some_and(|t| t.starts_with("STOP:"))),
            "expected STOP step for invalid input: {bad_plan}"
        );
        assert!(
            !bad_plan["steps"].as_array().unwrap().iter().any(|s| s
                .as_str()
                .is_some_and(|t| t.contains("XCLoom Direct Engine"))),
            "invalid input dry-run must not emit Direct Engine build step: {bad_plan}"
        );
    }
}
