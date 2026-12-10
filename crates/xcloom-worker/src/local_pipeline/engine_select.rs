//! `auto` engine selection for macOS: Direct Engine preflight with SwiftPM resolution and
//! fallback to `xcodebuild`.

use super::*;
use crate::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_direct::{preflight_direct_macos_eligibility_with_cache, DirectAutoPreflight};

pub struct LocalEnginePreflightInput<'a> {
    pub opts: &'a LocalBuildOptions,
    pub repo_real: &'a Path,
    pub cache_base: &'a Path,
    pub dd_dir: &'a Path,
    pub effective_vcfg: Option<&'a XCLoomRepoConfig>,
    pub scheme_early: &'a str,
    pub platform_early: ApplePlatform,
    pub cfg_early: &'a str,
    pub has_direct_device_signing: bool,
    pub has_xcodebuild_override: bool,
    pub spm_resolve_xcodebuild_bin: &'a Path,
    pub spm_seed_enabled: bool,
    pub auto_resolve_spm_enabled: bool,
    pub is_macos_host: bool,
}

pub struct LocalEnginePreflightOutcome {
    pub engine: LocalBuildEngine,
    pub fallback_reason: Option<String>,
    pub invalid_input_error: Option<xcloom_direct::DirectInvalidInputError>,
    pub direct_spm_resolve_error: Option<String>,
    pub resolved_package_path: Option<PathBuf>,
    pub xcode_build: String,
    pub developer_dir: Option<PathBuf>,
    pub project_path: PathBuf,
    pub container_args: Vec<String>,
    pub usable_dd_source_packages: Option<PathBuf>,
    pub spm_verified_for_publish: bool,
    pub spm_published_early: bool,
    pub spm_resolve_ms: u64,
    pub scheme_pre_actions_ran: bool,
}

/// The options of a local run that only the xcodebuild path honors.
#[derive(Debug, Clone, Default)]
pub struct XcodebuildOnlySwitches {
    pub mode: String,
    pub xcode_archive: bool,
    pub xcode_export: bool,
    pub allow_asc_writes: bool,
    pub prebuilt_ipa: bool,
    pub archive_path: bool,
    /// `.xcloom.json` `archive_strategy: xcode-archive`.
    pub config_xcode_archive: bool,
    /// `.xcloom.json` `export.signing_style: xcode-automatic`.
    pub config_xcode_export: bool,
}

impl XcodebuildOnlySwitches {
    pub fn from_options(opts: &LocalBuildOptions, vcfg: Option<&XCLoomRepoConfig>) -> Self {
        Self {
            mode: opts.mode.clone(),
            xcode_archive: opts.xcode_archive,
            xcode_export: opts.xcode_export,
            allow_asc_writes: opts.allow_asc_writes,
            prebuilt_ipa: opts.prebuilt_ipa.is_some(),
            archive_path: opts.archive_path.is_some(),
            config_xcode_archive: vcfg.is_some_and(|c| c.uses_xcode_archive()),
            config_xcode_export: vcfg.is_some_and(|c| c.export.uses_xcode_automatic_export()),
        }
    }
}

/// Why `--engine auto` builds with xcodebuild whatever the project is: an option only the
/// xcodebuild path honors was given, which the Direct Engine would otherwise ignore (or, for an
/// existing `--archive` / `--prebuilt-ipa`, rebuild instead of using). The same rules as the
/// engine `xcloom --dry-run` predicts (`xcloom-cli` `dry_run`), which can call this function.
pub fn xcodebuild_only_reason(s: &XcodebuildOnlySwitches) -> Option<String> {
    let signs = s.mode == "archive" || s.mode == "testflight";
    let reason = if s.prebuilt_ipa {
        "--prebuilt-ipa uses an existing .ipa"
    } else if s.archive_path {
        "--archive uses an existing .xcarchive"
    } else if s.xcode_archive {
        "--xcode-archive requested"
    } else if signs && s.config_xcode_archive {
        "archive_strategy: xcode-archive in .xcloom.json"
    } else if signs && (s.xcode_export || s.config_xcode_export) {
        "--xcode-export / export.strategy=xcode-automatic requested"
    } else if signs && s.allow_asc_writes {
        "--allow-asc-writes requires xcodebuild signing/export path"
    } else {
        return None;
    };
    Some(reason.to_string())
}

fn auto_fallback_outcome(
    reason: impl Into<String>,
    quiet: bool,
) -> (LocalBuildEngine, Option<String>) {
    let reason = reason.into();
    if !quiet {
        eprintln!("xcloom (local): engine=auto falling back to xcodebuild: {reason}");
    }
    (LocalBuildEngine::Xcodebuild, Some(reason))
}

struct AutoEngineResolveState {
    engine: LocalBuildEngine,
    fallback_reason: Option<String>,
    invalid_input_error: Option<xcloom_direct::DirectInvalidInputError>,
    direct_spm_resolve_error: Option<String>,
    resolved_path: Option<PathBuf>,
    usable_dd_source_packages: Option<PathBuf>,
    spm_verified_for_publish: bool,
    spm_published_early: bool,
    spm_resolve_ms: u64,
    scheme_pre_actions_ran: bool,
}

#[allow(clippy::too_many_arguments)]
async fn resolve_auto_engine_for_macos(
    inp: &LocalEnginePreflightInput<'_>,
    project_path: &Path,
    container_args: &[String],
    early_dev_dir: Option<&Path>,
    xcode_build: &str,
    mut resolved_path: Option<PathBuf>,
    mut sp_dirs_early: Vec<PathBuf>,
    mut usable_dd_source_packages: Option<PathBuf>,
    mut spm_verified_for_publish: bool,
) -> AutoEngineResolveState {
    let make_state = |engine, fallback_reason, rp, usable_dd, verified, published_early, spm_ms| {
        AutoEngineResolveState {
            engine,
            fallback_reason,
            invalid_input_error: None,
            direct_spm_resolve_error: None,
            resolved_path: rp,
            usable_dd_source_packages: usable_dd,
            spm_verified_for_publish: verified,
            spm_published_early: published_early,
            spm_resolve_ms: spm_ms,
            scheme_pre_actions_ran: false,
        }
    };

    if !inp.is_macos_host {
        let (eng, reason) = auto_fallback_outcome(
            "native macOS direct engine requires a macOS host",
            inp.opts.quiet,
        );
        return make_state(
            eng,
            reason,
            resolved_path,
            usable_dd_source_packages,
            spm_verified_for_publish,
            false,
            0,
        );
    }

    let direct_cas_dir = if inp.opts.security().read_only_cache {
        inp.cache_base.join("untrusted").join("direct-cas")
    } else {
        inp.cache_base.join("direct-cas")
    };
    let comp_mode_env = std::env::var("XCLOOM_COMPILATION_MODE").ok();
    let mut preflight_extra_settings: BTreeMap<String, String> =
        options::resolve_repo_swift_compiler_settings(inp.effective_vcfg, comp_mode_env.as_deref());
    if let Some(cfg) = inp.effective_vcfg {
        for (k, v) in &cfg.build_settings {
            preflight_extra_settings.insert(k.clone(), v.clone());
        }
        if inp.opts.mode != "archive" {
            for (k, v) in &cfg.build_only_settings {
                preflight_extra_settings.insert(k.clone(), v.clone());
            }
        } else {
            for (k, v) in &cfg.version_placeholders {
                preflight_extra_settings.insert(k.clone(), v.clone());
            }
        }
    }
    for arg in &inp.opts.extra_xcode_args {
        if let Some((k, v)) = arg.split_once('=')
            && k != "DEVELOPER_DIR"
        {
            preflight_extra_settings.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let team_hint = if !inp.opts.team_id.is_empty() {
        inp.opts.team_id.as_str()
    } else if let Some(cfg) = inp.effective_vcfg {
        cfg.team_id.as_str()
    } else {
        ""
    };
    if !team_hint.is_empty() && !preflight_extra_settings.contains_key("DEVELOPMENT_TEAM") {
        preflight_extra_settings.insert("DEVELOPMENT_TEAM".into(), team_hint.to_string());
    }
    let preflight_cache_opt = (!inp.opts.dry_run).then_some(direct_cas_dir.as_path());

    let verdict = preflight_direct_macos_eligibility_with_cache(
        inp.repo_real,
        inp.effective_vcfg,
        inp.scheme_early,
        inp.platform_early,
        inp.cfg_early,
        &inp.opts.mode,
        inp.opts.security().untrusted_source(),
        inp.has_direct_device_signing,
        inp.has_xcodebuild_override,
        &sp_dirs_early,
        early_dev_dir,
        Some(project_path),
        preflight_cache_opt,
        &preflight_extra_settings,
    );

    let (missing_project_kind, missing_identities) = match verdict {
        DirectAutoPreflight::Eligible { .. } => {
            return make_state(
                LocalBuildEngine::Direct,
                None,
                resolved_path,
                usable_dd_source_packages,
                spm_verified_for_publish,
                false,
                0,
            );
        }
        DirectAutoPreflight::InvalidInput { kind, reason } => {
            let mut st = make_state(
                LocalBuildEngine::Direct,
                None,
                resolved_path,
                usable_dd_source_packages,
                spm_verified_for_publish,
                false,
                0,
            );
            st.invalid_input_error =
                Some(xcloom_direct::DirectInvalidInputError::new(kind, reason));
            return st;
        }
        DirectAutoPreflight::Fallback { reason } => {
            let (eng, fb) = auto_fallback_outcome(reason, inp.opts.quiet);
            return make_state(
                eng,
                fb,
                resolved_path,
                usable_dd_source_packages,
                spm_verified_for_publish,
                false,
                0,
            );
        }
        DirectAutoPreflight::NeedsRemoteSpmResolve {
            project_kind,
            ref missing_identities,
        } => (project_kind, missing_identities.clone()),
    };

    let is_standalone_spm = missing_project_kind == xcloom_direct::LinuxProjectKind::SwiftPackage;
    let legacy_reason = verdict.fallback_reason().unwrap_or_else(|| {
        "remote SwiftPM packages have no pre-seeded SourcePackages checkout".to_string()
    });
    let effective_resolve_scheme = if !inp.scheme_early.trim().is_empty() {
        Some(inp.scheme_early.trim().to_string())
    } else {
        infer_shared_scheme_for_spm_resolve(inp.repo_real, project_path)
    };
    let can_auto_resolve = may_resolve_into_shared_spm_store(inp.opts)
        && !inp.opts.dry_run
        && inp.auto_resolve_spm_enabled
        && (is_standalone_spm
            || (effective_resolve_scheme.is_some() && !container_args.is_empty()));
    if !can_auto_resolve {
        let (eng, fb) = auto_fallback_outcome(legacy_reason, inp.opts.quiet);
        return make_state(
            eng,
            fb,
            resolved_path,
            usable_dd_source_packages,
            spm_verified_for_publish,
            false,
            0,
        );
    }

    if !inp.opts.quiet {
        eprintln!(
            "xcloom (local): engine=auto resolving {} remote SwiftPM package(s) ({}) for direct build...",
            missing_identities.len(),
            missing_identities.join(", ")
        );
    }

    let t_spm_resolve = std::time::Instant::now();
    let mut spm_published_early = false;
    let mut scheme_pre_actions_ran = false;
    if is_standalone_spm {
        let pkg_bg = if project_path.is_file() {
            project_path.parent().unwrap_or(project_path).to_path_buf()
        } else {
            project_path.to_path_buf()
        };
        let confine_bg = xcloom_direct::resolve_trusted_project_confine_root(
            inp.repo_real,
            &pkg_bg,
            inp.effective_vcfg,
            inp.opts.security().untrusted_source(),
        );
        let cache_bg = inp.cache_base.to_path_buf();
        let dev_bg = early_dev_dir.map(Path::to_path_buf);
        let xb_bg = xcode_build.to_string();
        let resolve_timeout = direct_spm_resolve_timeout();
        let locked_bg = inp.opts.locked_packages;
        let snap_res = tokio::task::spawn_blocking(move || {
            resolve_standalone_spm_to_shared_snapshot_with_locked(
                &pkg_bg,
                &confine_bg,
                &cache_bg,
                dev_bg.as_deref(),
                &xb_bg,
                resolve_timeout,
                locked_bg,
            )
        })
        .await
        .unwrap_or_else(|e| {
            Err(anyhow::anyhow!(
                "joining standalone SPM resolution task failed: {e}"
            ))
        });

        match snap_res {
            Ok(snap_dir) => {
                if resolved_path.is_none() {
                    let confine_now = xcloom_direct::resolve_trusted_project_confine_root(
                        inp.repo_real,
                        project_path,
                        inp.effective_vcfg,
                        inp.opts.security().untrusted_source(),
                    );
                    resolved_path = worktree_cache::standalone_spm_package_resolved_path(
                        project_path,
                        &confine_now,
                    );
                }
                usable_dd_source_packages = Some(snap_dir.clone());
                if !sp_dirs_early.contains(&snap_dir) {
                    sp_dirs_early.push(snap_dir);
                }
            }
            Err(err) => {
                if inp.opts.locked_packages {
                    let mut st = make_state(
                        LocalBuildEngine::Direct,
                        None,
                        resolved_path,
                        usable_dd_source_packages,
                        spm_verified_for_publish,
                        false,
                        t_spm_resolve.elapsed().as_millis() as u64,
                    );
                    st.direct_spm_resolve_error =
                        Some(format!("locked SwiftPM resolution failed: {err:#}"));
                    return st;
                }
                let (eng, fb) = auto_fallback_outcome(
                    format!(
                        "remote SwiftPM auto-resolution failed ({err}); falling back from direct engine"
                    ),
                    inp.opts.quiet,
                );
                return make_state(
                    eng,
                    fb,
                    resolved_path,
                    usable_dd_source_packages,
                    spm_verified_for_publish,
                    false,
                    t_spm_resolve.elapsed().as_millis() as u64,
                );
            }
        }
    } else {
        // Run any trusted scheme `BuildAction` `<PreActions>` before `xcodebuild
        // -resolvePackageDependencies` so schemes that download/generate local SwiftPM packages
        // in `<PreActions>` (such as prebuilt Rust/C++ packages) resolve cleanly.
        if !inp.opts.security().untrusted_source() && !inp.opts.security().lock_hooks_and_plugins {
            let pre_proj = project_path.to_path_buf();
            let pre_scheme = effective_resolve_scheme.clone().unwrap_or_default();
            let pre_cfg = inp.cfg_early.to_string();
            let pre_plat = inp.platform_early;
            let pre_dev = early_dev_dir.map(Path::to_path_buf);
            let pre_work = inp.dd_dir.join("direct-build");
            let pre_cache = inp.cache_base.to_path_buf();
            let pre_confine = Some(if inp.opts.hosted_ephemeral_vm {
                inp.repo_real.to_path_buf()
            } else {
                xcloom_direct::resolve_trusted_project_confine_root(
                    inp.repo_real,
                    project_path,
                    inp.effective_vcfg,
                    inp.opts.security().untrusted_source(),
                )
            });
            let pre_extra = preflight_extra_settings.clone();
            let (pre_script_env, _) = super::direct::resolve_direct_script_env(
                inp.repo_real,
                inp.effective_vcfg,
                inp.opts.security().lock_hooks_and_plugins,
            );
            let pre_sp_dirs = sp_dirs_early.clone();
            let pre_res = tokio::task::spawn_blocking(move || {
                xcloom_direct::direct_macos::run_trusted_scheme_pre_actions_for_spm_resolve(
                    &xcloom_direct::direct_macos::SchemePreActionsResolveRequest {
                        project_path: &pre_proj,
                        scheme: &pre_scheme,
                        configuration: &pre_cfg,
                        platform: pre_plat,
                        developer_dir: pre_dev.as_deref(),
                        work_dir: &pre_work,
                        cache_dir: &pre_cache,
                        extra_build_settings: &pre_extra,
                        script_env: &pre_script_env,
                        source_packages_dirs: &pre_sp_dirs,
                        workspace_confine_root: pre_confine.as_deref(),
                        trusted: true,
                    },
                )
            })
            .await
            .unwrap_or_else(|e| {
                Err(anyhow::anyhow!(
                    "joining scheme PreActions task failed: {e}"
                ))
            });
            match pre_res {
                Ok(n) if n > 0 => {
                    scheme_pre_actions_ran = true;
                    if !inp.opts.quiet {
                        eprintln!(
                            "xcloom (local): ran {n} scheme BuildAction PreAction(s) before SwiftPM resolution"
                        );
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    let (eng, fb) = auto_fallback_outcome(
                        format!(
                            "scheme BuildAction PreActions failed before SwiftPM resolution ({err}); falling back from direct engine"
                        ),
                        inp.opts.quiet,
                    );
                    return make_state(
                        eng,
                        fb,
                        resolved_path,
                        usable_dd_source_packages,
                        spm_verified_for_publish,
                        false,
                        t_spm_resolve.elapsed().as_millis() as u64,
                    );
                }
            }
        }

        // Clear any stale `.xcloom-resolved-hash` before invoking `xcodebuild -resolvePackageDependencies`
        // so an interrupted resolve can never look verified.
        worktree_cache::clear_source_packages_marker(inp.dd_dir);

        let xc_bin = inp.spm_resolve_xcodebuild_bin.to_path_buf();
        let repo_bg = inp.repo_real.to_path_buf();
        let ca_bg = container_args.to_vec();
        let scheme_bg = effective_resolve_scheme.unwrap_or_default();
        let dd_bg = inp.dd_dir.to_path_buf();
        let cache_bg = inp.cache_base.to_path_buf();
        let has_resolved = resolved_path.is_some();
        let locked_bg = inp.opts.locked_packages;
        let dev_bg = early_dev_dir.map(Path::to_path_buf);
        let resolve_timeout = direct_spm_resolve_timeout();
        let resolve_res = tokio::task::spawn_blocking(move || {
            resolve_remote_spm_for_direct(&DirectRemoteSpmResolveInput {
                xcodebuild_bin: &xc_bin,
                repo_real: &repo_bg,
                container_args: &ca_bg,
                scheme: &scheme_bg,
                dd_dir: &dd_bg,
                cache_base: &cache_bg,
                package_resolved_exists: has_resolved,
                locked_packages: locked_bg,
                developer_dir: dev_bg.as_deref(),
                timeout: resolve_timeout,
            })
        })
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("joining SPM resolution task failed: {e}")));

        if let Err(err) = resolve_res {
            if inp.opts.locked_packages {
                let mut st = make_state(
                    LocalBuildEngine::Direct,
                    None,
                    resolved_path,
                    usable_dd_source_packages,
                    spm_verified_for_publish,
                    false,
                    t_spm_resolve.elapsed().as_millis() as u64,
                );
                st.direct_spm_resolve_error =
                    Some(format!("locked SwiftPM resolution failed: {err:#}"));
                return st;
            }
            let (eng, fb) = auto_fallback_outcome(
                format!(
                    "remote SwiftPM auto-resolution failed ({err}); falling back from direct engine"
                ),
                inp.opts.quiet,
            );
            return make_state(
                eng,
                fb,
                resolved_path,
                usable_dd_source_packages,
                spm_verified_for_publish,
                false,
                t_spm_resolve.elapsed().as_millis() as u64,
            );
        }

        if resolved_path.is_none() {
            resolved_path = worktree_cache::package_resolved_path(inp.repo_real, container_args);
        }
        if worktree_cache::mark_source_packages_verified(
            inp.dd_dir,
            resolved_path.as_deref(),
            xcode_build,
        )
        .ok()
        .flatten()
        .is_some()
        {
            spm_verified_for_publish = true;
        }
        // Skip local worktree-store copy inside ephemeral VMs whose disk is discarded at job exit.
        if may_publish_shared_source_packages(inp.opts) {
            publish_direct_source_packages_if_present(
                inp.cache_base,
                inp.dd_dir,
                resolved_path.as_deref(),
                xcode_build,
            );
            spm_published_early = true;
        }

        let dd_sp_early = inp.dd_dir.join("SourcePackages");
        if dd_sp_early.is_dir() {
            usable_dd_source_packages = Some(dd_sp_early.clone());
            if !sp_dirs_early.contains(&dd_sp_early) {
                sp_dirs_early.push(dd_sp_early);
            }
        }
    }

    let spm_resolve_ms = t_spm_resolve.elapsed().as_millis() as u64;
    let recheck = preflight_direct_macos_eligibility_with_cache(
        inp.repo_real,
        inp.effective_vcfg,
        inp.scheme_early,
        inp.platform_early,
        inp.cfg_early,
        &inp.opts.mode,
        inp.opts.security().untrusted_source(),
        inp.has_direct_device_signing,
        inp.has_xcodebuild_override,
        &sp_dirs_early,
        early_dev_dir,
        Some(project_path),
        preflight_cache_opt,
        &preflight_extra_settings,
    );
    let mut out = match recheck {
        DirectAutoPreflight::Eligible { .. } => make_state(
            LocalBuildEngine::Direct,
            None,
            resolved_path,
            usable_dd_source_packages,
            spm_verified_for_publish,
            spm_published_early,
            spm_resolve_ms,
        ),
        DirectAutoPreflight::InvalidInput { kind, reason } => {
            let mut st = make_state(
                LocalBuildEngine::Direct,
                None,
                resolved_path,
                usable_dd_source_packages,
                spm_verified_for_publish,
                spm_published_early,
                spm_resolve_ms,
            );
            st.invalid_input_error =
                Some(xcloom_direct::DirectInvalidInputError::new(kind, reason));
            st
        }
        DirectAutoPreflight::Fallback { reason } => {
            let (eng, fb) = auto_fallback_outcome(reason, inp.opts.quiet);
            make_state(
                eng,
                fb,
                resolved_path,
                usable_dd_source_packages,
                spm_verified_for_publish,
                spm_published_early,
                spm_resolve_ms,
            )
        }
        DirectAutoPreflight::NeedsRemoteSpmResolve { .. } => {
            let base = recheck.fallback_reason().unwrap_or(legacy_reason);
            let (eng, fb) = auto_fallback_outcome(
                format!("{base} (still missing after xcodebuild -resolvePackageDependencies)"),
                inp.opts.quiet,
            );
            make_state(
                eng,
                fb,
                resolved_path,
                usable_dd_source_packages,
                spm_verified_for_publish,
                spm_published_early,
                spm_resolve_ms,
            )
        }
    };
    out.scheme_pre_actions_ran = scheme_pre_actions_ran;
    out
}

/// Seed shared worktree `SourcePackages` BEFORE direct preflight, verify checkout freshness
/// against `Package.resolved` (preventing stale checkouts from being compiled or published under a
/// bumped `Package.resolved` key), run direct eligibility preflight for `--engine auto`, and on
/// `NeedsRemoteSpmResolve` resolve remote SwiftPM packages once before re-checking eligibility.
/// Resolving SwiftPM evaluates `Package.swift` and writes the shared
/// `<cache_base>/source-packages/<key>` snapshot, so it needs repository code and cache writes.
pub(crate) fn may_resolve_into_shared_spm_store(opts: &LocalBuildOptions) -> bool {
    let caps = opts.security();
    !caps.lock_hooks_and_plugins && !caps.read_only_cache
}

/// Copying verified checkouts into the shared worktree store: never from a read-only-cache
/// build, and not from a hosted VM whose disk is discarded at job exit.
pub(crate) fn may_publish_shared_source_packages(opts: &LocalBuildOptions) -> bool {
    !opts.hosted_ephemeral_vm && !opts.security().read_only_cache
}

pub(crate) async fn select_local_engine_with_spm_preflight(
    inp: &LocalEnginePreflightInput<'_>,
) -> LocalEnginePreflightOutcome {
    let (container_args, project_path) = match resolve_direct_container_args_and_path(
        inp.repo_real,
        inp.effective_vcfg,
        &inp.opts.extra_xcode_args,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            let fallback_reason = if inp.opts.engine == LocalBuildEngine::Auto {
                Some(
                    auto_fallback_outcome(
                        format!("invalid container override: {err}"),
                        inp.opts.quiet,
                    )
                    .1
                    .unwrap(),
                )
            } else {
                None
            };
            let engine = match inp.opts.engine {
                LocalBuildEngine::Auto => LocalBuildEngine::Xcodebuild,
                other => other,
            };
            return LocalEnginePreflightOutcome {
                engine,
                fallback_reason,
                invalid_input_error: None,
                direct_spm_resolve_error: None,
                resolved_package_path: None,
                xcode_build: String::new(),
                developer_dir: None,
                project_path: inp.repo_real.to_path_buf(),
                container_args: Vec::new(),
                usable_dd_source_packages: None,
                spm_verified_for_publish: false,
                spm_published_early: false,
                spm_resolve_ms: 0,
                scheme_pre_actions_ran: false,
            };
        }
    };
    let is_standalone_spm_project = container_args.is_empty()
        && xcloom_direct::detect_project_kind(&project_path, xcloom_direct::LinuxProjectKind::Auto)
            .is_ok_and(|(k, _)| k == xcloom_direct::LinuxProjectKind::SwiftPackage);
    let resolved_path = worktree_cache::package_resolved_path(inp.repo_real, &container_args)
        .or_else(|| {
            if !is_standalone_spm_project {
                return None;
            }
            let confine = xcloom_direct::resolve_trusted_project_confine_root(
                inp.repo_real,
                &project_path,
                inp.effective_vcfg,
                inp.opts.security().untrusted_source(),
            );
            worktree_cache::standalone_spm_package_resolved_path(&project_path, &confine)
        });

    let wants_direct_spm = matches!(
        inp.opts.engine,
        LocalBuildEngine::Auto | LocalBuildEngine::Direct
    ) && !inp.opts.security().lock_hooks_and_plugins
        && !inp.opts.dry_run
        && inp.opts.prebuilt_ipa.is_none()
        && inp.opts.archive_path.is_none();

    let (early_dev_dir, xcode_build) = if matches!(
        inp.opts.engine,
        LocalBuildEngine::Auto | LocalBuildEngine::Direct
    ) && inp.opts.prebuilt_ipa.is_none()
        && inp.opts.archive_path.is_none()
    {
        resolve_early_xcode_build_and_dev_dir(
            inp.repo_real,
            inp.effective_vcfg,
            &inp.opts.mode,
            &inp.opts.extra_xcode_args,
        )
    } else {
        (None, String::new())
    };

    // Compute `expected_spm_key` BEFORE seeding/preflight so stale `dd_dir/SourcePackages/checkouts`
    // left from a previous `Package.resolved` revision are NEVER treated as Eligible or published.
    let expected_spm_key =
        worktree_cache::expected_spm_snapshot_key(resolved_path.as_deref(), &xcode_build)
            .ok()
            .flatten();

    // For standalone `Package.swift`, reuse the verified shared global snapshot directly (zero
    // copy, zero `xcodebuild`, shared across all worktrees) when present.
    let standalone_shared_snap = if is_standalone_spm_project
        && !inp.opts.security().untrusted_source()
        && inp.spm_seed_enabled
    {
        expected_spm_key
            .as_deref()
            .map(|k| worktree_cache::spm_store_dir(inp.cache_base).join(k))
            .filter(|snap| worktree_cache::is_complete_spm_snapshot(snap))
    } else {
        None
    };

    // 1. Seed `dd_dir/SourcePackages` from the shared `<cache_base>/source-packages/<key>` store
    //    BEFORE preflight so Worktree 2+ APFS-clones checkouts in ms and enters Direct Engine on
    //    Build #1 without ever invoking `xcodebuild`.
    if wants_direct_spm
        && inp.spm_seed_enabled
        && standalone_shared_snap.is_none()
        && let Err(e) = worktree_cache::seed_source_packages(
            inp.cache_base,
            inp.dd_dir,
            resolved_path.as_deref(),
            &xcode_build,
        )
        && !inp.opts.quiet
    {
        eprintln!("xcloom (local): SwiftPM pre-seed skipped ({e})");
    }

    let dd_sp_early = inp.dd_dir.join("SourcePackages");
    let (dd_sp_valid, spm_verified_initial) = match expected_spm_key.as_deref() {
        Some(expected_key) => {
            let matched = worktree_cache::source_packages_matches_key(inp.dd_dir, expected_key);
            (matched, matched)
        }
        None => (dd_sp_early.is_dir(), false),
    };
    let usable_dd_initial = standalone_shared_snap
        .clone()
        .or_else(|| dd_sp_valid.then_some(dd_sp_early.clone()));

    let mut sp_dirs_early: Vec<PathBuf> = Vec::new();
    if let Some(ref sp) = inp.opts.cloned_source_packages_dir {
        sp_dirs_early.push(sp.clone());
    }
    if let Some(ref usable_dd) = usable_dd_initial
        && !sp_dirs_early.contains(usable_dd)
    {
        sp_dirs_early.push(usable_dd.clone());
    }

    // For explicit `--engine direct` on a standalone `Package.swift` whose remote checkouts aren't
    // pre-seeded yet, resolve once into the shared snapshot so `--engine direct` also works cold
    // from a brand-new worktree!
    let mut usable_dd_initial = usable_dd_initial;
    let mut direct_spm_resolve_error: Option<String> = None;
    if inp.opts.engine == LocalBuildEngine::Direct
        && is_standalone_spm_project
        && wants_direct_spm
        && inp.auto_resolve_spm_enabled
        && may_resolve_into_shared_spm_store(inp.opts)
    {
        let pf = preflight_direct_macos_eligibility_with_cache(
            inp.repo_real,
            inp.effective_vcfg,
            inp.scheme_early,
            inp.platform_early,
            inp.cfg_early,
            &inp.opts.mode,
            inp.opts.security().untrusted_source(),
            inp.has_direct_device_signing,
            inp.has_xcodebuild_override,
            &sp_dirs_early,
            early_dev_dir.as_deref(),
            Some(&project_path),
            None,
            &BTreeMap::new(),
        );
        if let DirectAutoPreflight::NeedsRemoteSpmResolve {
            ref missing_identities,
            ..
        } = pf
        {
            if !inp.opts.quiet {
                eprintln!(
                    "xcloom (local): resolving {} remote SwiftPM package(s) ({}) into shared snapshot...",
                    missing_identities.len(),
                    missing_identities.join(", ")
                );
            }
            let pkg_bg = project_path.clone();
            let confine_bg = xcloom_direct::resolve_trusted_project_confine_root(
                inp.repo_real,
                &pkg_bg,
                inp.effective_vcfg,
                inp.opts.security().untrusted_source(),
            );
            let cache_bg = inp.cache_base.to_path_buf();
            let dev_bg = early_dev_dir.clone();
            let xb_bg = xcode_build.clone();
            let timeout = direct_spm_resolve_timeout();
            let locked_bg = inp.opts.locked_packages;
            match tokio::task::spawn_blocking(move || {
                resolve_standalone_spm_to_shared_snapshot_with_locked(
                    &pkg_bg,
                    &confine_bg,
                    &cache_bg,
                    dev_bg.as_deref(),
                    &xb_bg,
                    timeout,
                    locked_bg,
                )
            })
            .await
            {
                Ok(Ok(snap_dir)) => {
                    usable_dd_initial = Some(snap_dir.clone());
                    if !sp_dirs_early.contains(&snap_dir) {
                        sp_dirs_early.push(snap_dir);
                    }
                }
                Ok(Err(err)) => {
                    direct_spm_resolve_error = Some(format!(
                        "direct standalone SwiftPM auto-resolve failed for missing package(s) [{}]: {err:#}",
                        missing_identities.join(", ")
                    ));
                }
                Err(join_err) => {
                    direct_spm_resolve_error = Some(format!(
                        "direct standalone SwiftPM auto-resolve task failed: {join_err}"
                    ));
                }
            }
        }
    }

    let mut state = match inp.opts.engine {
        LocalBuildEngine::Direct => AutoEngineResolveState {
            engine: LocalBuildEngine::Direct,
            fallback_reason: None,
            invalid_input_error: None,
            direct_spm_resolve_error: None,
            resolved_path,
            usable_dd_source_packages: usable_dd_initial,
            spm_verified_for_publish: spm_verified_initial,
            spm_published_early: false,
            spm_resolve_ms: 0,
            scheme_pre_actions_ran: false,
        },
        LocalBuildEngine::Xcodebuild => AutoEngineResolveState {
            engine: LocalBuildEngine::Xcodebuild,
            fallback_reason: None,
            invalid_input_error: None,
            direct_spm_resolve_error: None,
            resolved_path,
            usable_dd_source_packages: usable_dd_initial,
            spm_verified_for_publish: spm_verified_initial,
            spm_published_early: false,
            spm_resolve_ms: 0,
            scheme_pre_actions_ran: false,
        },
        LocalBuildEngine::Auto
            if let Some(reason) = xcodebuild_only_reason(
                &XcodebuildOnlySwitches::from_options(inp.opts, inp.effective_vcfg),
            ) =>
        {
            let (engine, fallback_reason) = auto_fallback_outcome(reason, inp.opts.quiet);
            AutoEngineResolveState {
                engine,
                fallback_reason,
                invalid_input_error: None,
                direct_spm_resolve_error: None,
                resolved_path,
                usable_dd_source_packages: usable_dd_initial,
                spm_verified_for_publish: spm_verified_initial,
                spm_published_early: false,
                spm_resolve_ms: 0,
                scheme_pre_actions_ran: false,
            }
        }
        LocalBuildEngine::Auto => {
            resolve_auto_engine_for_macos(
                inp,
                &project_path,
                &container_args,
                early_dev_dir.as_deref(),
                &xcode_build,
                resolved_path,
                sp_dirs_early,
                usable_dd_initial,
                spm_verified_initial,
            )
            .await
        }
    };

    // Validate explicit `--configuration` across engines/modes where Direct auto-preflight did not
    // already check `detect_unknown_configuration_error` (e.g. `--engine direct`,
    // `--engine xcodebuild`, or fallback to `xcodebuild` / `archive`) so a misspelled configuration
    // never silently builds Debug into a bogus `<Config>-iphonesimulator/` directory.
    let direct_preflight_already_validated =
        state.engine == LocalBuildEngine::Direct && !inp.opts.dry_run;
    if state.invalid_input_error.is_none()
        && !direct_preflight_already_validated
        && inp.opts.prebuilt_ipa.is_none()
        && inp.opts.archive_path.is_none()
        && (inp.opts.configuration.is_some()
            || !matches!(inp.opts.engine, LocalBuildEngine::Auto)
            || state.engine != LocalBuildEngine::Direct)
        && let Err(cfg_err) = xcloom_direct::validate_local_build_configuration(
            inp.repo_real,
            inp.effective_vcfg,
            inp.cfg_early,
            inp.opts.security().untrusted_source(),
            Some(&project_path),
        )
    {
        state.invalid_input_error = Some(cfg_err);
    }

    LocalEnginePreflightOutcome {
        engine: state.engine,
        fallback_reason: state.fallback_reason,
        invalid_input_error: state.invalid_input_error,
        direct_spm_resolve_error: direct_spm_resolve_error.or(state.direct_spm_resolve_error),
        resolved_package_path: state.resolved_path,
        xcode_build,
        developer_dir: early_dev_dir,
        project_path,
        container_args,
        usable_dd_source_packages: state.usable_dd_source_packages,
        spm_verified_for_publish: state.spm_verified_for_publish,
        spm_published_early: state.spm_published_early,
        spm_resolve_ms: state.spm_resolve_ms,
        scheme_pre_actions_ran: state.scheme_pre_actions_ran,
    }
}

#[cfg(test)]
#[path = "engine_select_tests.rs"]
mod tests;
