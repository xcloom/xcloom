//! Local build pipeline orchestration (`xcloom build/archive/testflight --local`).

mod archive_check;
#[cfg(feature = "oracle-tests")]
pub use archive_check::verify_direct_archive;
pub mod cas_push_overlap;
pub mod direct;
mod engine;
pub mod engine_select;
mod framework_env;
mod ios_signing;
mod options;
#[cfg(test)]
mod override_dir_tests;
mod pipeline;
pub mod products_dir;
pub mod remote_cas_fallback;
mod remote_policy;
pub mod remote_spm_cache;
mod report;
mod spm_resolve;
pub mod stage_hooks;
mod support;
pub mod trace_store;
pub mod warm_slots;
mod work_dirs;
pub mod xcodebuild;
pub mod xcodebuild_passthrough;
mod xcodebuild_progress;

pub use engine::{
    resolve_local_build_engine, resolve_local_build_platform, resolve_local_configuration,
    resolve_local_configuration_for, resolve_local_configuration_for_project, LocalBuildEngine,
    LocalPipelineEngineError,
};
#[cfg(test)]
pub(crate) use engine_select::may_resolve_into_shared_spm_store;
pub(crate) use engine_select::{
    may_publish_shared_source_packages, select_local_engine_with_spm_preflight,
};
pub use engine_select::{
    xcodebuild_only_reason, LocalEnginePreflightInput, LocalEnginePreflightOutcome,
    XcodebuildOnlySwitches,
};
#[cfg(test)]
pub use framework_env::check_local_framework_prerequisites;
#[cfg(test)]
pub(crate) use framework_env::session_independent_framework_env_config;
pub use framework_env::{
    apply_framework_env, apply_framework_env_with_config, collect_framework_env_warnings,
};
pub(crate) use framework_env::{
    apply_framework_env_for_container, check_local_framework_prerequisites_with_env_and_container,
    collect_user_explicit_env_keys, FRAMEWORK_LOCALE_KEYS, FRAMEWORK_TOOL_OVERRIDE_KEYS,
};
pub use options::validate_untrusted_pr_inputs;
pub use options::{
    build_local_xcodebuild_cas_options, compute_direct_build_scope_keys,
    compute_direct_build_scope_plan, detect_git_origin_repo_slug, is_auto_remote_cas_sentinel,
    parse_git_remote_repo_slug, require_direct_asc_upload, resolve_direct_remote_cas,
    resolve_direct_remote_cas_config, resolve_local_cli_spm_cache_config,
    resolve_local_cli_spm_cache_config_with, resolve_local_xcodebuild_l2_s3_cas,
    resolve_local_xcodebuild_l2_s3_cas_with_env, resolve_repo_swift_compiler_settings,
    sanitize_artifact_stem, validate_local_untrusted_pr_inputs, validate_scheme_name,
    LocalBuildOptions, LocalXcodebuildL2CasResolution, RemoteCasResolution,
    AUTO_REMOTE_CAS_NOT_LOGGED_IN_NOTE,
};
pub use pipeline::{probe_local_direct_device_signing, run_local_pipeline};
pub use remote_cas_fallback::RemoteCacheUnreachable;
pub use remote_policy::resolve_local_allow_asc_auto_provision;
pub(crate) use remote_policy::resolve_local_asc_auth_flags;
pub use remote_policy::{
    absorb_pack_ipa_result, build_remote_inc_archive_extra_settings, parse_remote_allow_asc_writes,
    resolve_remote_asc_policy,
};
pub use report::{
    format_compiler_warnings_human, merge_dedup_diagnostics, runner_failure_diagnostics,
    sync_build_warnings,
};
pub use spm_resolve::direct_spm_seed_enabled;
#[cfg(test)]
pub(crate) use spm_resolve::env_val_not_off;
pub use spm_resolve::{
    direct_auto_resolve_spm_enabled, direct_spm_resolve_timeout,
    resolve_early_xcode_build_and_dev_dir, resolve_standalone_spm_to_shared_snapshot,
    resolve_standalone_spm_to_shared_snapshot_with_locked, verified_source_packages_snapshot,
    verified_source_packages_snapshot_in,
};
pub(crate) use spm_resolve::{
    publish_direct_source_packages_if_present, resolve_direct_container_args_and_path,
    resolve_remote_spm_for_direct, DirectRemoteSpmResolveInput,
};
pub use support::extract_direct_engine_diagnostics;
pub use support::platform_for_cache;
pub use support::{
    attach_framework_env_warnings, attach_prereq_warnings, cache_kv_namespace,
    cas_l1_dir_for_trust, enforce_worker_testflight_gates, short_unix_socket_tempdir,
    AsyncDsymJoinGuard, TempDirCleanupGuard, TempFileCleanupGuard, ADHOC_INSPECT_WARNING,
};
pub use trace_store::{
    build_trace_report_from_direct_result, load_latest_build_trace, persist_build_trace_report,
    traces_dir, BuildTraceSource, LoadedBuildTrace,
};
#[cfg(test)]
pub(crate) use work_dirs::resolve_local_pipeline_dirs;
pub use work_dirs::{default_local_derived_data_dir, default_local_work_dir};
pub(crate) use work_dirs::{prepare_local_work_dir, resolve_local_pipeline_dirs_with_overrides};

// Cross-submodule helpers shared with sibling modules via `use super::*;`.
use spm_resolve::infer_shared_scheme_for_spm_resolve;

use crate::toolchain_select::*;
use crate::*;
use anyhow::Result;
use std::path::Path;
use xcloom_core::config::XCLoomRepoConfig;

/// Result of preparing/running `.xcloom.json`'s `project_generator` for a local build or test.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalProjectGenOutcome {
    /// True when `project_generator` executed during this invocation.
    pub ran: bool,
    /// True when `project_generator` was configured and skipped because `.xcloom-gen-stamp` matched.
    pub skipped_fresh: bool,
    /// Optional `XCLOOM-XCODEGEN-STALE` warning when regeneration did not run and the project is stale.
    pub warning: Option<String>,
}

/// Run the configured `.xcloom.json` `project_generator` for a local build or test run (both Direct
/// Engine and `xcodebuild`), unless `--untrusted-pr`, `--dry-run`, or `.xcloom-gen-stamp` already
/// proves the generated container is up to date. Returns an accurate `XCLOOM-XCODEGEN-STALE`
/// warning only when the project is stale and regeneration could not run.
///
/// `quiet` suppresses the `project_generator skipped` line; builds print it only under
/// `--explain-cache`.
pub fn prepare_local_project_generator(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    mode: &str,
    developer_dir_override: Option<&Path>,
    untrusted_pr: bool,
    dry_run: bool,
    quiet: bool,
) -> Result<LocalProjectGenOutcome> {
    let Some(cfg) = vcfg.filter(|c| !c.project_generator.trim().is_empty()) else {
        return Ok(LocalProjectGenOutcome {
            ran: false,
            skipped_fresh: false,
            warning: crate::gen_cache::stale_xcodegen_project_warning_for_config(
                repo_real,
                vcfg,
                untrusted_pr,
                dry_run,
            ),
        });
    };
    if untrusted_pr || dry_run {
        return Ok(LocalProjectGenOutcome {
            ran: false,
            skipped_fresh: false,
            warning: crate::gen_cache::stale_xcodegen_project_warning_for_config(
                repo_real,
                Some(cfg),
                untrusted_pr,
                dry_run,
            ),
        });
    }
    let policy = worktree_cache::CachePolicy::from_process_env();
    let (mut build_env, _) = worktree_cache::stable_build_env(std::env::vars(), &policy);
    build_env.insert(
        "PATH".into(),
        "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin".into(),
    );
    let dev_dir = developer_dir_override
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| {
            resolve_job_xcode_install(Some(repo_real), None, Some(cfg), mode)
                .map(|x| x.developer_dir.to_string_lossy().into_owned())
                .unwrap_or_else(|_| select_developer_dir())
        });
    if !dev_dir.is_empty() {
        build_env.insert("DEVELOPER_DIR".into(), dev_dir);
    }
    let user_explicit_keys = collect_user_explicit_env_keys(&policy, Some(cfg));
    for (k, v) in &cfg.build_env {
        build_env.insert(k.clone(), v.clone());
    }
    let _ = apply_framework_env(repo_real, &mut build_env, &user_explicit_keys);
    let ran = run_or_skip_project_generator(
        repo_real,
        &cfg.project_generator,
        &cfg.workspace,
        &cfg.project,
        &build_env,
    )?;
    if !ran && !quiet {
        eprint!("{GEN_SKIPPED_LOG_LINE}");
    }
    Ok(LocalProjectGenOutcome {
        ran,
        skipped_fresh: !ran,
        warning: None,
    })
}
