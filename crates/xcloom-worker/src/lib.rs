//! XCLoom local build pipeline orchestration: project-generator stamp cache, source-tree
//! sync, worktree caches, Direct Engine and `xcodebuild` local builds, and the zero-trust
//! repository policy shared with remote runners.

pub mod cache_explain;
pub mod dev_provision;
pub mod gen_cache;
pub mod job_capabilities;
pub mod job_io;
pub mod local_pipeline;
pub mod macho_rpath;
pub mod nofollow;
pub mod product_reuse;
pub mod scheme_discovery;
pub mod swift_priors;
pub mod test_flakes;
#[cfg(test)]
mod tests;
pub mod toolchain_select;
pub mod workspace_reconcile;
pub mod worktree_cache;
pub mod zero_trust;

pub use dev_provision::{
    discover_dev_provision_targets, validate_dev_bundle_id_suffix, DevProvisionDiscovery,
    DiscoveredDevTarget, DEFAULT_DEV_BUNDLE_ID_SUFFIX,
};
pub use gen_cache::*;
pub use job_capabilities::JobSecurityCapabilities;
pub use job_io::{
    apply_clean_build_env, build_cache_settings, post_finish_with_retry, sync_source_from_manifest,
};
pub use local_pipeline::products_dir::ProductsDirError;
pub use local_pipeline::remote_spm_cache::{
    extract_and_verify_bare_repositories_archive, extract_bare_repositories_archive,
    normalize_and_validate_bare_repo_member, overlap_spm_and_cas_stages,
    pack_bare_repositories_zstd, remote_spm_auth_error_count, remote_spm_cache_enabled,
    restore_remote_bare_spm, restore_remote_bare_spm_verified, save_remote_bare_spm,
    verify_bare_repositories_against_pins, BareSpmArchiveLimits, BareSpmCacheKey,
    BareSpmRestoreOutcome, BareSpmSaveOutcome, LocalBareSpmStore, OverlapStageTimings,
    RemoteSpmCacheConfig, SpmCacheTrustLevel, CLI_REMOTE_SPM_PRESIGN_TIMEOUT,
    CLI_REMOTE_SPM_TRANSFER_TIMEOUT, ENV_REMOTE_SPM_CACHE,
};
pub use local_pipeline::warm_slots::{
    clean_warm_slot_pool, list_warm_slot_pool_status, repo_key_for_worktree, warm_slots_root,
    WarmSlotCleanOutcome, WarmSlotConfig, WarmSlotStatusEntry,
};
pub use local_pipeline::xcodebuild_passthrough::{
    hosted_direct_cas_xcodebuild_notice, is_query_only_xcodebuild_args,
    resolve_passthrough_repo_root, run_xcodebuild_passthrough, XcodebuildPassthroughOptions,
    XcodebuildPassthroughOutcome,
};
pub use local_pipeline::{
    absorb_pack_ipa_result, apply_framework_env, apply_framework_env_with_config,
    attach_framework_env_warnings, build_local_xcodebuild_cas_options,
    build_trace_report_from_direct_result, cache_kv_namespace, cas_l1_dir_for_trust,
    collect_framework_env_warnings, compute_direct_build_scope_keys,
    default_local_derived_data_dir, default_local_work_dir, detect_git_origin_repo_slug,
    direct_auto_resolve_spm_enabled, direct_spm_resolve_timeout, effective_internal_only,
    enforce_worker_testflight_gates, format_compiler_warnings_human, is_auto_remote_cas_sentinel,
    load_latest_build_trace, merge_dedup_diagnostics, pack_ipa_and_record_asc_writes,
    pack_ipa_with_asc_provisioning, parse_git_remote_repo_slug, persist_build_trace_report,
    prepare_local_project_generator, probe_local_direct_device_signing, require_direct_asc_upload,
    resolve_direct_remote_cas, resolve_direct_remote_cas_config,
    resolve_early_xcode_build_and_dev_dir, resolve_local_asc_auth_flags,
    resolve_local_build_engine, resolve_local_build_platform, resolve_local_cli_spm_cache_config,
    resolve_local_cli_spm_cache_config_with, resolve_local_configuration,
    resolve_local_configuration_for, resolve_local_configuration_for_project,
    resolve_local_xcodebuild_l2_s3_cas, resolve_local_xcodebuild_l2_s3_cas_with_env,
    resolve_repo_swift_compiler_settings, resolve_standalone_spm_to_shared_snapshot,
    resolve_standalone_spm_to_shared_snapshot_with_locked, run_local_pipeline,
    runner_failure_diagnostics, sanitize_artifact_stem, short_unix_socket_tempdir,
    sync_build_warnings, traces_dir, validate_local_untrusted_pr_inputs, validate_scheme_name,
    verified_source_packages_snapshot, verified_source_packages_snapshot_in, AscPackOptions,
    AscPackedIpaResult, AsyncDsymJoinGuard, BuildTraceSource, LoadedBuildTrace, LocalBuildEngine,
    LocalBuildOptions, LocalPipelineEngineError, LocalProjectGenOutcome,
    LocalXcodebuildL2CasResolution, RemoteCacheUnreachable, RemoteCasResolution,
    TempDirCleanupGuard, TempFileCleanupGuard, AUTO_REMOTE_CAS_NOT_LOGGED_IN_NOTE,
};
pub use scheme_discovery::{discover_xcode_target, discover_xcode_target_with_env};
pub use toolchain_select::{
    deployment_target_xcode_setting_key, inject_sdk_manifest_metadata,
    is_trusted_system_developer_dir, load_baked_toolchain_probe, probe_worker_toolchain_metadata,
    probe_worker_toolchain_metadata_for_worker, probe_worker_toolchain_metadata_with_baked_env,
    probe_worker_toolchain_metadata_with_baked_options, resolve_job_xcode_install,
    resolve_job_xcode_install_with_overrides, select_developer_dir, toolchain_policy_for_mode,
    xcode_build_version, xcode_major_version, BakedInstalledXcode, BakedSdkEntry,
    BakedToolchainProbe, WorkerToolchainMetadata, DEFAULT_TOOLCHAIN_PROBE_FILE, ENV_EPHEMERAL_VM,
    ENV_TOOLCHAIN_PROBE_FILE, ENV_WORKER_EPHEMERAL_VM,
};
pub use xcloom_core::config::WorkerRole;
#[cfg(target_os = "macos")]
pub use zero_trust::run_and_audit_expanded_xcode_build_settings;
pub use zero_trust::{
    audit_expanded_xcode_build_settings_json, build_scrubbed_untrusted_build_env,
    can_execute_job_on_worker, can_run_repo_shell_hook, contains_compiler_plugin_or_macro_flag,
    contains_compiler_plugin_or_macro_flag_in_dirs,
    contains_compiler_plugin_or_macro_flags_in_dirs, enforce_repo_plugin_policy,
    enforce_repo_policy_with_mode, is_dangerous_build_env_key, is_dangerous_xcode_setting_key,
    is_safe_untrusted_subprocess_env_key, parse_job_hosted_ephemeral_vm, parse_job_untrusted_pr,
    resolve_zero_trust_job_policy, resolve_zero_trust_job_policy_for_job,
    resolve_zero_trust_job_policy_for_pr, untrusted_preflight_arch_sdk_matrix,
    validate_repo_xcode_setting, validate_repo_xcode_setting_in_dirs,
    xcodebuild_plugin_validation_args, LoadedRepoConfigWithSource, RepoScanMode,
    ZeroTrustJobPolicy, LOCAL_UNTRUSTED_PR_SLOT,
};

/// Shared outbound HTTP client for unit tests so loopback test servers do not reload macOS
/// Keychain TLS roots per test via `reqwest::Client::new()`.
#[cfg(test)]
pub(crate) fn shared_test_http_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            xcloom_core::http_client::builder()
                .build()
                .expect("shared worker test HTTP client")
        })
        .clone()
}
