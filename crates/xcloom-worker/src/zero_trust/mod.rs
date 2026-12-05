pub(crate) mod scan;
pub(crate) mod settings;

pub(crate) use scan::{
    check_dirs_for_default_rpath_files, enforce_repo_plugin_policy_with_context,
    inspect_single_xcconfig_for_untrusted_settings, push_unique_dir,
};
pub use scan::{enforce_repo_plugin_policy, enforce_repo_policy_with_mode, RepoScanMode};
#[cfg(target_os = "macos")]
pub use settings::run_and_audit_expanded_xcode_build_settings;
pub use settings::{
    audit_expanded_xcode_build_settings_json, build_scrubbed_untrusted_build_env,
    contains_compiler_plugin_or_macro_flag, contains_compiler_plugin_or_macro_flag_in_dirs,
    contains_compiler_plugin_or_macro_flags_in_dirs, is_dangerous_xcode_setting_key,
    is_safe_untrusted_subprocess_env_key, untrusted_preflight_arch_sdk_matrix,
    validate_repo_xcode_setting, validate_repo_xcode_setting_in_dirs,
    xcodebuild_plugin_validation_args,
};

use anyhow::{bail, Result};
use serde_json::Value;
use std::path::PathBuf;
use xcloom_core::config::WorkerRole;
use xcloom_core::config::XCLoomRepoConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZeroTrustJobPolicy {
    pub effective_has_signing: bool,
    pub is_trusted_slot: bool,
    pub allow_repo_shell_hooks: bool,
    pub allow_untrusted_plugins: bool,
    pub hosted_ephemeral_vm: bool,
}

impl ZeroTrustJobPolicy {
    pub fn repo_scan_mode(&self) -> RepoScanMode {
        if !self.allow_untrusted_plugins {
            RepoScanMode::StrictZeroTrust
        } else if self.hosted_ephemeral_vm {
            RepoScanMode::HostedEphemeralVm
        } else {
            RepoScanMode::Trusted
        }
    }
}

pub fn resolve_zero_trust_job_policy(
    has_asc_signing: bool,
    role: WorkerRole,
    trusted_slots: &[String],
    allow_generator_on_signer: bool,
    job_slot_id: &str,
) -> ZeroTrustJobPolicy {
    resolve_zero_trust_job_policy_for_job(
        has_asc_signing,
        role,
        trusted_slots,
        allow_generator_on_signer,
        job_slot_id,
        false,
        false,
        false,
        false,
    )
}

pub fn resolve_zero_trust_job_policy_for_pr(
    has_asc_signing: bool,
    role: WorkerRole,
    trusted_slots: &[String],
    allow_generator_on_signer: bool,
    job_slot_id: &str,
    untrusted_pr: bool,
) -> ZeroTrustJobPolicy {
    resolve_zero_trust_job_policy_for_job(
        has_asc_signing,
        role,
        trusted_slots,
        allow_generator_on_signer,
        job_slot_id,
        untrusted_pr,
        false,
        false,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_zero_trust_job_policy_for_job(
    has_asc_signing: bool,
    role: WorkerRole,
    trusted_slots: &[String],
    allow_generator_on_signer: bool,
    job_slot_id: &str,
    untrusted_pr: bool,
    hosted_ephemeral_vm: bool,
    worker_once: bool,
    worker_ephemeral_vm: bool,
) -> ZeroTrustJobPolicy {
    let effective_has_signing = has_asc_signing && role != WorkerRole::CompileOnly;
    if untrusted_pr {
        return ZeroTrustJobPolicy {
            effective_has_signing,
            is_trusted_slot: false,
            allow_repo_shell_hooks: false,
            allow_untrusted_plugins: false,
            hosted_ephemeral_vm: false,
        };
    }
    if hosted_ephemeral_vm {
        // Defense in depth: Tier B relaxation (`hosted_ephemeral_vm`) is ONLY permitted on
        // non-signing compile-only ephemeral `--once` VM workers (`--once` AND `--ephemeral-vm`).
        // Any persistent, shared, non-ephemeral, or signing-capable worker MUST fail closed into
        // strict zero-trust mode (never relaxing Run Scripts / Swift Macros).
        if effective_has_signing
            || role != WorkerRole::CompileOnly
            || !worker_once
            || !worker_ephemeral_vm
        {
            return ZeroTrustJobPolicy {
                effective_has_signing,
                is_trusted_slot: false,
                allow_repo_shell_hooks: false,
                allow_untrusted_plugins: false,
                hosted_ephemeral_vm: false,
            };
        }
        return ZeroTrustJobPolicy {
            effective_has_signing: false,
            is_trusted_slot: false,
            allow_repo_shell_hooks: true,
            allow_untrusted_plugins: true,
            hosted_ephemeral_vm: true,
        };
    }
    let is_trusted_slot =
        !trusted_slots.is_empty() && trusted_slots.iter().any(|s| s == job_slot_id);
    let allow_untrusted_plugins =
        !(effective_has_signing && !is_trusted_slot && !allow_generator_on_signer);
    ZeroTrustJobPolicy {
        effective_has_signing,
        is_trusted_slot,
        allow_repo_shell_hooks: allow_untrusted_plugins,
        allow_untrusted_plugins,
        hosted_ephemeral_vm: false,
    }
}

fn has_explicit_fork_pr_markers(job: &Value) -> bool {
    let is_fork_pr = job
        .get("is_fork_pr")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let top_untrusted_pr = job
        .get("untrusted_pr")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let extra = job.get("extra");
    let extra_untrusted_pr = extra
        .and_then(|e| e.get("untrusted_pr"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let extra_submitter_pr = extra
        .and_then(|e| e.get("submitter_untrusted_pr"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let extra_submitter_source = extra
        .and_then(|e| e.get("untrusted_source"))
        .is_some_and(|v| {
            v.as_bool().unwrap_or(false)
                || v.as_str()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("submitter"))
        });
    is_fork_pr
        || top_untrusted_pr
        || extra_untrusted_pr
        || extra_submitter_pr
        || extra_submitter_source
}

/// True ONLY for Tier B authenticated Hosted Beta tenant own-repo builds (`mode = "build"`,
/// server-owned `hosted_ephemeral_vm = true`, and zero fork-PR markers).
pub fn parse_job_hosted_ephemeral_vm(job: &Value) -> bool {
    if has_explicit_fork_pr_markers(job) {
        return false;
    }
    let mode_ok = job
        .get("mode")
        .and_then(|v| v.as_str())
        .map(|s| s.trim() == "build")
        .unwrap_or(true);
    if !mode_ok {
        return false;
    }
    let top_flag = job
        .get("hosted_ephemeral_vm")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let extra_flag = job
        .get("extra")
        .and_then(|e| e.get("hosted_ephemeral_vm"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    top_flag || extra_flag
}

pub fn parse_job_untrusted_pr(job: &Value) -> bool {
    if has_explicit_fork_pr_markers(job) {
        return true;
    }
    if parse_job_hosted_ephemeral_vm(job) {
        return false;
    }
    job.get("untrusted")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

pub type LoadedRepoConfigWithSource = Option<(XCLoomRepoConfig, Option<PathBuf>)>;

pub fn can_execute_job_on_worker(
    role: WorkerRole,
    has_asc_signing: bool,
    trusted_slots: &[String],
    job_slot_id: &str,
    mode: &str,
) -> Result<()> {
    if !trusted_slots.is_empty() && !trusted_slots.iter().any(|s| s == job_slot_id) {
        bail!("refusing job for untrusted slot '{job_slot_id}' (trusted_slots={trusted_slots:?})");
    }
    let is_signing_job = mode == "archive" || mode == "testflight";
    if role == WorkerRole::CompileOnly && is_signing_job {
        bail!("compile-only worker refuses {mode} job");
    }
    if role == WorkerRole::SigningOnly && !matches!(mode, "archive" | "testflight") {
        bail!("signing-only worker refuses mode={mode} job (allowed: archive, testflight)");
    }
    if is_signing_job && !(has_asc_signing && role != WorkerRole::CompileOnly) {
        bail!("worker lacks signing credentials for {mode} job");
    }
    Ok(())
}

/// Synthetic slot identifier used by local `xcloom build --untrusted-pr` validation
/// so refusal diagnostics give local guidance instead of remote worker daemon flags.
pub const LOCAL_UNTRUSTED_PR_SLOT: &str = "local-untrusted-pr";

/// Zero-trust guard against multi-tenant RCE on signing nodes:
/// A worker holding ASC / signing credentials (`has_asc_signing && role != CompileOnly`)
/// refuses to execute arbitrary `.xcloom.json` shell hooks (`project_generator`,
/// `pre_generate_signing_mac`, `build_queue_script`) unless explicitly permitted via
/// `--allow-generator-on-signer` or the job's `slot_id` is in `--trusted-slots`.
pub fn can_run_repo_shell_hook(
    has_asc_signing: bool,
    role: WorkerRole,
    trusted_slots: &[String],
    allow_generator_on_signer: bool,
    job_slot_id: &str,
    hook_name: &str,
) -> Result<()> {
    if !trusted_slots.is_empty() && !trusted_slots.iter().any(|s| s == job_slot_id) {
        bail!(
            "refusing {hook_name} for untrusted slot '{job_slot_id}' (worker trusted_slots={trusted_slots:?})"
        );
    }
    let zt = resolve_zero_trust_job_policy(
        has_asc_signing,
        role,
        trusted_slots,
        allow_generator_on_signer,
        job_slot_id,
    );
    if !zt.allow_untrusted_plugins {
        if job_slot_id == LOCAL_UNTRUSTED_PR_SLOT {
            bail!(
                "refusing to execute repo shell hook `{hook_name}` in local `--untrusted-pr` build (remove `{hook_name}` from `.xcloom.json`, pass a trusted `--fallback-config`, or omit `--untrusted-pr` only after reviewing the repository)"
            );
        }
        bail!(
            "refusing to execute repo shell hook `{hook_name}` on signing-capable worker (pass `--trusted-slots {job_slot_id}` or `--allow-generator-on-signer`, or run compile jobs on a `--role compile-only` worker)"
        );
    }
    Ok(())
}

pub fn is_dangerous_build_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    upper.starts_with("DYLD_")
        || upper.starts_with("LD_")
        || upper.starts_with("ASC_")
        || upper.starts_with("XCLOOM_")
        || upper.starts_with("SSH_")
        || upper.starts_with("SWIFT_DRIVER_")
        || upper.starts_with("GIT_SSH")
        || matches!(
            upper.as_str(),
            "PATH"
                | "DEVELOPER_DIR"
                | "SDKROOT"
                | "HOME"
                | "BASH_ENV"
                | "ENV"
                | "ZDOTDIR"
                | "SHELLOPTS"
                | "BASHOPTS"
                | "CDPATH"
                | "IFS"
                | "PROMPT_COMMAND"
                | "CC"
                | "CXX"
                | "LD"
                | "AR"
                | "RANLIB"
                | "CODESIGN_ALLOCATE"
                | "SWIFT_EXEC"
                | "RUSTC_WRAPPER"
                | "GIT_EXEC_PATH"
                | "SWIFTPM_ENABLE_PLUGINS"
        )
}
