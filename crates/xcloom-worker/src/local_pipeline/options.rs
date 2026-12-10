//! `LocalBuildOptions`, Direct Engine remote CAS configuration and scope keys, and untrusted
//! PR input validation.

use super::*;
use crate::zero_trust::*;
use crate::*;
use anyhow::{bail, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_asc::AscCredentials;
use xcloom_cas::{
    compute_direct_cas_scope_key, compute_direct_cas_scope_plan, compute_project_scope_fingerprint,
    compute_spm_flags_fingerprint, find_package_resolved_fingerprint, DirectCasScopePlan,
    DirectRemoteCasConfig,
};
use xcloom_core::config::WorkerRole;
use xcloom_core::config::{ApplePlatform, CloudCredentials, XCLoomRepoConfig};

/// Validate an Xcode scheme name on ingress before passing it to tools or deriving artifact paths.
/// Rejects empty strings, path separators (`/`, `\`), parent traversal (`..`), NUL, ASCII/Unicode
/// control characters, and leading `.` (hidden / dot-directory names).
pub fn validate_scheme_name(scheme: &str) -> Result<()> {
    let trimmed = scheme.trim();
    if trimmed.is_empty() {
        bail!("invalid scheme name: scheme must not be empty");
    }
    if scheme.contains('/')
        || scheme.contains('\\')
        || scheme.contains('\0')
        || scheme.contains("..")
        || trimmed.starts_with('.')
        || scheme.chars().any(|c| c.is_control())
    {
        bail!("invalid scheme name '{scheme}': must not contain path separators, '..', control characters, or leading '.'");
    }
    let mut comps = Path::new(trimmed).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(()),
        _ => bail!("invalid scheme name '{scheme}': must be a single path component"),
    }
}

/// Convert a scheme or target label into a guaranteed single safe path-component stem for
/// `<stem>.xcarchive` / `<stem>.ipa` artifacts strictly under `work_dir`.
pub fn sanitize_artifact_stem(raw: &str) -> String {
    let mut cleaned: String = raw
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == '\0' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    let trimmed = cleaned.trim().trim_start_matches('.').trim();
    if trimmed.is_empty() {
        return "App".to_string();
    }
    let mut comps = Path::new(trimmed).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => trimmed.to_string(),
        _ => "App".to_string(),
    }
}

/// Returns `true` when `--remote-cas` / `XCLOOM_REMOTE_CAS_URL` / `.xcloom.json` `remote_cas`
/// requests automatic XCLoom Cloud credential discovery (`--remote-cas auto`).
pub fn is_auto_remote_cas_sentinel(raw: &str) -> bool {
    raw.trim().eq_ignore_ascii_case("auto")
}

#[derive(Debug, Clone, Default)]
pub struct LocalBuildOptions {
    pub repo_dir: PathBuf,
    pub mode: String,
    pub scheme: String,
    pub platform: String,
    pub team_id: String,
    pub out_ipa: Option<PathBuf>,
    /// Explicit destination path where the produced `.xcarchive` is written and kept.
    pub archive_out: Option<PathBuf>,
    /// Allow replacing an existing XCLoom-generated `.xcarchive` at `archive_out` (requires `.xcloom-archive` sentinel).
    pub overwrite: bool,
    /// Explicit `CFBundleVersion` override instead of auto-generating a monotonic UTC timestamp.
    pub build_number: Option<String>,
    /// `build` only: after a successful build, place the `.app` and dSYMs under
    /// `<products_dir>/<Configuration>-<sdk>/` whatever engine ran (see `products_dir`).
    pub products_dir: Option<PathBuf>,
    /// Run `xcodebuild archive -archivePath ...` directly instead of `xcodebuild build` + assembly.
    pub xcode_archive: bool,
    /// Export via `xcodebuild -exportArchive` (Xcode automatic signing) and never auto-provision ASC assets.
    pub xcode_export: bool,
    /// Explicitly allow ASC write operations (`-allowProvisioningUpdates` and ASC cert/profile auto-provisioning).
    /// Defaults to `false` (strict read-only).
    pub allow_asc_writes: bool,
    /// Optional injected ASC credentials (used by hermetic tests so host `~/.appstoreconnect` is never touched).
    pub asc_creds_override: Option<AscCredentials>,
    /// Optional cache base directory override (used by hermetic tests so host `~/.cache/xcloom` is never touched).
    pub cache_dir_override: Option<PathBuf>,
    /// Optional explicit DerivedData directory override (keeps ephemeral runs like `diff-ui` isolated for automatic cleanup).
    pub derived_data_dir_override: Option<PathBuf>,
    /// Optional explicit local work directory override (keeps ephemeral runs like `diff-ui` isolated for automatic cleanup).
    pub work_dir_override: Option<PathBuf>,
    /// Optional path to `xcodebuild` executable override (defaults to `/usr/bin/xcodebuild`).
    pub xcodebuild_bin_override: Option<PathBuf>,
    pub archive_path: Option<PathBuf>,
    pub prebuilt_ipa: Option<PathBuf>,
    pub p12_path: Option<PathBuf>,
    pub p12_password: String,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub cert_chain_path: Option<PathBuf>,
    pub explicit_profile: Option<PathBuf>,
    pub extension_profiles: Vec<PathBuf>,
    pub profile_search_dirs: Vec<PathBuf>,
    pub adhoc_inspect: bool,
    /// Suppress the `--adhoc-inspect` stderr/report warning when an outer command (such as
    /// `xcloom preview`) intentionally builds unsigned before re-signing the final bundle itself.
    pub suppress_adhoc_inspect_warning: bool,
    pub wait_processing: bool,
    pub changelog: String,
    pub groups: Vec<String>,
    /// Export compliance answer to declare (`usesNonExemptEncryption`); `None` declares nothing.
    pub uses_non_exempt_encryption: Option<bool>,
    /// Submit the processed build for TestFlight Beta App Review (explicit opt-in).
    pub submit_beta_review: bool,
    /// When App Store Connect rejects an upload because the marketing version train is closed,
    /// bump the patch component of `CFBundleShortVersionString` in the built IPA, re-sign, and
    /// retry the upload once.
    pub auto_bump_closed_train: bool,
    pub extra_xcode_args: Vec<String>,
    pub preflight_hook: Option<fn(&Path) -> Result<()>>,
    pub skip_preflight: bool,
    pub untrusted_pr: bool,
    /// Authenticated Hosted Beta tenant own-repo build running inside a disposable `--once` VM
    /// (`mode = "build"`, no signing keys): permits Run Scripts & Swift Macros while still
    /// strictly confining all project paths to `repo_dir` and skipping host provisioning caches.
    pub hosted_ephemeral_vm: bool,
    /// Worker is executing inside an ephemeral golden-image VM (`--ephemeral-vm` /
    /// `XCLOOM_EPHEMERAL_VM=1` / `XCLOOM_WORKER_EPHEMERAL_VM=1`), enabling pre-baked toolchain
    /// probe hydration without altering zero-trust Run Script / Swift Macro policy.
    pub ephemeral_vm: bool,
    /// Explicit per-job security capabilities, set by remote workers from the claim payload.
    /// `None` derives them from `untrusted_pr` / `hosted_ephemeral_vm` (local CLI builds).
    /// Pipeline code reads trust only through [`LocalBuildOptions::security`].
    pub capabilities: Option<crate::job_capabilities::JobSecurityCapabilities>,
    pub resolved_repo_config: Option<XCLoomRepoConfig>,
    /// `--configuration` override (e.g. `Release` for a local simulator build).
    pub configuration: Option<String>,
    pub dry_run: bool,
    pub quiet: bool,
    /// Print cache decisions that are otherwise silent (`build --explain-cache`): today the
    /// `project_generator skipped` line when the generator stamp is unchanged.
    pub explain_cache: bool,
    pub engine: LocalBuildEngine,
    pub cloned_source_packages_dir: Option<PathBuf>,
    /// Enforce locked SwiftPM resolution (`-disableAutomaticPackageResolution -onlyUsePackageVersionsFromResolvedFile -skipPackageUpdates`).
    pub locked_packages: bool,
    /// Disable fixed-path warm build slots for local `xcodebuild` runs (same as `XCLOOM_WARM_SLOTS=0`).
    pub no_warm_slots: bool,
    /// Optional remote `xcloom-server` HTTP base URL for the direct-engine L2 CAS tier (`--remote-cas` / `XCLOOM_REMOTE_CAS_URL` / `.xcloom.json`).
    pub remote_cas_url: Option<String>,
    /// Optional Bearer token for authenticating against `remote_cas_url`.
    pub remote_cas_token: Option<String>,
    /// Pull-only mode for `remote_cas_url` (never pushes blobs or manifests). Automatically forced `true` when `untrusted_pr` is set and `remote_cas_config_override` is `None`.
    pub remote_cas_read_only: bool,
    /// Fail with `remote_cache_unreachable` when the remote cache cannot be read, instead of
    /// building with the local cache only (`--remote-cas-required`).
    pub remote_cas_required: bool,
    /// Optional explicit remote Direct-CAS configuration override (used by remote cluster workers
    /// to attach per-build `X-XCLoom-Build-Id` / `X-XCLoom-Lease` / `X-XCLoom-Worker-Id` headers
    /// and the control plane's authoritative `direct_cas_read_only` flag without consulting the
    /// repository's `.xcloom.json` or host `~/.xcloom/cloud.json`).
    pub remote_cas_config_override: Option<DirectRemoteCasConfig>,
    /// Explicitly disable remote Direct-CAS for this build even if `.xcloom.json` or env specifies one.
    pub remote_cas_disabled: bool,
    /// Optional explicit upload-symbols override (`Some(false)` for `--no-upload-symbols`,
    /// `Some(true)` for explicit opt-in, `None` to defer to `.xcloom.json` / mode default).
    pub upload_symbols: Option<bool>,
    /// Optional trusted `--fallback-config` path (used when resolving `.xcloom.json` `remote_cas` safely under `--untrusted-pr`).
    pub fallback_config_path: Option<PathBuf>,
    /// Optional pre-staged snapshot and CAS outbox hooks installed by a remote runner; `None`
    /// for local builds (see `stage_hooks`).
    pub stage_hooks: Option<std::sync::Arc<dyn super::stage_hooks::LocalStageHooks>>,
    /// Optional shared Direct Engine progress counters observed by remote worker heartbeats.
    pub direct_progress: Option<std::sync::Arc<xcloom_direct::DirectProgressCounters>>,
    /// Optional CLI local-dev SwiftPM bare-repository remote cache configuration (`POST /v1/spm-cache/presign`,
    /// `SpmCacheTrustLevel::LocalDev`, `use_cli_endpoint = true`). Best-effort: falls back cleanly
    /// when offline, unauthenticated, or unconnected.
    pub cli_remote_spm_cache: Option<super::remote_spm_cache::RemoteSpmCacheConfig>,
    /// Compile Swift targets with hot-reload instrumentation (`-enable-implicit-dynamic`) and
    /// isolate direct-build work outputs under the `hot_ready` variant directory.
    pub hot_ready: bool,
    /// Apply the line-preserving SwiftUI `--source-tags` transform via `-vfsoverlay`
    /// (`use-external-names: false`), without mirroring the repository on disk.
    pub source_tags: bool,
    /// Build artifact layout dimension (`DevLayout::SingleBinary` by default; `DevLayout::TwoLayer`
    /// reserved for opt-in two-layer `.dev` builds).
    pub dev_layout: xcloom_direct::DevLayout,
    /// True when the caller explicitly requested `--no-runtime` (disables two-layer `.dev`).
    pub no_runtime: bool,
    /// Optional cooperative cancellation token (wired from CLI `TerminationSignalGuard` for
    /// `build`/`archive`/`testflight`) so both Direct Engine compilers and fallback `xcodebuild`
    /// kill their child process groups cleanly on `SIGINT`/`SIGTERM`.
    pub cancel: Option<xcloom_core::process_guard::CancelToken>,
}

impl LocalBuildOptions {
    /// Security capabilities of this build.
    pub fn security(&self) -> crate::job_capabilities::JobSecurityCapabilities {
        self.capabilities.unwrap_or_else(|| {
            crate::job_capabilities::JobSecurityCapabilities::from_local_flags(
                self.untrusted_pr,
                self.hosted_ephemeral_vm,
            )
        })
    }

    /// Resolve the first-class 3D [`xcloom_direct::BuildVariant`] for this build request.
    ///
    /// Also detects `-enable-implicit-dynamic` passed via `OTHER_SWIFT_FLAGS=...` in
    /// `extra_xcode_args` so hot-ready builds always land in an isolated variant work directory.
    pub fn effective_build_variant(&self) -> xcloom_direct::BuildVariant {
        let implicit_dynamic_in_flags = self.extra_xcode_args.iter().any(|arg| {
            arg.starts_with("OTHER_SWIFT_FLAGS=") && arg.contains("-enable-implicit-dynamic")
        });
        xcloom_direct::BuildVariant {
            source_tags: self.source_tags,
            hot_ready: self.hot_ready || implicit_dynamic_in_flags,
            dev_layout: self.dev_layout,
        }
    }
}

pub(crate) fn read_remote_cas_fields_from_json_file(
    path: &Path,
) -> (Option<String>, bool, Option<String>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (None, false, None);
    };
    if let Ok(cfg) = serde_json::from_str::<XCLoomRepoConfig>(&raw) {
        return (
            cfg.effective_remote_cas_url().map(String::from),
            cfg.remote_cas_read_only,
            cfg.effective_remote_cas_namespace().map(String::from),
        );
    }
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return (None, false, None);
    };
    let url = val
        .get("remote_cas")
        .or_else(|| val.get("remote_cas_url"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let ro = val
        .get("remote_cas_read_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let ns = val
        .get("remote_cas_namespace")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    (url, ro, ns)
}

/// `export.direct_asc_upload: false` once uploaded through `xcrun altool`, which takes the App
/// Store Connect key ID, issuer ID and `.p8` path as command-line arguments that any local user
/// can read with `ps`. altool has no way to take them from the environment, so that path is gone
/// and every TestFlight upload uses the built-in App Store Connect client.
pub fn require_direct_asc_upload(direct_asc_upload: bool) -> Result<()> {
    if !direct_asc_upload {
        bail!(
            "`.xcloom.json` sets `export.direct_asc_upload: false`, which asked for an `xcrun altool` upload; XCLoom no longer uploads with altool because it puts the App Store Connect key ID, issuer ID and .p8 path in the process arguments. Remove `direct_asc_upload` from `.xcloom.json` to upload with the built-in App Store Connect client"
        );
    }
    Ok(())
}

/// Resolve `.xcloom.json` `compilation_mode` / `optimization_level` and `XCLOOM_COMPILATION_MODE`
/// into Swift compiler build settings (`SWIFT_OPTIMIZATION_LEVEL`, `SWIFT_COMPILATION_MODE`),
/// matching remote worker precedence (`XCLOOM_COMPILATION_MODE` overrides `cfg.compilation_mode`;
/// callers apply `cfg.build_settings` and CLI overrides after this map).
pub fn resolve_repo_swift_compiler_settings(
    vcfg: Option<&XCLoomRepoConfig>,
    comp_mode_override: Option<&str>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let clean_override = comp_mode_override.map(str::trim).filter(|s| !s.is_empty());
    let comp_mode = clean_override.or_else(|| {
        vcfg.map(|c| c.compilation_mode.trim())
            .filter(|s| !s.is_empty())
    });
    if let Some(opt_lvl) = vcfg
        .map(|c| c.optimization_level.trim())
        .filter(|s| !s.is_empty())
    {
        out.insert("SWIFT_OPTIMIZATION_LEVEL".into(), opt_lvl.into());
    }
    if let Some(cm) = comp_mode {
        out.insert("SWIFT_COMPILATION_MODE".into(), cm.into());
    }
    out
}

/// Outcome of resolving L2 S3/R2 remote CAS for local `xcodebuild` embedded CAS (`HybridCasStore`).
#[derive(Debug, Clone)]
pub enum LocalXcodebuildL2CasResolution {
    /// No remote CAS URL was configured (or remote CAS was disabled).
    Off,
    /// `s3://` or `r2://` remote CAS resolved with valid credentials.
    S3Active {
        url: String,
        s3_cfg: xcloom_cas::S3Config,
        key_prefix: String,
        read_only: bool,
    },
    /// An `s3://` or `r2://` URL was configured, but credentials/endpoint were missing or invalid.
    Unavailable { url: String, reason: String },
    /// A non-S3/R2 remote CAS URL (e.g. `https://`, `file://`, or `auto`) was configured, which
    /// applies to Direct Engine sync rather than `xcodebuild`'s embedded LLVM CAS S3 L2 store.
    UnsupportedForXcodebuild { url: String, reason: String },
}

impl LocalXcodebuildL2CasResolution {
    pub fn is_active(&self) -> bool {
        matches!(self, Self::S3Active { .. })
    }

    pub fn s3_config(&self) -> Option<&xcloom_cas::S3Config> {
        match self {
            Self::S3Active { s3_cfg, .. } => Some(s3_cfg),
            _ => None,
        }
    }

    pub fn active_url(&self) -> Option<&str> {
        match self {
            Self::S3Active { url, .. } => Some(url.as_str()),
            _ => None,
        }
    }

    pub fn note(&self) -> Option<&str> {
        match self {
            Self::Unavailable { reason, .. } | Self::UnsupportedForXcodebuild { reason, .. } => {
                Some(reason.as_str())
            }
            _ => None,
        }
    }
}

/// Resolve L2 S3/R2 CAS configuration for local `xcodebuild` embedded CAS using a caller-supplied
/// environment lookup (testable without mutating process env).
#[allow(clippy::too_many_arguments)]
pub fn resolve_local_xcodebuild_l2_s3_cas_with_env<F>(
    remote_cas_disabled: bool,
    explicit_url: Option<&str>,
    explicit_read_only: bool,
    untrusted_pr: bool,
    repo_dir: &Path,
    fallback_config_path: Option<&Path>,
    mut env_lookup: F,
) -> LocalXcodebuildL2CasResolution
where
    F: FnMut(&str) -> Option<String>,
{
    if remote_cas_disabled {
        return LocalXcodebuildL2CasResolution::Off;
    }
    let (cfg_url, cfg_ro, _cfg_ns) = if untrusted_pr {
        fallback_config_path
            .filter(|p| p.is_file())
            .map(read_remote_cas_fields_from_json_file)
            .unwrap_or((None, false, None))
    } else {
        let primary = repo_dir.join(".xcloom.json");
        let legacy = repo_dir.join(".velox.json");
        if primary.is_file() {
            read_remote_cas_fields_from_json_file(&primary)
        } else if legacy.is_file() {
            read_remote_cas_fields_from_json_file(&legacy)
        } else if let Some(fb) = fallback_config_path.filter(|p| p.is_file()) {
            read_remote_cas_fields_from_json_file(fb)
        } else {
            (None, false, None)
        }
    };

    let Some(raw_url) = explicit_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            env_lookup("XCLOOM_REMOTE_CAS_URL")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or(cfg_url)
    else {
        return LocalXcodebuildL2CasResolution::Off;
    };

    let env_ro = env_lookup("XCLOOM_REMOTE_CAS_READ_ONLY").is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    });
    let read_only = untrusted_pr || explicit_read_only || cfg_ro || env_ro;

    // The notes below reach the terminal and `--json`; the URL in them never shows a password.
    let shown_url = xcloom_core::redact::redact_url_arg(&raw_url).into_owned();
    match xcloom_cas::resolve_s3_config_from_uri_with_env(&raw_url, env_lookup) {
        Ok(Some((s3_cfg, key_prefix))) => LocalXcodebuildL2CasResolution::S3Active {
            url: raw_url,
            s3_cfg,
            key_prefix,
            read_only,
        },
        Ok(None) => LocalXcodebuildL2CasResolution::UnsupportedForXcodebuild {
            reason: format!(
                "remote CAS '{shown_url}' is not an s3:// or r2:// bucket; embedded xcodebuild CAS L2 uses s3:// or r2:// (continuing with local L1 NVMe CAS)"
            ),
            url: raw_url,
        },
        Err(err) => LocalXcodebuildL2CasResolution::Unavailable {
            reason: xcloom_core::redact::redact_url_userinfo(&format!(
                "remote CAS '{shown_url}' could not enable xcodebuild L2 S3 CAS ({err}); continuing with local L1 NVMe CAS"
            ))
            .into_owned(),
            url: raw_url,
        },
    }
}

/// Resolve L2 S3/R2 CAS configuration for local `xcodebuild` embedded CAS from process env.
pub fn resolve_local_xcodebuild_l2_s3_cas(
    remote_cas_disabled: bool,
    explicit_url: Option<&str>,
    explicit_read_only: bool,
    untrusted_pr: bool,
    repo_dir: &Path,
    fallback_config_path: Option<&Path>,
) -> LocalXcodebuildL2CasResolution {
    resolve_local_xcodebuild_l2_s3_cas_with_env(
        remote_cas_disabled,
        explicit_url,
        explicit_read_only,
        untrusted_pr,
        repo_dir,
        fallback_config_path,
        |k| std::env::var(k).ok(),
    )
}

/// Build `CasStoreOptions` for local `xcodebuild` `HybridCasStore` instances, wiring
/// `kv_namespace` and L2 S3 key prefix / read-only enforcement.
pub fn build_local_xcodebuild_cas_options(
    untrusted_pr: bool,
    xcode_build: &str,
    sdk_version: &str,
    l2: &LocalXcodebuildL2CasResolution,
) -> xcloom_cas::CasStoreOptions {
    let trusted = !untrusted_pr;
    let kv_namespace = if l2.is_active() {
        cache_kv_namespace(
            if trusted { "trusted" } else { "untrusted" },
            xcode_build,
            sdk_version,
        )
    } else {
        String::new()
    };
    let (s3_key_prefix, s3_read_only) = match l2 {
        LocalXcodebuildL2CasResolution::S3Active {
            key_prefix,
            read_only,
            ..
        } => (key_prefix.clone(), *read_only),
        _ => (String::new(), false),
    };
    xcloom_cas::CasStoreOptions {
        kv_namespace,
        s3_key_prefix,
        s3_read_only,
        ..Default::default()
    }
}

pub(crate) fn parse_env_truthy(key: &str) -> bool {
    std::env::var(key).ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Resolve the effective remote direct-CAS client configuration from CLI flags, environment
/// (`XCLOOM_REMOTE_CAS_URL`, `XCLOOM_REMOTE_CAS_TOKEN`, `XCLOOM_REMOTE_CAS_READ_ONLY`,
/// `XCLOOM_REMOTE_CAS_NAMESPACE`, `XCLOOM_REMOTE_CAS_PUSH_FLUSH_MS`, `XCLOOM_TOKEN`),
/// and `.xcloom.json`.
///
/// Hard security invariant:
/// - When `untrusted_pr` is `true`, `read_only` is ALWAYS forced `true` (push disabled).
/// - When `untrusted_pr` is `true`, an untrusted repository's `.xcloom.json` is NEVER consulted
///   for `remote_cas` (only explicit CLI flags, env vars, or a trusted `--fallback-config`).
pub fn resolve_direct_remote_cas_config(
    explicit_url: Option<&str>,
    explicit_token: Option<&str>,
    explicit_read_only: bool,
    untrusted_pr: bool,
    repo_dir: &Path,
    fallback_config_path: Option<&Path>,
) -> Option<DirectRemoteCasConfig> {
    match resolve_direct_remote_cas(
        explicit_url,
        explicit_token,
        explicit_read_only,
        untrusted_pr,
        repo_dir,
        fallback_config_path,
    ) {
        RemoteCasResolution::Ready(cfg) => Some(cfg),
        RemoteCasResolution::Off | RemoteCasResolution::AutoNotLoggedIn => None,
    }
}

/// One-line note shown when `--remote-cas auto` finds no XCLoom Cloud login.
pub const AUTO_REMOTE_CAS_NOT_LOGGED_IN_NOTE: &str =
    "remote CAS off: not logged in; run xcloom login";

/// Outcome of resolving the remote direct-CAS request (see [`resolve_direct_remote_cas_config`]).
#[derive(Debug, Clone)]
pub enum RemoteCasResolution {
    /// No remote CAS was requested.
    Off,
    /// `auto` was requested (flag, `XCLOOM_REMOTE_CAS_URL`, or `.xcloom.json`) but no XCLoom
    /// Cloud credentials resolve, so the build has no remote CAS.
    AutoNotLoggedIn,
    Ready(DirectRemoteCasConfig),
}

/// Same inputs and precedence as [`resolve_direct_remote_cas_config`], keeping the reason when
/// `auto` cannot be used.
pub fn resolve_direct_remote_cas(
    explicit_url: Option<&str>,
    explicit_token: Option<&str>,
    explicit_read_only: bool,
    untrusted_pr: bool,
    repo_dir: &Path,
    fallback_config_path: Option<&Path>,
) -> RemoteCasResolution {
    let (cfg_url, cfg_ro, cfg_ns) = if untrusted_pr {
        fallback_config_path
            .filter(|p| p.is_file())
            .map(read_remote_cas_fields_from_json_file)
            .unwrap_or((None, false, None))
    } else {
        let primary = repo_dir.join(".xcloom.json");
        let legacy = repo_dir.join(".velox.json");
        if primary.is_file() {
            read_remote_cas_fields_from_json_file(&primary)
        } else if legacy.is_file() {
            read_remote_cas_fields_from_json_file(&legacy)
        } else if let Some(fb) = fallback_config_path.filter(|p| p.is_file()) {
            read_remote_cas_fields_from_json_file(fb)
        } else {
            (None, false, None)
        }
    };

    let Some(raw_url) = explicit_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            std::env::var("XCLOOM_REMOTE_CAS_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or(cfg_url)
    else {
        return RemoteCasResolution::Off;
    };

    let explicit_or_env_token = explicit_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            std::env::var("XCLOOM_REMOTE_CAS_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            std::env::var("XCLOOM_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    let (url, token) = if is_auto_remote_cas_sentinel(&raw_url) {
        let Some((cloud_url, cloud_tok)) =
            CloudCredentials::resolve_effective(None, explicit_or_env_token.as_deref())
        else {
            return RemoteCasResolution::AutoNotLoggedIn;
        };
        (cloud_url, Some(cloud_tok))
    } else {
        let tok = explicit_or_env_token.or_else(|| {
            let saved = CloudCredentials::load();
            if !saved.token.trim().is_empty()
                && saved.url.trim().trim_end_matches('/') == raw_url.trim_end_matches('/')
            {
                Some(saved.token)
            } else {
                None
            }
        });
        (raw_url, tok)
    };

    let namespace = std::env::var("XCLOOM_REMOTE_CAS_NAMESPACE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(cfg_ns);

    let background_push_flush_ms = std::env::var("XCLOOM_REMOTE_CAS_PUSH_FLUSH_MS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());

    let read_only = untrusted_pr
        || explicit_read_only
        || cfg_ro
        || parse_env_truthy("XCLOOM_REMOTE_CAS_READ_ONLY");

    let mut cfg = DirectRemoteCasConfig::new(url);
    cfg.bearer_token = token;
    cfg.namespace = namespace;
    cfg.read_only = read_only;
    cfg.background_push_flush_ms = background_push_flush_ms;
    cfg.repo = Some(xcloom_core::config::repo_id_for_dir(repo_dir));
    RemoteCasResolution::Ready(cfg)
}

fn is_valid_git_repo_slug_part(part: &str) -> bool {
    !part.is_empty()
        && part != "."
        && part != ".."
        && !part.contains("..")
        && part.len() <= 100
        && part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Extract a canonical `owner/repo` slug from a Git remote URL (SSH `git@host:owner/repo.git`,
/// `ssh://git@host/owner/repo.git`, or HTTPS `https://host/owner/repo.git`).
pub fn parse_git_remote_repo_slug(remote_url: &str) -> Option<String> {
    let trimmed = remote_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let path_part = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ssh://"))
        .or_else(|| trimmed.strip_prefix("git://"))
    {
        let (_, path) = rest.split_once('/')?;
        path
    } else if let Some((_, path)) = trimmed.split_once(':') {
        path
    } else {
        return None;
    };
    let clean = path_part.trim_matches('/');
    let clean = clean.strip_suffix(".git").unwrap_or(clean);
    let mut segs = clean.split('/');
    let owner = segs.next()?;
    let repo = segs.next()?;
    if segs.next().is_some() {
        return None;
    }
    if !is_valid_git_repo_slug_part(owner) || !is_valid_git_repo_slug_part(repo) {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

/// Detect the repository's `owner/repo` slug from its git `origin` remote (non-fatal if not a git
/// repo or if no `origin` remote is configured).
pub fn detect_git_origin_repo_slug(repo_dir: &Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["remote", "get-url", "origin"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let url = String::from_utf8(out.stdout).ok()?;
    parse_git_remote_repo_slug(&url)
}

fn env_var_is_truthy<F: Fn(&str) -> Option<String>>(env_lookup: &F, key: &str) -> bool {
    env_lookup(key).is_some_and(|v| {
        let t = v.trim();
        !t.is_empty()
            && !matches!(
                t.to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no"
            )
    })
}

fn is_http_control_plane_url(raw: &str) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    low.starts_with("https://") || low.starts_with("http://")
}

/// Pure resolver for CLI local-dev SwiftPM bare-repository remote cache configuration
/// (`POST /v1/spm-cache/presign`, `SpmCacheTrustLevel::LocalDev`, `use_cli_endpoint = true`).
///
/// Returns `None` (falling back cleanly to local-only SwiftPM resolution) whenever:
/// - `untrusted_pr` is set,
/// - `XCLOOM_REMOTE_SPM_CACHE` is explicitly disabled (`0`/`false`/`off`/`no`),
/// - running in CI or inside a cluster worker process,
/// - no `owner/repo` git remote is detected, or
/// - no HTTP(S) XCLoom Cloud CLI credential resolves.
pub fn resolve_local_cli_spm_cache_config_with<F, G>(
    explicit_server_url: Option<&str>,
    explicit_token: Option<&str>,
    untrusted_pr: bool,
    env_lookup: F,
    creds_lookup: G,
    repo_slug: Option<String>,
) -> Option<super::remote_spm_cache::RemoteSpmCacheConfig>
where
    F: Fn(&str) -> Option<String>,
    G: Fn(Option<&str>, Option<&str>) -> Option<(String, String)>,
{
    if untrusted_pr {
        return None;
    }
    if let Some(raw_flag) = env_lookup(super::remote_spm_cache::ENV_REMOTE_SPM_CACHE)
        && matches!(
            raw_flag.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        )
    {
        return None;
    }
    const CI_AND_WORKER_VARS: [&str; 12] = [
        "CI",
        "GITHUB_ACTIONS",
        "BUILDKITE",
        "GITLAB_CI",
        "CIRCLECI",
        "JENKINS_URL",
        "BITRISE_IO",
        "XCODE_CLOUD",
        "TF_BUILD",
        "XCLOOM_WORKER_ID",
        "XCLOOM_EPHEMERAL_VM",
        "XCLOOM_WORKER_EPHEMERAL_VM",
    ];
    if CI_AND_WORKER_VARS
        .iter()
        .any(|k| env_var_is_truthy(&env_lookup, k))
    {
        return None;
    }
    let slug = repo_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let http_url_override = explicit_server_url
        .map(str::trim)
        .filter(|s| is_http_control_plane_url(s));
    let clean_token = explicit_token.map(str::trim).filter(|s| !s.is_empty());
    let (cloud_url, cloud_token) = creds_lookup(http_url_override, clean_token)?;
    let url = cloud_url.trim().trim_end_matches('/').to_string();
    let token = cloud_token.trim().to_string();
    if !is_http_control_plane_url(&url) || token.is_empty() {
        return None;
    }
    let mut cfg = super::remote_spm_cache::RemoteSpmCacheConfig::new(url);
    cfg.bearer_token = Some(token);
    cfg.repo = Some(slug);
    cfg.use_cli_endpoint = true;
    cfg.timeout = super::remote_spm_cache::CLI_REMOTE_SPM_TRANSFER_TIMEOUT;
    Some(cfg)
}

/// Resolve the CLI local-dev SwiftPM bare-repository remote cache configuration from the current
/// process environment, saved `xcloom login` credentials, and git `origin` remote.
pub fn resolve_local_cli_spm_cache_config(
    explicit_server_url: Option<&str>,
    explicit_token: Option<&str>,
    untrusted_pr: bool,
    repo_dir: &Path,
) -> Option<super::remote_spm_cache::RemoteSpmCacheConfig> {
    let repo_slug = detect_git_origin_repo_slug(repo_dir);
    resolve_local_cli_spm_cache_config_with(
        explicit_server_url,
        explicit_token,
        untrusted_pr,
        |k| std::env::var(k).ok(),
        CloudCredentials::resolve_effective,
        repo_slug,
    )
}

/// Compute `(project_scope_key, optional_package_resolved_scope_key)` for a direct-engine build
/// or test invocation using the resolved Xcode toolchain metadata.
pub fn compute_direct_build_scope_keys(
    repo_real: &Path,
    scheme_opt: Option<&str>,
    platform: ApplePlatform,
    configuration: &str,
    domain: &str,
    developer_dir: Option<&Path>,
    cache_dir: &Path,
) -> Result<(String, Option<String>)> {
    let tc = xcloom_direct::direct_macos::probe_macos_direct_toolchain_with_cache(
        platform,
        developer_dir,
        Some(cache_dir),
    )?;
    let proj_fp = compute_project_scope_fingerprint(repo_real, scheme_opt);
    let proj_scope = compute_direct_cas_scope_key(
        domain,
        &tc.xcode_product_build,
        &tc.swift_version,
        platform.as_str(),
        configuration,
        &proj_fp,
    );
    let pkg_scope = find_package_resolved_fingerprint(repo_real).map(|pkg_fp| {
        compute_direct_cas_scope_key(
            "package-resolved",
            &tc.xcode_product_build,
            &tc.swift_version,
            platform.as_str(),
            configuration,
            &pkg_fp,
        )
    });
    Ok((proj_scope, pkg_scope))
}

/// Compute the full [`DirectCasScopePlan`] (private project scope, canonical `Package.resolved`
/// scope, and per-pin cross-repo external SwiftPM scopes bound to `sdk_build_version` and
/// SwiftPM-relevant build flags) for a direct-engine build.
#[allow(clippy::too_many_arguments)]
pub fn compute_direct_build_scope_plan(
    repo_real: &Path,
    scheme_opt: Option<&str>,
    platform: ApplePlatform,
    configuration: &str,
    domain: &str,
    developer_dir: Option<&Path>,
    cache_dir: &Path,
    extra_build_settings: &BTreeMap<String, String>,
) -> Result<DirectCasScopePlan> {
    let tc = xcloom_direct::direct_macos::probe_macos_direct_toolchain_with_cache(
        platform,
        developer_dir,
        Some(cache_dir),
    )?;
    let proj_fp = compute_project_scope_fingerprint(repo_real, scheme_opt);
    let flags_fp = compute_spm_flags_fingerprint(extra_build_settings);
    Ok(compute_direct_cas_scope_plan(
        repo_real,
        &proj_fp,
        domain,
        &tc.xcode_product_build,
        &tc.swift_version,
        &tc.sdk_build_version,
        platform.as_str(),
        configuration,
        flags_fp.as_deref(),
    ))
}

pub fn validate_local_untrusted_pr_inputs(
    repo_real: &Path,
    mode: &str,
    vcfg: Option<&XCLoomRepoConfig>,
    extra_xcode_args: &[String],
) -> Result<()> {
    validate_untrusted_pr_inputs(repo_real, mode, vcfg, extra_xcode_args, true)
}

pub fn validate_untrusted_pr_inputs(
    repo_real: &Path,
    mode: &str,
    vcfg: Option<&XCLoomRepoConfig>,
    extra_xcode_args: &[String],
    is_local: bool,
) -> Result<()> {
    let (slot_id, policy_context) = if is_local {
        (LOCAL_UNTRUSTED_PR_SLOT, "in local `--untrusted-pr` build")
    } else {
        ("untrusted-pr", "on signing-capable worker")
    };
    let candidate_dirs = enforce_repo_plugin_policy_with_context(repo_real, false, policy_context)?;
    if let Some(cfg) = vcfg {
        if !cfg.scheme.trim().is_empty() {
            validate_scheme_name(&cfg.scheme)?;
        }
        if !cfg.pre_generate_signing_mac.trim().is_empty() {
            if is_local {
                bail!(
                    "refusing to execute repo shell hook `pre_generate_signing_mac` in local `--untrusted-pr` build (remove `pre_generate_signing_mac` from `.xcloom.json`, pass a trusted `--fallback-config`, or omit `--untrusted-pr` only after reviewing the repository)"
                );
            }
            bail!("refusing to execute repo shell hook `pre_generate_signing_mac` on untrusted PR");
        }
        validate_repo_config_zero_trust_in_dirs(
            cfg,
            mode,
            true,
            WorkerRole::Auto,
            &[],
            false,
            slot_id,
            &candidate_dirs,
        )?;
    }
    let mut non_kv_args: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while idx < extra_xcode_args.len() {
        let arg = &extra_xcode_args[idx];
        if arg.eq_ignore_ascii_case("-xcconfig") {
            let Some(cfg_arg) = extra_xcode_args.get(idx + 1) else {
                bail!(
                    "refusing dangling `-xcconfig` argument in extra_xcode_args {policy_context}"
                );
            };
            let cfg_p = if Path::new(cfg_arg).is_absolute() {
                PathBuf::from(cfg_arg)
            } else {
                repo_real.join(cfg_arg)
            };
            xcloom_direct::ensure_path_confined_to_source_root(
                &cfg_p,
                repo_real,
                "extra_xcode_args -xcconfig",
            )?;
            inspect_single_xcconfig_for_untrusted_settings(&cfg_p, repo_real, &candidate_dirs)?;
            idx += 2;
            continue;
        }
        if let Some((k, v)) = arg.split_once('=') {
            validate_repo_xcode_setting_in_dirs(
                true,
                WorkerRole::Auto,
                &[],
                false,
                slot_id,
                "extra_xcode_args",
                k,
                v,
                &candidate_dirs,
            )?;
        } else {
            if contains_compiler_plugin_or_macro_flag_in_dirs(
                "EXTRA_XCODE_ARG",
                arg,
                &candidate_dirs,
            ) {
                bail!(
                    "refusing untrusted compiler plugin/macro flag '{arg}' in extra_xcode_args {policy_context}"
                );
            }
            non_kv_args.push(arg.as_str());
        }
        idx += 1;
    }
    if !non_kv_args.is_empty()
        && contains_compiler_plugin_or_macro_flags_in_dirs(
            "EXTRA_XCODE_ARG",
            &non_kv_args,
            &candidate_dirs,
        )
    {
        bail!(
            "refusing untrusted compiler plugin/macro flag sequence in extra_xcode_args {policy_context}"
        );
    }
    Ok(())
}
