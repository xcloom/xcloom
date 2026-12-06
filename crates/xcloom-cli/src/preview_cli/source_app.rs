//! Resolves the `.app` that `xcloom preview` installs: unpacks a given `.app`, `.ipa`, or
//! `.xcarchive`, or builds the project locally after choosing how that build is signed.

use super::{probe_has_matching_cached_signing_readonly, PreviewOptions};

use crate::ota_cli::{locate_app_in_extracted_dir, unpack_ipa_for_ota};
use anyhow::{anyhow, bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_sign::ProvisioningProfileMeta;
use xcloom_worker::{run_local_pipeline, LocalBuildEngine, LocalBuildOptions};

pub(super) fn resolve_preview_prov_cache_dir() -> Option<PathBuf> {
    xcloom_core::cache_root::local_cache_override()
        .map(|d| d.join("provisioning"))
        .or_else(|| {
            (!xcloom_core::config::is_cargo_test_process())
                .then(xcloom_asc::default_provisioning_cache_dir)
        })
}

fn resolve_preview_team_hint(
    opts: &PreviewOptions,
    explicit_profile_meta: Option<&ProvisioningProfileMeta>,
) -> String {
    let mut team = opts.team_id.trim().to_string();
    if team.is_empty()
        && let Some(pm) = explicit_profile_meta
        && !pm.team_id.trim().is_empty()
    {
        team = pm.team_id.trim().to_string();
    }
    if team.is_empty() {
        team = crate::doctor_cli::detect_team_id_in_repo(&opts.repo);
    }
    team
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PreviewLocalBuildFallbackContext {
    pub is_macos: bool,
    pub fallback_disabled_by_env: bool,
    pub untrusted_pr: bool,
    pub keychain_locked: bool,
    pub has_local_keychain_dev_identity: bool,
    pub has_matching_cached_signing: bool,
}

pub(crate) fn preview_build_should_use_local_keychain_adhoc_inspect(
    opts: &PreviewOptions,
    ctx: PreviewLocalBuildFallbackContext,
) -> bool {
    ctx.is_macos
        && !ctx.fallback_disabled_by_env
        && !ctx.untrusted_pr
        && !ctx.keychain_locked
        && opts.p12.is_none()
        && opts.cert.is_none()
        && opts.key.is_none()
        && ctx.has_local_keychain_dev_identity
        && !ctx.has_matching_cached_signing
}

/// True when the user gave signing material (`--p12`, or `--cert` with `--key`). Preview signs
/// the `.dev` bundle with it after the build, so the build itself stays unsigned
/// (`adhoc_inspect`) and needs no Keychain identity; the `--live` flags are kept either way.
pub(crate) fn preview_signs_with_explicit_material(opts: &PreviewOptions) -> bool {
    opts.p12.is_some() || (opts.cert.is_some() && opts.key.is_some())
}

fn probe_preview_local_build_fallback_context(
    opts: &PreviewOptions,
    effective_team_hint: &str,
    explicit_profile_meta: Option<&ProvisioningProfileMeta>,
) -> PreviewLocalBuildFallbackContext {
    let is_macos = cfg!(target_os = "macos");
    let fallback_disabled_by_env = xcloom_sign::is_keychain_fallback_disabled_by_env();
    let untrusted_pr = xcloom_core::config::is_untrusted_pr_env();
    let has_explicit_creds = opts.p12.is_some() || opts.cert.is_some() || opts.key.is_some();
    let allow_host_probe = is_macos
        && !fallback_disabled_by_env
        && !untrusted_pr
        && !has_explicit_creds
        && !xcloom_core::config::is_cargo_test_process();
    let keychain_locked = allow_host_probe && xcloom_sign::is_macos_default_keychain_locked();
    let has_local_keychain_dev_identity = if allow_host_probe && !keychain_locked {
        match explicit_profile_meta {
            Some(pm) => crate::devux::keychain_sign::has_local_keychain_identity_for_profile(
                pm,
                effective_team_hint,
            ),
            // Development or Ad Hoc: an Apple Distribution identity counts too.
            None => crate::devux::keychain_sign::has_local_keychain_preview_identity(
                effective_team_hint,
            ),
        }
    } else {
        false
    };
    let prov_cache = resolve_preview_prov_cache_dir();
    let team_opt = (!effective_team_hint.trim().is_empty()).then_some(effective_team_hint.trim());
    let has_matching_cached_signing = prov_cache.as_deref().is_some_and(|cr| {
        probe_has_matching_cached_signing_readonly(cr, team_opt, explicit_profile_meta)
    });
    PreviewLocalBuildFallbackContext {
        is_macos,
        fallback_disabled_by_env,
        untrusted_pr,
        keychain_locked,
        has_local_keychain_dev_identity,
        has_matching_cached_signing,
    }
}

pub(crate) fn build_preview_local_build_options_with_context(
    opts: &PreviewOptions,
    effective_team_hint: String,
    ctx: PreviewLocalBuildFallbackContext,
) -> LocalBuildOptions {
    let mut extra_xcode_args = Vec::new();
    if opts.live {
        extra_xcode_args.push(
            "OTHER_SWIFT_FLAGS=$(inherited) -Xfrontend -enable-implicit-dynamic -Xfrontend -enable-private-imports".to_string(),
        );
        extra_xcode_args.push("OTHER_LDFLAGS=$(inherited) -Wl,-interposable".to_string());
    }
    let adhoc_inspect = preview_signs_with_explicit_material(opts)
        || preview_build_should_use_local_keychain_adhoc_inspect(opts, ctx);
    LocalBuildOptions {
        repo_dir: crate::project_detect::rebase_to_native_ios_subdir(opts.repo.clone()),
        mode: "build".to_string(),
        scheme: opts.scheme.clone().unwrap_or_default(),
        platform: "ios".to_string(),
        team_id: effective_team_hint,
        engine: LocalBuildEngine::Auto,
        adhoc_inspect,
        quiet: opts.json,
        extra_xcode_args,
        ..Default::default()
    }
}

#[cfg(test)]
pub(super) fn build_preview_local_build_options(opts: &PreviewOptions) -> LocalBuildOptions {
    let explicit_profile_meta = opts
        .profile
        .as_deref()
        .and_then(|p| ProvisioningProfileMeta::from_file(p).ok());
    let effective_team_hint = resolve_preview_team_hint(opts, explicit_profile_meta.as_ref());
    let ctx = probe_preview_local_build_fallback_context(
        opts,
        &effective_team_hint,
        explicit_profile_meta.as_ref(),
    );
    build_preview_local_build_options_with_context(opts, effective_team_hint, ctx)
}

/// Context of a failed preview build. `engine=auto` picks Direct Engine or xcodebuild per
/// project, so it names neither.
const PREVIEW_BUILD_CONTEXT: &str = "building the iOS app for preview";

/// `project_not_found` (next step `xcloom preview --repo ...`) before anything is built, signed
/// or probed, when `repo` (or its `ios/` app folder) holds no project preview can build.
pub(super) fn require_preview_project(repo: &Path) -> Result<()> {
    let native = preview_project_dir(repo);
    let vcfg = xcloom_core::config::XCLoomRepoConfig::load_optional(&native)?;
    crate::project_detect::require_local_project(&native, vcfg.as_ref(), "preview")
}

/// The folder preview builds from and watches: `repo`, or its `ios/` app folder. Silent: the
/// build options ([`build_preview_local_build_options_with_context`]) tell the user once.
pub(super) fn preview_project_dir(repo: &Path) -> PathBuf {
    crate::project_detect::native_ios_subdir(repo).unwrap_or_else(|| repo.to_path_buf())
}

pub(super) struct ResolvedPreviewSourceApp {
    pub(super) app_path: PathBuf,
    pub(super) source_tags_stage: Option<crate::preview_live::upgrade::SourceTaggedRepoStage>,
    pub(super) adhoc_inspect_used: bool,
    /// Why the build ran without source tags although they were on by default.
    pub(super) warnings: Vec<String>,
}

/// Whether the build stages SwiftUI source tags (`file:line` for Circle & Pin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SourceTagsMode {
    Off,
    /// On because `--live` builds from source; a failure falls back to an untagged build.
    Default,
    /// `--source-tags`: a failure stops the run.
    Forced,
}

pub(super) fn source_tags_mode(opts: &PreviewOptions) -> SourceTagsMode {
    if opts.no_source_tags {
        SourceTagsMode::Off
    } else if opts.source_tags {
        SourceTagsMode::Forced
    } else if opts.live && !opts.no_overlay && opts.target.is_none() {
        SourceTagsMode::Default
    } else {
        SourceTagsMode::Off
    }
}

/// The tagged step that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SourceTagsStep {
    Staging,
    Build,
}

/// After a source-tags step failed with `err`: with `--source-tags` (`Forced`) the run stops with
/// `err`; by default it goes on untagged and this is the note to show. Pure.
pub(super) fn untagged_or_stop(
    mode: SourceTagsMode,
    step: SourceTagsStep,
    err: anyhow::Error,
) -> Result<String> {
    if mode != SourceTagsMode::Default {
        return Err(err);
    }
    Ok(match step {
        SourceTagsStep::Staging => format!(
            "SwiftUI source tags are off for this run (staging failed: {})",
            first_line(&err)
        ),
        SourceTagsStep::Build => format!(
            "the build with SwiftUI source tags failed, so this run was built again without them (Circle & Pin shows no file:line; --no-source-tags skips the tagged build): {}",
            first_line(&err)
        ),
    })
}

/// The first line of an error, cut to 300 characters, for a one-line warning.
fn first_line(err: &anyhow::Error) -> String {
    format!("{err:#}")
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(300)
        .collect()
}

pub(super) async fn resolve_source_app(
    opts: &PreviewOptions,
    stage_dir: &Path,
) -> Result<ResolvedPreviewSourceApp> {
    if let Some(ref target) = opts.target {
        if !target.exists() {
            bail!("preview --target does not exist: {}", target.display());
        }
        let ext = target
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if target.is_dir() && ext == "app" {
            return Ok(ResolvedPreviewSourceApp {
                app_path: target.clone(),
                source_tags_stage: None,
                adhoc_inspect_used: false,
                warnings: Vec::new(),
            });
        }
        if target.is_dir() && ext == "xcarchive" {
            let apps_dir = target.join("Products").join("Applications");
            return Ok(ResolvedPreviewSourceApp {
                app_path: locate_app_in_extracted_dir(&apps_dir)?,
                source_tags_stage: None,
                adhoc_inspect_used: false,
                warnings: Vec::new(),
            });
        }
        if target.is_file() && ext == "ipa" {
            let unpacked = stage_dir.join("unpacked_src");
            fs::create_dir_all(&unpacked)?;
            return Ok(ResolvedPreviewSourceApp {
                app_path: unpack_ipa_for_ota(target, &unpacked)?,
                source_tags_stage: None,
                adhoc_inspect_used: false,
                warnings: Vec::new(),
            });
        }
        bail!(
            "unsupported preview --target '{}' (expected .app, .ipa, or .xcarchive)",
            target.display()
        );
    }

    require_preview_project(&opts.repo)?;
    let explicit_profile_meta = opts
        .profile
        .as_deref()
        .and_then(|p| ProvisioningProfileMeta::from_file(p).ok());
    let effective_team_hint = resolve_preview_team_hint(opts, explicit_profile_meta.as_ref());
    let fallback_ctx = probe_preview_local_build_fallback_context(
        opts,
        &effective_team_hint,
        explicit_profile_meta.as_ref(),
    );
    let mut lopts =
        build_preview_local_build_options_with_context(opts, effective_team_hint, fallback_ctx);
    let mode = source_tags_mode(opts);
    let mut warnings = Vec::new();
    let untagged_repo = lopts.repo_dir.clone();
    // The stable per-repo stage (`<cache>/source-tags/<id>`) is synced incrementally, so its
    // build products are reused from run to run.
    let staged = match mode {
        SourceTagsMode::Off => None,
        _ => {
            let staged = crate::preview_live::upgrade::source_tags_stage_dir(&lopts.repo_dir)
                .and_then(|dir| {
                    crate::preview_live::upgrade::stage_repo_with_dev_source_tags(
                        &lopts.repo_dir,
                        &dir,
                    )
                })
                .context("staging repository with --source-tags before preview build");
            match staged {
                Ok(s) => Some(s),
                Err(err) => {
                    warnings.push(untagged_or_stop(mode, SourceTagsStep::Staging, err)?);
                    None
                }
            }
        }
    };
    if let Some(ref s) = staged {
        lopts.repo_dir = s.staged_repo_dir.clone();
    }
    let retry_ctx = PreviewLocalBuildFallbackContext {
        has_matching_cached_signing: false,
        ..fallback_ctx
    };
    let mut source_tags_stage = staged;
    let (built, adhoc_inspect_used) = match build_preview_app(lopts.clone(), opts, retry_ctx).await
    {
        Ok(done) => done,
        Err(err) if source_tags_stage.is_some() => {
            let note = untagged_or_stop(mode, SourceTagsStep::Build, err)?;
            if !opts.json {
                eprintln!("xcloom preview: {note}");
            }
            warnings.push(note);
            source_tags_stage = None;
            build_preview_app(
                LocalBuildOptions {
                    repo_dir: untagged_repo,
                    ..lopts
                },
                opts,
                retry_ctx,
            )
            .await?
        }
        Err(err) => return Err(err),
    };
    let app_path = built["app_path"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            anyhow!("the iOS build for preview succeeded without producing an .app bundle path")
        })?;
    Ok(ResolvedPreviewSourceApp {
        app_path,
        source_tags_stage,
        adhoc_inspect_used,
        warnings,
    })
}

/// One preview build, retried once with `adhoc_inspect` when the Keychain identity is not
/// imported yet. Returns the build JSON and whether `adhoc_inspect` was used.
async fn build_preview_app(
    lopts: LocalBuildOptions,
    opts: &PreviewOptions,
    retry_ctx: PreviewLocalBuildFallbackContext,
) -> Result<(serde_json::Value, bool)> {
    match run_local_pipeline(lopts.clone()).await {
        Ok(b) => Ok((b, lopts.adhoc_inspect)),
        Err(err)
            if !lopts.adhoc_inspect
                && crate::devux::keychain_sign::is_keychain_unimported_build_error(&err)
                && preview_build_should_use_local_keychain_adhoc_inspect(opts, retry_ctx) =>
        {
            let built = run_local_pipeline(LocalBuildOptions {
                adhoc_inspect: true,
                ..lopts
            })
            .await
            .context(PREVIEW_BUILD_CONTEXT)?;
            Ok((built, true))
        }
        Err(err) => Err(err).context(PREVIEW_BUILD_CONTEXT),
    }
}
