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
    xcloom_asc::resolve_provisioning_cache_dir(None)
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

/// True when `xcloom preview`'s inner `build` should build unsigned (`adhoc_inspect`) so
/// `prepare_side_by_side_app` can apply `--entitlements` (`auto|verify|rewrite|strip`), rewrite
/// bundle IDs (`.dev`), and sign the final bundle once without triggering a premature inner
/// device-signing pass with `Auto` entitlements.
pub(crate) fn preview_build_should_skip_inner_device_signing(
    opts: &PreviewOptions,
    ctx: PreviewLocalBuildFallbackContext,
) -> bool {
    let partial_pem = opts.cert.is_some() != opts.key.is_some();
    let explicit_repackage_policy = matches!(
        opts.entitlements.parse::<xcloom_sign::EntitlementsPolicy>(),
        Ok(xcloom_sign::EntitlementsPolicy::Strip | xcloom_sign::EntitlementsPolicy::Rewrite)
    );
    preview_signs_with_explicit_material(opts)
        || preview_build_should_use_local_keychain_adhoc_inspect(opts, ctx)
        || (!partial_pem
            && !ctx.untrusted_pr
            && (ctx.has_matching_cached_signing
                || opts.profile.is_some()
                || explicit_repackage_policy))
}

pub(crate) fn build_preview_local_build_options_with_context_and_two_layer_env(
    opts: &PreviewOptions,
    effective_team_hint: String,
    ctx: PreviewLocalBuildFallbackContext,
    two_layer_env: Option<&str>,
) -> LocalBuildOptions {
    let dev_layout = xcloom_direct::resolve_dev_layout_from_env(two_layer_env);
    let no_runtime = super::session::resolve_effective_no_runtime(opts);
    let mut extra_xcode_args = Vec::new();
    // Only inject `ENABLE_DEBUG_DYLIB=NO` for SingleBinary so preview does not disable an explicit
    // `XCLOOM_TWO_LAYER_DEV=1` opt-in while project-authored `ENABLE_DEBUG_DYLIB=NO` still guards.
    if dev_layout == xcloom_direct::DevLayout::SingleBinary {
        extra_xcode_args.push("ENABLE_DEBUG_DYLIB=NO".to_string());
    }
    if opts.live {
        extra_xcode_args.push(
            "OTHER_SWIFT_FLAGS=$(inherited) -Xfrontend -enable-implicit-dynamic -Xfrontend -enable-private-imports".to_string(),
        );
        extra_xcode_args.push("OTHER_LDFLAGS=$(inherited) -Wl,-interposable".to_string());
    }
    let adhoc_inspect = preview_build_should_skip_inner_device_signing(opts, ctx);
    LocalBuildOptions {
        repo_dir: crate::project_detect::rebase_to_native_ios_subdir(opts.repo.clone()),
        mode: "build".to_string(),
        scheme: opts.scheme.clone().unwrap_or_default(),
        platform: "ios".to_string(),
        team_id: effective_team_hint,
        engine: LocalBuildEngine::Auto,
        adhoc_inspect,
        suppress_adhoc_inspect_warning: adhoc_inspect,
        quiet: opts.json,
        hot_ready: opts.live,
        source_tags: false,
        dev_layout,
        no_runtime,
        extra_xcode_args,
        ..Default::default()
    }
}

pub(crate) fn build_preview_local_build_options_with_context(
    opts: &PreviewOptions,
    effective_team_hint: String,
    ctx: PreviewLocalBuildFallbackContext,
) -> LocalBuildOptions {
    let two_layer_env = std::env::var(xcloom_direct::XCLOOM_TWO_LAYER_DEV_ENV).ok();
    build_preview_local_build_options_with_context_and_two_layer_env(
        opts,
        effective_team_hint,
        ctx,
        two_layer_env.as_deref(),
    )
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

/// Summary of `-vfsoverlay` SwiftUI `--source-tags` transform applied to a preview build.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct SourceTagsBuildReport {
    pub(crate) mode: String,
    pub(crate) variant_id: String,
    pub(crate) swift_files_tagged: usize,
    pub(crate) tagged_sites: usize,
}

pub(super) struct ResolvedPreviewSourceApp {
    pub(super) app_path: PathBuf,
    pub(super) build_variant: xcloom_direct::BuildVariant,
    pub(super) source_tags_report: Option<SourceTagsBuildReport>,
    pub(super) adhoc_inspect_used: bool,
    /// Why the build ran without source tags although they were on by default.
    pub(super) warnings: Vec<String>,
}

/// Whether the build applies SwiftUI source tags (`file:line` for Circle & Pin) via `-vfsoverlay`.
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

/// After a `--source-tags` build failed with `err`: with `--source-tags` (`Forced`) the run stops
/// with `err`; by default it retries untagged and returns the one-line note to show. Pure.
pub(super) fn untagged_or_stop(mode: SourceTagsMode, err: anyhow::Error) -> Result<String> {
    if mode != SourceTagsMode::Default {
        return Err(err);
    }
    Ok(format!(
        "the build with SwiftUI source tags failed, so this run was built again without them (Circle & Pin shows no file:line; --no-source-tags skips the tagged build): {}",
        first_line(&err)
    ))
}

/// The first informative line of an error, cut to 300 characters, for a one-line warning.
/// When the leading line is a generic `"… failed:"` wrapper header, the first following
/// diagnostic line is appended so the warning carries the actual failure reason.
fn first_line(err: &anyhow::Error) -> String {
    let rendered = format!("{err:#}");
    let mut lines = rendered.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(first) = lines.next() else {
        return String::new();
    };
    let chosen = if first.ends_with("failed:") {
        match lines.next() {
            Some(next) => format!("{first} {next}"),
            None => first.to_string(),
        }
    } else {
        first.to_string()
    };
    chosen.chars().take(300).collect()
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
                build_variant: xcloom_direct::BuildVariant::preview(opts.live, false),
                source_tags_report: None,
                adhoc_inspect_used: false,
                warnings: Vec::new(),
            });
        }
        if target.is_dir() && ext == "xcarchive" {
            let apps_dir = target.join("Products").join("Applications");
            return Ok(ResolvedPreviewSourceApp {
                app_path: locate_app_in_extracted_dir(&apps_dir)?,
                build_variant: xcloom_direct::BuildVariant::preview(opts.live, false),
                source_tags_report: None,
                adhoc_inspect_used: false,
                warnings: Vec::new(),
            });
        }
        if target.is_file() && ext == "ipa" {
            let unpacked = stage_dir.join("unpacked_src");
            fs::create_dir_all(&unpacked)?;
            return Ok(ResolvedPreviewSourceApp {
                app_path: unpack_ipa_for_ota(target, &unpacked)?,
                build_variant: xcloom_direct::BuildVariant::preview(opts.live, false),
                source_tags_report: None,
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
    let want_source_tags = mode != SourceTagsMode::Off;
    lopts.source_tags = want_source_tags;
    let built = match build_preview_app(lopts.clone()).await {
        Ok(done) => done,
        Err(err) if want_source_tags => {
            let note = untagged_or_stop(mode, err)?;
            if !opts.json {
                eprintln!("xcloom preview: {note}");
            }
            warnings.push(note);
            build_preview_app(LocalBuildOptions {
                source_tags: false,
                ..lopts
            })
            .await?
        }
        Err(err) => return Err(err),
    };
    Ok(ResolvedPreviewSourceApp {
        app_path: built.app_path,
        build_variant: built.build_variant,
        source_tags_report: built.source_tags_report,
        adhoc_inspect_used: built.adhoc_inspect_used,
        warnings,
    })
}

/// Extract the built `.app` path from a local pipeline JSON payload, surfacing real build
/// failure diagnostics with canonical `build_failed` error coding whenever `status == "failed"`
/// or `ok == false` instead of misreporting a missing `app_path` as a successful build.
pub(crate) fn extract_preview_built_app_path(built: &serde_json::Value) -> Result<PathBuf> {
    let status_failed = built
        .get("status")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("failed"));
    let ok_false = built.get("ok").and_then(serde_json::Value::as_bool) == Some(false);
    if status_failed || ok_false {
        let detail = built
            .get("error")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                built
                    .get("diagnostics")
                    .and_then(serde_json::Value::as_array)
                    .and_then(|arr| {
                        let lines: Vec<String> = arr
                            .iter()
                            .filter_map(|d| {
                                d.get("message")
                                    .and_then(serde_json::Value::as_str)
                                    .or_else(|| d.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string)
                            })
                            .take(5)
                            .collect();
                        (!lines.is_empty()).then(|| lines.join("; "))
                    })
            })
            .unwrap_or_else(|| "iOS build failed without an error message".to_string());
        return Err(crate::build_flow::build_failure_error(anyhow!("{detail}")));
    }
    built["app_path"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            anyhow!("the iOS build for preview succeeded without producing an .app bundle path")
        })
}

struct BuiltPreviewApp {
    app_path: PathBuf,
    adhoc_inspect_used: bool,
    build_variant: xcloom_direct::BuildVariant,
    source_tags_report: Option<SourceTagsBuildReport>,
}

/// One preview build. Returns the built `.app` path, variant, and optional `-vfsoverlay` source
/// tag counts.
async fn build_preview_app(lopts: LocalBuildOptions) -> Result<BuiltPreviewApp> {
    let adhoc_inspect_used = lopts.adhoc_inspect;
    let build_variant = lopts.effective_build_variant();
    let built = run_local_pipeline(lopts)
        .await
        .map_err(crate::build_flow::build_failure_error)
        .context(PREVIEW_BUILD_CONTEXT)?;
    let app_path = extract_preview_built_app_path(&built).context(PREVIEW_BUILD_CONTEXT)?;
    let source_tags_report = build_variant.source_tags.then(|| SourceTagsBuildReport {
        mode: "vfsoverlay".to_string(),
        variant_id: built["variant_id"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| build_variant.id().to_string()),
        swift_files_tagged: built["transformed_swift_files"].as_u64().unwrap_or(0) as usize,
        tagged_sites: built["source_tagged_sites"].as_u64().unwrap_or(0) as usize,
    });
    Ok(BuiltPreviewApp {
        app_path,
        adhoc_inspect_used,
        build_variant,
        source_tags_report,
    })
}
