//! Local iOS builds on Linux through the `linux-cross` toolchain, and the upload of their results
//! to the control plane.
//!
//! `build_flow` re-exports this module with a glob so the `linux-cross`-gated imports below reach
//! it only when that feature is on.

use crate::args::BuildArgs;
use crate::sign_asc_cli::testflight_release_options;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_asc::{AscCredentials, AscUploadClient, WaitForBuildOptions};
use xcloom_core::config::XCLoomRepoConfig;
use xcloom_core::plist_ext::read_plist_preserving_format;
#[cfg(feature = "linux-cross")]
pub(super) use {
    xcloom_linux::{build_ios_project_headless, probe_linux_apple_toolchain, LinuxIosBuildOptions},
    xcloom_sign::SigningMaterial,
};

#[cfg(feature = "linux-cross")]
pub(crate) fn build_linux_local_cross_options(
    repo_dir: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    args: &BuildArgs,
    mode: &str,
) -> Result<LinuxIosBuildOptions> {
    if !args.extension_profile.is_empty() {
        bail!(
            "XCLOOM-LINUX-UNSUPPORTED: `--extension-profile` is not yet supported by Linux local cross-builds; build on macOS or a remote macOS cluster (`xcloom archive --remote`)"
        );
    }
    let out_ipa = if args.out.is_empty() {
        repo_dir.join("build").join("App.ipa")
    } else {
        PathBuf::from(&args.out)
    };
    let target_proj_path =
        if let Some(ws_rel) = vcfg.map(|c| c.workspace.trim()).filter(|s| !s.is_empty()) {
            let cand = repo_dir.join(ws_rel);
            xcloom_direct::ensure_path_confined_to_source_root(
                &cand,
                repo_dir,
                "configured workspace path",
            )?;
            cand
        } else if let Some(proj_rel) = vcfg.map(|c| c.project.trim()).filter(|s| !s.is_empty()) {
            let cand = repo_dir.join(proj_rel);
            xcloom_direct::ensure_path_confined_to_source_root(
                &cand,
                repo_dir,
                "configured project path",
            )?;
            cand
        } else {
            repo_dir.to_path_buf()
        };

    let signing_material = if let Some(ref p12_p) = args.p12 {
        let pw = args
            .p12_password
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| std::env::var(&args.p12_password_env).unwrap_or_default());
        SigningMaterial::from_p12_file(p12_p, &pw, args.chain.as_deref())?
    } else if let (Some(cert_p), Some(key_p)) = (&args.cert, &args.key) {
        SigningMaterial::from_files(cert_p, key_p, args.chain.as_deref())?
    } else if args.cert.is_some() || args.key.is_some() {
        bail!("XCLOOM-SIGNING: `--cert` and `--key` must both be provided together");
    } else {
        SigningMaterial::AdHoc
    };

    let mut lopts = LinuxIosBuildOptions::new(&target_proj_path, &out_ipa);
    lopts.allow_untrusted_plugins = !args.untrusted_pr;
    lopts.platform = [
        args.platform.as_str(),
        vcfg.map_or("", |c| c.platform.as_str()),
    ]
    .into_iter()
    .find(|p| !p.trim().is_empty())
    .map_or(Ok(xcloom_core::config::ApplePlatform::Ios), str::parse)?;
    lopts.configuration = xcloom_worker::resolve_local_configuration_for(
        (!args.configuration.trim().is_empty()).then_some(args.configuration.trim()),
        mode,
        vcfg,
    );
    lopts.build_number_override =
        (!args.build_number.trim().is_empty()).then(|| args.build_number.trim().to_string());
    lopts.profile_path = args.profile.clone();
    if !args.scheme.is_empty() {
        lopts.scheme_or_target = Some(args.scheme.clone());
    } else if let Some(sc) = vcfg.map(|c| c.scheme.trim()).filter(|s| !s.is_empty()) {
        lopts.scheme_or_target = Some(sc.to_string());
    }
    if let Some(min_dt) = vcfg
        .and_then(|c| c.minimum_deployment_target.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        lopts.ios_deployment_target = Some(min_dt.to_string());
    }
    lopts.team_id = if !args.team_id.trim().is_empty() {
        args.team_id.trim().to_string()
    } else if let Some(cert_team) = signing_material
        .certificate_team_id()
        .filter(|s| !s.is_empty())
    {
        cert_team
    } else {
        vcfg.map(|c| c.team_id.clone()).unwrap_or_default()
    };
    lopts.signing_material = signing_material;
    Ok(lopts)
}

#[cfg(test)]
pub(crate) async fn finalize_linux_local_build_and_upload(
    ipa_path: &Path,
    ipa_bytes: u64,
    cached_objects: usize,
    compiled_objects: usize,
    args: &BuildArgs,
    mode: &str,
) -> Result<Value> {
    finalize_linux_local_build_and_upload_with(
        ipa_path,
        ipa_bytes,
        cached_objects,
        compiled_objects,
        args,
        mode,
        xcloom_core::config::ApplePlatform::Ios,
        None,
        None,
        None,
        |next_short| {
            bail!("cannot auto-bump closed train to {next_short} without a Linux rebuild handle")
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(feature = "linux-cross"), allow(dead_code))]
pub(crate) async fn finalize_linux_local_build_and_upload_with<F>(
    ipa_path: &Path,
    ipa_bytes: u64,
    cached_objects: usize,
    compiled_objects: usize,
    args: &BuildArgs,
    mode: &str,
    platform: xcloom_core::config::ApplePlatform,
    app_id_override: Option<&str>,
    asc_base_url: Option<&str>,
    asc_creds_override: Option<AscCredentials>,
    mut rebuild_for_bumped_short: F,
) -> Result<Value>
where
    F: FnMut(&str) -> Result<(PathBuf, u64)>,
{
    let mut upload_json = Value::Null;
    let mut build_num_out = String::new();
    let mut final_ipa_path = ipa_path.to_path_buf();
    let mut final_ipa_bytes = ipa_bytes;
    let mut auto_bumped_short_version: Option<String> = None;
    if mode == "testflight" {
        // Guideline 2.5.2 zero-leak hard gate CANNOT be bypassed by --skip-preflight or --dry-run (`redteam` #11 / #R2-2)
        xcloom_pack::preflight::enforce_appstore_upload_gates(
            &final_ipa_path,
            args.skip_preflight,
        )?;
    }
    if mode == "testflight" && !args.dry_run {
        if !args.allow_asc_writes {
            bail!(
                "local testflight upload requires `--allow-asc-writes` (or `allow-asc-writes: true` in GitHub Actions; ASC writes are disabled by default)"
            );
        }

        let stage_td = tempfile::tempdir()?;
        xcloom_pack::unpack_ipa_confined(&final_ipa_path, stage_td.path())?;
        let payload_dir = stage_td.path().join("Payload");
        let mut found_app = None;
        if let Ok(entries) = fs::read_dir(&payload_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) == Some("app") && p.is_dir() {
                    found_app = Some(p);
                    break;
                }
            }
        }
        let app_dir = found_app.ok_or_else(|| {
            anyhow::anyhow!("no Payload/*.app found in '{}'", final_ipa_path.display())
        })?;
        let (pl, _) = read_plist_preserving_format(&app_dir.join("Info.plist"))?;
        let bundle_id = pl
            .get("CFBundleIdentifier")
            .and_then(|v| v.as_string())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("missing CFBundleIdentifier in Info.plist"))?
            .to_string();
        let mut short_version = pl
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string())
            .unwrap_or("1.0")
            .to_string();
        let build_number = pl
            .get("CFBundleVersion")
            .and_then(|v| v.as_string())
            .unwrap_or("1")
            .to_string();
        build_num_out = build_number.clone();

        let creds = match asc_creds_override {
            Some(c) => c,
            None => AscCredentials::discover_local().ok_or_else(|| {
                anyhow::anyhow!(
                    "missing local ~/.appstoreconnect credentials for Linux TestFlight upload"
                )
            })?,
        };
        let client = AscUploadClient::new(creds, asc_base_url.map(String::from), 16)?;
        let asc_app_target = app_id_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&bundle_id)
            .to_string();
        let asc_platform = platform.asc_platform();
        let prep = match client
            .prepare_build_upload(&asc_app_target, &short_version, &build_number, asc_platform)
            .await
        {
            Ok(p) => p,
            Err(err) if xcloom_asc::is_closed_train_error(&err) => {
                if !args.auto_bump_closed_train {
                    return Err(err.context(xcloom_asc::format_closed_train_hint(&short_version)));
                }
                let next_short =
                    xcloom_asc::bump_patch_marketing_version(&short_version).ok_or_else(|| {
                        anyhow::anyhow!(
                            "closed App Store Connect train '{short_version}' could not be auto-bumped; {}",
                            xcloom_asc::format_closed_train_hint(&short_version)
                        )
                    })?;
                let (rebuilt_path, rebuilt_bytes) = rebuild_for_bumped_short(&next_short)?;
                xcloom_pack::preflight::enforce_appstore_upload_gates(
                    &rebuilt_path,
                    args.skip_preflight,
                )?;
                final_ipa_path = rebuilt_path;
                final_ipa_bytes = rebuilt_bytes;
                short_version = next_short.clone();
                auto_bumped_short_version = Some(next_short);
                client
                    .prepare_build_upload(
                        &asc_app_target,
                        &short_version,
                        &build_number,
                        asc_platform,
                    )
                    .await?
            }
            Err(err) => return Err(err),
        };
        let receipt = client.upload_ipa_file(&prep, &final_ipa_path, None).await?;
        let release =
            testflight_release_options(args.uses_non_exempt_encryption, args.submit_beta_review);
        if args.wait
            || !args.changelog.trim().is_empty()
            || !args.groups.is_empty()
            || release.needs_processed_build()
        {
            let _post_upload = client
                .complete_testflight_post_upload(
                    &WaitForBuildOptions {
                        build_upload_id: Some(receipt.build_upload_id.clone()),
                        app_id_or_bundle_id: Some(asc_app_target),
                        short_version: Some(short_version),
                        build_version: Some(build_number),
                        ..Default::default()
                    },
                    if args.changelog.trim().is_empty() {
                        None
                    } else {
                        Some(args.changelog.trim())
                    },
                    "en-US",
                    &args.groups,
                    &release,
                )
                .await?;
        }
        upload_json = json!({
            "build_upload_id": receipt.build_upload_id,
            "build_upload_file_id": receipt.build_upload_file_id,
            "chunks_uploaded": receipt.chunks_uploaded,
            "bytes_uploaded": receipt.bytes_uploaded,
        });
    }

    let mut out = json!({
        "build_id": "local_linux_cross",
        "status": "succeeded",
        "mode": mode,
        "ipa_path": final_ipa_path,
        "ipa_bytes": final_ipa_bytes,
        "build_number": build_num_out,
        "cache_hits": cached_objects,
        "cache_misses": compiled_objects,
        "upload": upload_json,
    });
    if let Some(bumped) = auto_bumped_short_version {
        out["auto_bumped_short_version"] = json!(bumped);
    }
    Ok(out)
}

pub(crate) fn linux_local_build_unavailable_message(has_linux_cross_feature: bool) -> &'static str {
    if has_linux_cross_feature {
        "xcloom: no remote cluster configured and Linux iOS cross-toolchain is not initialized (run `xcloom login` + `xcloom build --remote` for remote macOS builds, or `xcloom sdk extract-xip <Xcode.xip>` for local Linux cross-compilation)"
    } else {
        "xcloom: Apple-SDK iOS/macOS builds require macOS or remote macOS workers (run `xcloom login` + `xcloom build --remote`, or pass `--url`/`--slot`). On Linux, XCLoom runs its 7 non-Apple-SDK tools locally: `car`, `sign`, `preflight`, `xray`, `symbolicate`, `upload-asc`, and `cas`."
    }
}

pub(crate) async fn run_linux_local_cross_build(
    repo_dir: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    args: &BuildArgs,
    mode: &str,
) -> Result<Value> {
    if args.untrusted_pr {
        xcloom_worker::validate_local_untrusted_pr_inputs(repo_dir, mode, vcfg, &[])?;
        let explicit_container_exists = vcfg
            .map(|c| c.workspace.trim())
            .filter(|s| !s.is_empty())
            .is_some_and(|p| repo_dir.join(p).exists())
            || vcfg
                .map(|c| c.project.trim())
                .filter(|s| !s.is_empty())
                .is_some_and(|p| repo_dir.join(p).exists());
        let has_static_xcode_graph = explicit_container_exists
            || repo_dir.join("project.yml").is_file()
            || repo_dir.join("project.yaml").is_file()
            || fs::read_dir(repo_dir)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .any(|e| {
                    let p = e.path();
                    p.is_dir()
                        && matches!(
                            p.extension().and_then(|s| s.to_str()),
                            Some("xcodeproj" | "xcworkspace")
                        )
                });
        if !has_static_xcode_graph && xcloom_direct::dir_has_any_spm_manifest(repo_dir) {
            xcloom_direct::ensure_spm_manifest_host_eval_allowed(repo_dir, false)?;
        }
    }
    if mode == "testflight"
        && let Some(cfg) = vcfg
    {
        xcloom_worker::require_direct_asc_upload(cfg.export.direct_asc_upload.unwrap_or(true))?;
    }
    #[cfg(feature = "linux-cross")]
    {
        let probe = probe_linux_apple_toolchain();
        if probe.ready {
            let mut lopts = build_linux_local_cross_options(repo_dir, vcfg, args, mode)?;
            let platform = lopts.platform;
            let res = build_ios_project_headless(&lopts)?;
            return finalize_linux_local_build_and_upload_with(
                &res.ipa_path,
                res.ipa_bytes,
                res.cached_objects,
                res.compiled_objects,
                args,
                mode,
                platform,
                vcfg.map(|c| c.export.app_id.as_str()),
                None,
                None,
                |next_short| {
                    lopts.marketing_version_override = Some(next_short.to_string());
                    let _ = fs::remove_file(&lopts.output_ipa_path);
                    let rebuilt = build_ios_project_headless(&lopts)?;
                    Ok((rebuilt.ipa_path, rebuilt.ipa_bytes))
                },
            )
            .await;
        }
        bail!("{}", linux_local_build_unavailable_message(true));
    }
    #[cfg(not(feature = "linux-cross"))]
    {
        let _ = (vcfg, args, mode);
        bail!("{}", linux_local_build_unavailable_message(false));
    }
}
