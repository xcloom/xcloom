//! `xcodebuild` + prebuilt `.ipa`/`.xcarchive` branches of `run_local_pipeline`.

use super::ios_signing::{
    ensure_ios_app_signed_keychainless, should_use_keychainless_ios_build_signing,
    sign_built_ios_app_keychainless,
};
use super::report::{
    assemble_xcodebuild_report, collect_dsym_bundles, finalize_xcodebuild_pipeline_json,
    XcodebuildReportInput,
};
use super::*;
use crate::job_io::*;
use crate::scheme_discovery::bundle_info_plist_path;
use crate::scheme_discovery::*;
use crate::toolchain_select::*;
use crate::zero_trust::*;
use crate::*;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use xcloom_asc::{AscCredentials, AscUploadClient, TestFlightReleaseOptions, WaitForBuildOptions};
use xcloom_cas::{start_unix_cas_server, HybridCasStore};
use xcloom_core::build_num::next_monotonic_build_number;
use xcloom_core::config::{ApplePlatform, ExportMethod, XCLoomRepoConfig};
use xcloom_core::diagnostics::{format_diagnostics_human, parse_xcode_diagnostics};
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format};
use xcloom_core::toolchain::{SdkManifest, SemanticVersion};
use xcloom_pack::{
    assemble_and_stamp_archive, enforce_archive_dsyms_252_hard_gate, pack_ipa_from_archive,
    preflight_artifact, AssembleArchiveOptions, PackIpaOptions,
};

/// Bump `CFBundleShortVersionString` from `old_short` to `new_short` inside an `.xcarchive`
/// (the main `.app`, any nested `.appex`/`.app` bundles under `PlugIns`/`Extensions`/`Watch`
/// matching `old_short`, and root `Info.plist`'s `ApplicationProperties`) so a re-packed IPA
/// stays version-consistent across all embedded bundles.
pub fn bump_archive_short_version(
    archive_path: &Path,
    old_short: &str,
    new_short: &str,
) -> Result<usize> {
    let mut updated = 0usize;
    let apps_dir = archive_path.join("Products/Applications");
    let app_p = fs::read_dir(&apps_dir)
        .with_context(|| format!("reading {}", apps_dir.display()))?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("app"))
        .context("no .app found in archive Products/Applications")?;

    let mut bundle_roots = vec![app_p.clone()];
    for sub in ["PlugIns", "Extensions", "Watch", "Contents/PlugIns"] {
        let dir = app_p.join(sub);
        if let Ok(entries) = fs::read_dir(&dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_dir()
                    && matches!(
                        p.extension().and_then(|s| s.to_str()),
                        Some("appex" | "app")
                    )
                {
                    bundle_roots.push(p);
                }
            }
        }
    }

    for (idx, bundle) in bundle_roots.iter().enumerate() {
        let plist_path = bundle_info_plist_path(bundle);
        if !plist_path.is_file() {
            continue;
        }
        let (mut dict, fmt) = read_plist_preserving_format(&plist_path)?;
        let cur = dict
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string())
            .unwrap_or("");
        if idx == 0 || cur == old_short {
            dict.insert(
                "CFBundleShortVersionString".into(),
                plist::Value::String(new_short.to_string()),
            );
            write_plist_with_format(&plist_path, &dict, fmt)?;
            updated += 1;
        }
    }

    let root_plist = archive_path.join("Info.plist");
    if root_plist.is_file()
        && let Ok((mut root_dict, fmt)) = read_plist_preserving_format(&root_plist)
        && let Some(plist::Value::Dictionary(props)) = root_dict.get_mut("ApplicationProperties")
    {
        props.insert(
            "CFBundleShortVersionString".into(),
            plist::Value::String(new_short.to_string()),
        );
        let _ = write_plist_with_format(&root_plist, &root_dict, fmt);
    }
    Ok(updated)
}

pub(crate) struct LocalTestflightUploadOutcome {
    pub(crate) post_upload: Option<xcloom_asc::PostUploadSummary>,
    pub(crate) upload_sec: f64,
    pub(crate) auto_bumped_short_version: Option<String>,
    pub(crate) build_num: String,
    pub(crate) ipa_bytes: u64,
    pub(crate) export_sec: f64,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn upload_local_testflight_with_closed_train_retry(
    creds: &AscCredentials,
    asc_base_url: Option<&str>,
    asc_write_log: &Arc<std::sync::Mutex<Vec<String>>>,
    record_asc_write: &impl Fn(String),
    snapshot_asc_writes: &impl Fn() -> Vec<String>,
    archive_path: &Path,
    ipa_dest: &Path,
    ipa_filename: &str,
    asc_platform: &str,
    build_num_override: Option<&str>,
    app_id_override: Option<&str>,
    packed_initial: &xcloom_pack::PackedIpaResult,
    pack_opts: &PackIpaOptions,
    opts: &LocalBuildOptions,
) -> Result<LocalTestflightUploadOutcome> {
    let t_up = Instant::now();
    let apps_dir = archive_path.join("Products/Applications");
    let app_p = fs::read_dir(&apps_dir)?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("app"))
        .context("no .app found in archive Products/Applications")?;
    let (pl, _) = read_plist_preserving_format(&bundle_info_plist_path(&app_p))?;
    let bid = pl
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .to_string();
    let asc_app_target = app_id_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&bid)
        .to_string();
    let mut short_v = pl
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .unwrap_or("1.0")
        .to_string();
    let build_num = build_num_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| {
            pl.get("CFBundleVersion")
                .and_then(|v| v.as_string())
                .unwrap_or("1")
                .to_string()
        });

    let asc = AscUploadClient::new(creds.clone(), asc_base_url.map(String::from), 16)?
        .with_write_log(asc_write_log.clone());
    let mut md5_hex = packed_initial.md5_hex.clone();
    let mut sha256_hex = packed_initial.sha256_hex.clone();
    let mut ipa_bytes = packed_initial.ipa_bytes;
    let mut export_sec = packed_initial.elapsed_ms as f64 / 1000.0;
    let mut auto_bumped_short_version = None;

    let prep = match asc
        .prepare_build_upload(&asc_app_target, &short_v, &build_num, asc_platform)
        .await
    {
        Ok(p) => p,
        Err(err) if xcloom_asc::is_closed_train_error(&err) => {
            if !opts.auto_bump_closed_train {
                let hint = xcloom_asc::format_closed_train_hint(&short_v);
                return Err(xcloom_asc::attach_asc_write_calls(
                    err.context(hint),
                    snapshot_asc_writes(),
                ));
            }
            let next_short =
                xcloom_asc::bump_patch_marketing_version(&short_v).ok_or_else(|| {
                    anyhow::anyhow!(
                        "closed App Store Connect train '{short_v}' could not be auto-bumped; {}",
                        xcloom_asc::format_closed_train_hint(&short_v)
                    )
                })?;
            if !opts.quiet {
                eprintln!(
                    "xcloom (local): warning: App Store Connect marketing version train {short_v} is closed; auto-bumping archive CFBundleShortVersionString to {next_short}, re-signing IPA, and retrying upload once. Update MARKETING_VERSION in your repository to {next_short} so future builds stay in sync."
                );
            }
            bump_archive_short_version(archive_path, &short_v, &next_short)?;
            let repacked = match pack_ipa_from_archive(pack_opts) {
                Ok(p) => {
                    for w in &p.asc_write_calls {
                        record_asc_write(w.clone());
                    }
                    p
                }
                Err(e) => {
                    for w in xcloom_asc::extract_asc_write_calls(&e) {
                        record_asc_write(w);
                    }
                    return Err(xcloom_asc::attach_asc_write_calls(e, snapshot_asc_writes()));
                }
            };
            enforce_worker_testflight_gates(
                ipa_dest,
                Some(archive_path),
                opts.skip_preflight,
                opts.preflight_hook,
            )?;
            short_v = next_short.clone();
            auto_bumped_short_version = Some(next_short);
            md5_hex = repacked.md5_hex;
            sha256_hex = repacked.sha256_hex;
            ipa_bytes = repacked.ipa_bytes;
            export_sec = repacked.elapsed_ms as f64 / 1000.0;
            asc.prepare_build_upload(&asc_app_target, &short_v, &build_num, asc_platform)
                .await
                .map_err(|e| xcloom_asc::attach_asc_write_calls(e, snapshot_asc_writes()))?
        }
        Err(err) => {
            return Err(xcloom_asc::attach_asc_write_calls(
                err,
                snapshot_asc_writes(),
            ));
        }
    };

    let raw_ipa = bytes::Bytes::from(fs::read(ipa_dest)?);
    let receipt = asc
        .upload_ipa_bytes(
            &prep,
            ipa_filename,
            raw_ipa,
            Some(md5_hex),
            Some(sha256_hex),
        )
        .await
        .map_err(|e| xcloom_asc::attach_asc_write_calls(e, snapshot_asc_writes()))?;
    let mut post_upload = None;
    if opts.wait_processing
        || !opts.changelog.trim().is_empty()
        || !opts.groups.is_empty()
        || opts.uses_non_exempt_encryption.is_some()
        || opts.submit_beta_review
    {
        let summary = asc
            .complete_testflight_post_upload(
                &WaitForBuildOptions {
                    build_upload_id: Some(receipt.build_upload_id),
                    app_id_or_bundle_id: Some(asc_app_target),
                    short_version: Some(short_v.clone()),
                    build_version: Some(build_num.clone()),
                    ..Default::default()
                },
                if opts.changelog.trim().is_empty() {
                    None
                } else {
                    Some(opts.changelog.trim())
                },
                "en-US",
                &opts.groups,
                &TestFlightReleaseOptions {
                    uses_non_exempt_encryption: opts.uses_non_exempt_encryption,
                    submit_beta_review: opts.submit_beta_review,
                },
            )
            .await
            .map_err(|e| xcloom_asc::attach_asc_write_calls(e, snapshot_asc_writes()))?;
        post_upload = Some(summary);
    }

    Ok(LocalTestflightUploadOutcome {
        post_upload,
        upload_sec: t_up.elapsed().as_secs_f64(),
        auto_bumped_short_version,
        build_num,
        ipa_bytes,
        export_sec,
    })
}

pub(crate) struct LocalXcodebuildCmdInput<'a> {
    pub(crate) container_args: &'a [String],
    pub(crate) scheme: &'a str,
    pub(crate) cfg_name: &'a str,
    pub(crate) platform: ApplePlatform,
    pub(crate) dd_dir: &'a Path,
    pub(crate) archive_path: Option<&'a Path>,
    pub(crate) mode: &'a str,
    pub(crate) use_xcode_archive: bool,
    pub(crate) export_symbols: bool,
    pub(crate) team_id: &'a str,
    pub(crate) build_num: &'a str,
    pub(crate) vcfg: Option<&'a XCLoomRepoConfig>,
    pub(crate) comp_mode_override: Option<&'a str>,
    pub(crate) local_resolved_min: Option<&'a str>,
    pub(crate) cache_flags: &'a [String],
    pub(crate) extra_xcode_args: &'a [String],
    pub(crate) auth_flags: &'a [String],
    pub(crate) allow_untrusted_plugins: bool,
    pub(crate) locked_packages: bool,
    /// When `true` for local physical `ios` `mode == "build"`, omit `CODE_SIGNING_ALLOWED=NO`
    /// so Xcode signs the `.app` with the developer's macOS Keychain identity (for `devicectl
    /// install` / physical-device fallback). Keep `false` on untrusted PR, ad-hoc inspect, and
    /// remote compile-only CI paths.
    pub(crate) allow_device_keychain_signing: bool,
}

pub(crate) fn build_local_xcodebuild_cmd(inp: &LocalXcodebuildCmdInput<'_>) -> Vec<String> {
    let action = if inp.use_xcode_archive {
        "archive"
    } else {
        "build"
    };
    let mut cmd = vec!["/usr/bin/xcodebuild".to_string(), action.into()];
    cmd.extend(inp.container_args.iter().cloned());
    cmd.extend([
        "-scheme".into(),
        inp.scheme.to_string(),
        "-configuration".into(),
        inp.cfg_name.to_string(),
        "-destination".into(),
        inp.platform.xcode_destination().into(),
    ]);
    if inp.use_xcode_archive
        && let Some(arch) = inp.archive_path
    {
        cmd.extend(["-archivePath".into(), arch.to_string_lossy().into_owned()]);
    }
    cmd.extend([
        "-derivedDataPath".into(),
        inp.dd_dir.to_string_lossy().into_owned(),
    ]);
    if inp.use_xcode_archive || inp.locked_packages {
        cmd.push("-skipPackageUpdates".into());
    }
    if inp.locked_packages {
        cmd.push("-disableAutomaticPackageResolution".into());
        cmd.push("-onlyUsePackageVersionsFromResolvedFile".into());
    }

    if inp.mode == "build" {
        if !(inp.platform == ApplePlatform::Ios && inp.allow_device_keychain_signing) {
            cmd.extend(
                inp.platform
                    .xcodebuild_unsigned_overrides()
                    .iter()
                    .map(|s| s.to_string()),
            );
        } else if !inp.team_id.is_empty() {
            cmd.push(format!("DEVELOPMENT_TEAM={}", inp.team_id));
            cmd.push("CODE_SIGN_STYLE=Automatic".into());
        }
        let has_explicit_archs = inp
            .vcfg
            .map(|c| {
                c.build_settings.contains_key("ARCHS")
                    || c.build_only_settings.contains_key("ARCHS")
            })
            .unwrap_or(false);
        if inp.platform == ApplePlatform::IosSimulator
            && std::env::consts::ARCH == "aarch64"
            && !has_explicit_archs
        {
            cmd.push("ARCHS=arm64".into());
            cmd.push("ONLY_ACTIVE_ARCH=YES".into());
        }
    } else if inp.use_xcode_archive {
        if !inp.team_id.is_empty() {
            cmd.push(format!("DEVELOPMENT_TEAM={}", inp.team_id));
            cmd.push("CODE_SIGN_STYLE=Automatic".into());
        }
    } else {
        let dwarf_fmt = if !inp.export_symbols {
            "DEBUG_INFORMATION_FORMAT=dwarf"
        } else {
            "DEBUG_INFORMATION_FORMAT=dwarf-with-dsym"
        };
        cmd.extend([
            dwarf_fmt.into(),
            "DEPLOYMENT_POSTPROCESSING=NO".into(),
            "STRIP_INSTALLED_PRODUCT=NO".into(),
            "COPY_PHASE_STRIP=NO".into(),
            "ENABLE_DEBUG_DYLIB=NO".into(),
            "CURRENT_PROJECT_VERSION=1".into(),
        ]);
        if !inp.team_id.is_empty() {
            cmd.push(format!("DEVELOPMENT_TEAM={}", inp.team_id));
            cmd.push("CODE_SIGN_STYLE=Automatic".into());
        }
    }

    for (k, v) in options::resolve_repo_swift_compiler_settings(inp.vcfg, inp.comp_mode_override) {
        cmd.push(format!("{k}={v}"));
    }

    if let Some(cfg) = inp.vcfg {
        for (k, v) in &cfg.build_settings {
            cmd.push(format!("{k}={v}"));
        }
        if inp.mode == "build" {
            for (k, v) in &cfg.build_only_settings {
                cmd.push(format!("{k}={v}"));
            }
        } else if !inp.use_xcode_archive {
            for (k, v) in &cfg.version_placeholders {
                cmd.push(format!("{k}={v}"));
            }
        }
    }

    if inp.use_xcode_archive && !inp.build_num.is_empty() {
        cmd.push(format!("CURRENT_PROJECT_VERSION={}", inp.build_num));
    }

    if let Some(dep_v) = inp.local_resolved_min {
        let dep_key = deployment_target_xcode_setting_key(inp.platform);
        let pref = format!("{dep_key}=");
        if !cmd.iter().any(|s| s.starts_with(&pref)) {
            cmd.push(format!("{dep_key}={dep_v}"));
        }
    }
    cmd.extend(inp.cache_flags.iter().cloned());
    cmd.extend(inp.extra_xcode_args.iter().cloned());
    if inp.mode == "archive" || inp.mode == "testflight" {
        cmd.extend(inp.auth_flags.iter().cloned());
    }
    cmd.extend(xcodebuild_plugin_validation_args(
        inp.allow_untrusted_plugins,
    ));
    if !inp.allow_untrusted_plugins && !cmd.iter().any(|s| s.starts_with("ONLY_ACTIVE_ARCH=")) {
        cmd.push("ONLY_ACTIVE_ARCH=YES".into());
    }
    coalesce_xcodebuild_flag_list_setting(&mut cmd, "OTHER_SWIFT_FLAGS");
    cmd
}

/// When a `DevLayout::TwoLayer` build falls back to `xcodebuild`, inject `ENABLE_DEBUG_DYLIB=NO`
/// if neither caller args nor `.xcloom.json` explicitly set it so the fallback produces a clean
/// single executable rather than Xcode's `.debug.dylib` companion.
pub(crate) fn ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
    dev_layout: xcloom_direct::DevLayout,
    vcfg: Option<&XCLoomRepoConfig>,
    extra_xcode_args: &mut Vec<String>,
) {
    if dev_layout != xcloom_direct::DevLayout::TwoLayer {
        return;
    }
    let set_in_args = extra_xcode_args
        .iter()
        .any(|a| a.starts_with("ENABLE_DEBUG_DYLIB="));
    let set_in_vcfg = vcfg.is_some_and(|cfg| {
        cfg.build_settings.contains_key("ENABLE_DEBUG_DYLIB")
            || cfg.build_only_settings.contains_key("ENABLE_DEBUG_DYLIB")
    });
    if !set_in_args && !set_in_vcfg {
        extra_xcode_args.push("ENABLE_DEBUG_DYLIB=NO".to_string());
    }
}

/// Coalesce duplicate `<key>=...` flag-list assignments (such as `OTHER_SWIFT_FLAGS`) in order so
/// later CLI/overlay settings never clobber earlier `.xcloom.json` `build_settings` or
/// `build_only_settings` flags.
fn coalesce_xcodebuild_flag_list_setting(cmd: &mut Vec<String>, key: &str) {
    let prefix = format!("{key}=");
    let indices: Vec<usize> = cmd
        .iter()
        .enumerate()
        .filter_map(|(idx, arg)| arg.starts_with(&prefix).then_some(idx))
        .collect();
    if indices.len() <= 1 {
        return;
    }
    let inherited_var = format!("$({key})");
    let mut keep_inherited = false;
    let mut parts: Vec<String> = Vec::new();
    for &idx in &indices {
        let rhs = cmd[idx][prefix.len()..].trim();
        let mut rest = rhs;
        loop {
            if let Some(after) = rest.strip_prefix("$(inherited)") {
                keep_inherited = true;
                rest = after.trim_start();
            } else if let Some(after) = rest.strip_prefix(&inherited_var) {
                keep_inherited = true;
                rest = after.trim_start();
            } else {
                break;
            }
        }
        if !rest.is_empty() {
            parts.push(rest.to_string());
        }
    }
    let mut merged = String::new();
    if keep_inherited {
        merged.push_str("$(inherited)");
    }
    for part in parts {
        if !merged.is_empty() {
            merged.push(' ');
        }
        merged.push_str(&part);
    }
    let last_idx = *indices.last().unwrap();
    cmd[last_idx] = format!("{prefix}{merged}");
    for &idx in indices[..indices.len() - 1].iter().rev() {
        cmd.remove(idx);
    }
}

pub(super) struct LocalXcodebuildBranchCtx {
    pub(super) opts: LocalBuildOptions,
    pub(super) repo_real: PathBuf,
    pub(super) repo_id: String,
    pub(super) t_start: Instant,
    pub(super) vcfg_init: Option<XCLoomRepoConfig>,
    pub(super) platform_early: ApplePlatform,
    pub(super) cache_base: PathBuf,
    pub(super) l1_dir: PathBuf,
    pub(super) dd_dir: PathBuf,
    pub(super) work_dir: PathBuf,
    pub(super) reuse_eligible: bool,
    pub(super) prefetched_tree: Option<product_reuse::TreeFingerprint>,
    pub(super) reuse_request: Option<String>,
    pub(super) engine_fallback_reason: Option<String>,
    pub(super) project_generator_prepared: bool,
}

pub(super) async fn run_local_xcodebuild_branch(ctx: LocalXcodebuildBranchCtx) -> Result<Value> {
    let LocalXcodebuildBranchCtx {
        opts,
        repo_real,
        repo_id,
        t_start,
        vcfg_init,
        platform_early,
        cache_base,
        l1_dir,
        dd_dir,
        work_dir,
        reuse_eligible,
        mut prefetched_tree,
        reuse_request,
        engine_fallback_reason,
        project_generator_prepared,
    } = ctx;

    // Fast path 1: Prebuilt `.ipa` supplied directly (`opts.prebuilt_ipa`)
    if let Some(ref pre_ipa) = opts.prebuilt_ipa {
        if !pre_ipa.is_file() {
            bail!("prebuilt IPA does not exist: {}", pre_ipa.display());
        }
        let ipa_len = fs::metadata(pre_ipa)?.len();
        if opts.mode == "testflight" {
            if let Some(ref cfg) = vcfg_init {
                options::require_direct_asc_upload(cfg.export.direct_asc_upload.unwrap_or(true))?;
            }
            enforce_worker_testflight_gates(
                pre_ipa,
                opts.archive_path.as_deref(),
                opts.skip_preflight,
                opts.preflight_hook,
            )?;
        }
        let mut upload_sec = None;
        let mut post_upload = None;
        let mut resolved_build_num = String::new();
        if opts.mode == "testflight" && !opts.dry_run {
            let t_up = Instant::now();
            let creds = AscCredentials::discover_local().context(
                "local testflight upload requires App Store Connect API credentials (~/.appstoreconnect or ASC_* env)",
            )?;
            let pre_rep = preflight_artifact(pre_ipa, "app-store")?;
            resolved_build_num = pre_rep.build_version.clone();
            let asc_app_target = vcfg_init
                .as_ref()
                .map(|c| c.export.app_id.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(&pre_rep.bundle_id)
                .to_string();
            let asc = AscUploadClient::new(creds, None, 16)?;
            let prep = asc
                .prepare_build_upload(
                    &asc_app_target,
                    &pre_rep.short_version,
                    &pre_rep.build_version,
                    platform_early.asc_platform(),
                )
                .await?;
            let raw_ipa = bytes::Bytes::from(fs::read(pre_ipa)?);
            let file_name = pre_ipa
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("App.ipa");
            let receipt = asc
                .upload_ipa_bytes(&prep, file_name, raw_ipa, None, None)
                .await?;
            if opts.wait_processing
                || !opts.changelog.trim().is_empty()
                || !opts.groups.is_empty()
                || opts.uses_non_exempt_encryption.is_some()
                || opts.submit_beta_review
            {
                let summary = asc
                    .complete_testflight_post_upload(
                        &WaitForBuildOptions {
                            build_upload_id: Some(receipt.build_upload_id),
                            app_id_or_bundle_id: Some(asc_app_target),
                            short_version: Some(pre_rep.short_version),
                            build_version: Some(pre_rep.build_version),
                            ..Default::default()
                        },
                        if opts.changelog.trim().is_empty() {
                            None
                        } else {
                            Some(opts.changelog.trim())
                        },
                        "en-US",
                        &opts.groups,
                        &TestFlightReleaseOptions {
                            uses_non_exempt_encryption: opts.uses_non_exempt_encryption,
                            submit_beta_review: opts.submit_beta_review,
                        },
                    )
                    .await?;
                post_upload = Some(summary);
            }
            upload_sec = Some(t_up.elapsed().as_secs_f64());
        }
        return Ok(json!({
            "build_id": "local_prebuilt_ipa",
            "status": "succeeded",
            "mode": opts.mode,
            "scheme": opts.scheme,
            "platform": platform_early.as_str(),
            "ipa_bytes": ipa_len,
            "upload_seconds": upload_sec,
            "total_seconds": t_start.elapsed().as_secs_f64(),
            "build_number": resolved_build_num,
            "post_upload": post_upload,
        }));
    }

    // Fast path 2: Prebuilt `.xcarchive` supplied directly (`opts.archive_path`)
    if let Some(ref pre_arch) = opts.archive_path {
        if !pre_arch.is_dir() {
            bail!("archive_path does not exist: {}", pre_arch.display());
        }
        if opts.mode == "testflight" {
            if let Some(ref cfg) = vcfg_init {
                options::require_direct_asc_upload(cfg.export.direct_asc_upload.unwrap_or(true))?;
            }
            enforce_archive_dsyms_252_hard_gate(pre_arch)?;
        }
        if opts.mode == "testflight"
            && opts.dry_run
            && opts.out_ipa.is_none()
            && opts.p12_path.is_none()
        {
            enforce_worker_testflight_gates(
                pre_arch,
                Some(pre_arch),
                opts.skip_preflight,
                opts.preflight_hook,
            )?;
            return Ok(json!({
                "build_id": "local_prebuilt_archive",
            "status": "succeeded",
            "mode": opts.mode,
                "scheme": opts.scheme,
                "platform": platform_early.as_str(),
                "total_seconds": t_start.elapsed().as_secs_f64(),
            }));
        }

        let asc_creds = if opts.asc_creds_override.is_some() {
            opts.asc_creds_override.clone()
        } else if (opts.mode == "archive" || opts.mode == "testflight") && opts.allow_asc_writes {
            AscCredentials::discover_local()
        } else {
            None
        };
        let auth_flags = resolve_local_asc_auth_flags(opts.allow_asc_writes, asc_creds.as_ref());
        let asc_write_log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let record_asc_write = |entry: String| {
            if let Ok(mut g) = asc_write_log.lock() {
                g.push(entry);
            }
        };
        let snapshot_asc_writes = || -> Vec<String> {
            asc_write_log
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        };
        let team_id_eff = if !opts.team_id.is_empty() {
            opts.team_id.clone()
        } else if let Some(ref cfg) = vcfg_init {
            cfg.team_id.clone()
        } else {
            std::env::var("ASC_TEAM_ID").unwrap_or_default()
        };
        let export_method = vcfg_init
            .as_ref()
            .map(|c| c.export.method.parse::<ExportMethod>())
            .transpose()?
            .unwrap_or_default();
        let export_internal = vcfg_init
            .as_ref()
            .map(|c| c.export.internal_only)
            .unwrap_or(true);
        let export_symbols = super::direct::resolve_local_upload_symbols(
            opts.upload_symbols,
            &opts.repo_dir,
            vcfg_init.as_ref(),
            opts.security().untrusted_source(),
            opts.fallback_config_path.as_deref(),
            &opts.mode,
        );
        let scheme_lbl = if !opts.scheme.is_empty() {
            opts.scheme.clone()
        } else {
            pre_arch
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("App")
                .to_string()
        };
        let temp_ipa_created = opts.out_ipa.is_none();
        let ipa_dest = opts
            .out_ipa
            .clone()
            .unwrap_or_else(|| work_dir.join(format!("{scheme_lbl}.ipa")));
        let mut temp_ipa_guard = TempFileCleanupGuard::new(ipa_dest.clone(), temp_ipa_created);

        let pack_opts = build_local_xcodebuild_pack_ipa_options(
            pre_arch.clone(),
            ipa_dest.clone(),
            team_id_eff,
            export_method,
            export_internal,
            export_symbols,
            auth_flags,
            vcfg_init.as_ref(),
            &opts,
        );
        let packed = match pack_ipa_from_archive(&pack_opts) {
            Ok(p) => {
                for w in &p.asc_write_calls {
                    record_asc_write(w.clone());
                }
                p
            }
            Err(e) => {
                for w in xcloom_asc::extract_asc_write_calls(&e) {
                    record_asc_write(w);
                }
                return Err(xcloom_asc::attach_asc_write_calls(e, snapshot_asc_writes()));
            }
        };

        if opts.mode == "testflight" {
            enforce_worker_testflight_gates(
                &ipa_dest,
                Some(pre_arch),
                opts.skip_preflight,
                opts.preflight_hook,
            )?;
        }

        let mut upload_sec = None;
        let mut post_upload = None;
        let mut build_num = String::new();
        let mut final_ipa_bytes = packed.ipa_bytes;
        let mut final_export_sec = packed.elapsed_ms as f64 / 1000.0;
        let mut auto_bumped_short_version = None;
        if opts.mode == "testflight" && !opts.dry_run {
            let creds = asc_creds.as_ref().context(
                "local testflight upload requires App Store Connect API credentials (~/.appstoreconnect or ASC_* env)",
            )?;
            let outcome = upload_local_testflight_with_closed_train_retry(
                creds,
                None,
                &asc_write_log,
                &record_asc_write,
                &snapshot_asc_writes,
                pre_arch,
                &ipa_dest,
                &format!("{scheme_lbl}.ipa"),
                platform_early.asc_platform(),
                None,
                vcfg_init.as_ref().map(|c| c.export.app_id.as_str()),
                &packed,
                &pack_opts,
                &opts,
            )
            .await?;
            build_num = outcome.build_num;
            post_upload = outcome.post_upload;
            upload_sec = Some(outcome.upload_sec);
            final_ipa_bytes = outcome.ipa_bytes;
            final_export_sec = outcome.export_sec;
            auto_bumped_short_version = outcome.auto_bumped_short_version;
        }
        if opts.mode == "archive" {
            temp_ipa_guard.disarm();
        }
        let mut out = json!({
            "build_id": super::report::local_build_id("local_", &build_num),
            "status": "succeeded",
            "mode": opts.mode,
            "scheme": scheme_lbl,
            "platform": platform_early.as_str(),
            "archive_path": pre_arch.to_string_lossy(),
            "export_seconds": final_export_sec,
            "upload_seconds": upload_sec,
            "total_seconds": t_start.elapsed().as_secs_f64(),
            "ipa_bytes": final_ipa_bytes,
            "build_number": build_num,
            "asc_write_calls": snapshot_asc_writes(),
            "post_upload": post_upload,
        });
        if let Some(bumped) = auto_bumped_short_version {
            out["auto_bumped_short_version"] = json!(bumped);
        }
        return Ok(out);
    }

    let elapsed_ms = |t: Instant| (t.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let pipeline_init_ms = elapsed_ms(t_start);

    let t_xcode_resolve = Instant::now();
    let resolved_local_xcode =
        resolve_job_xcode_install(Some(&repo_real), None, vcfg_init.as_ref(), &opts.mode).ok();
    let dev_dir_init = resolved_local_xcode
        .as_ref()
        .map(|x| x.developer_dir.to_string_lossy().into_owned())
        .unwrap_or_else(select_developer_dir);
    let xc_major = resolved_local_xcode
        .as_ref()
        .map(|x| x.major)
        .unwrap_or_else(|| xcode_major_version(&dev_dir_init));
    let xcode_resolve_ms = elapsed_ms(t_xcode_resolve);

    if !project_generator_prepared
        && !opts.dry_run
        && !opts.security().lock_hooks_and_plugins
        && let Some(cfg) = &vcfg_init
        && !cfg.project_generator.trim().is_empty()
    {
        let gen_out = super::prepare_local_project_generator(
            &repo_real,
            Some(cfg),
            &opts.mode,
            Some(Path::new(&dev_dir_init)),
            opts.security().lock_hooks_and_plugins,
            opts.dry_run,
            opts.quiet || !opts.explain_cache,
        )?;
        if gen_out.ran {
            prefetched_tree = None;
        }
    }

    let mut pre_wt_cache =
        worktree_cache::LocalCacheSession::new(&repo_real, &dd_dir, &cache_base, &l1_dir);
    pre_wt_cache.set_untrusted_pr(opts.security().untrusted_source());
    if let Some(ref xc) = resolved_local_xcode
        && !xc.product_build_version.is_empty()
    {
        pre_wt_cache.set_xcode_build(xc.product_build_version.clone());
    }

    let t_env_discover = Instant::now();
    let dev_dir = dev_dir_init;
    let mut build_env: HashMap<String, String> = if opts.security().lock_hooks_and_plugins {
        build_scrubbed_untrusted_build_env(std::env::vars())
    } else {
        pre_wt_cache.filter_env(std::env::vars())
    };
    build_env.insert(
        "PATH".into(),
        "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin".into(),
    );
    if !dev_dir.is_empty() {
        build_env.insert("DEVELOPER_DIR".into(), dev_dir);
    }

    let vcfg = vcfg_init;
    let user_explicit_keys = collect_user_explicit_env_keys(pre_wt_cache.policy(), vcfg.as_ref());
    if let Some(cfg) = &vcfg {
        for (k, v) in &cfg.build_env {
            build_env.insert(k.clone(), v.clone());
        }
    }
    let mut framework_env_warnings = if !opts.security().lock_hooks_and_plugins {
        apply_framework_env(&repo_real, &mut build_env, &user_explicit_keys)
            .map(|res| collect_framework_env_warnings(&res))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    if !opts.quiet {
        for warning in &framework_env_warnings {
            eprintln!("xcloom (local): warning: {warning}");
        }
    }

    let has_explicit_device_signing = opts.p12_path.is_some()
        || (opts.cert_path.is_some() && opts.key_path.is_some())
        || opts.explicit_profile.is_some()
        || opts.adhoc_inspect;
    let platform = super::resolve_local_build_platform(
        &opts.platform,
        vcfg.as_ref().map(|c| c.platform.as_str()),
        &opts.mode,
        has_explicit_device_signing,
        Some(&repo_real),
    )?;

    let (container_args, scheme, discovered_cfg) = if let Some(cfg) = &vcfg {
        let req_scheme = if !opts.scheme.is_empty() {
            opts.scheme.as_str()
        } else {
            cfg.scheme.as_str()
        };
        let ca = if !cfg.workspace.is_empty() {
            vec!["-workspace".into(), cfg.workspace.clone()]
        } else if !cfg.project.is_empty() {
            vec!["-project".into(), cfg.project.clone()]
        } else {
            discover_xcode_target_detailed(&repo_real, "", Some(platform), Some(&build_env))?
                .container_args
        };
        let (sc, dcfg) = if !req_scheme.is_empty() {
            let dcfg = discover_scheme_build_configuration(&repo_real, &ca, req_scheme);
            (req_scheme.to_string(), dcfg)
        } else {
            let det =
                discover_xcode_target_detailed(&repo_real, "", Some(platform), Some(&build_env))?;
            (det.scheme, det.build_configuration)
        };
        (ca, sc, dcfg)
    } else {
        let det = discover_xcode_target_detailed(
            &repo_real,
            &opts.scheme,
            Some(platform),
            Some(&build_env),
        )?;
        (det.container_args, det.scheme, det.build_configuration)
    };

    let team_id = if !opts.team_id.is_empty() {
        opts.team_id.clone()
    } else if let Some(cfg) = &vcfg {
        cfg.team_id.clone()
    } else {
        std::env::var("ASC_TEAM_ID").unwrap_or_default()
    };

    let has_explicit_config = opts
        .configuration
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
        || vcfg.as_ref().is_some_and(|c| {
            !matches!(
                c.configuration,
                xcloom_core::config::ConfigurationSpec::Empty
            )
        });
    let cfg_name = if has_explicit_config {
        super::resolve_local_configuration(&opts, vcfg.as_ref())
    } else if let Some(scheme_cfg) = discovered_cfg.select_for_local_mode(&opts.mode) {
        scheme_cfg.to_string()
    } else {
        super::resolve_local_configuration(&opts, vcfg.as_ref())
    };
    let resign_id = vcfg
        .as_ref()
        .map(|c| c.signing_identity.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".into());
    let export_method = vcfg
        .as_ref()
        .map(|c| c.export.method.parse::<ExportMethod>())
        .transpose()?
        .unwrap_or_default();
    let export_internal = vcfg
        .as_ref()
        .map(|c| c.export.internal_only)
        .unwrap_or(true);
    let export_symbols = super::direct::resolve_local_upload_symbols(
        opts.upload_symbols,
        &repo_real,
        vcfg.as_ref(),
        opts.security().untrusted_source(),
        opts.fallback_config_path.as_deref(),
        &opts.mode,
    );
    if opts.mode == "testflight"
        && let Some(ref cfg) = vcfg
    {
        options::require_direct_asc_upload(cfg.export.direct_asc_upload.unwrap_or(true))?;
    }
    let use_xcode_archive = (opts.mode == "archive" || opts.mode == "testflight")
        && (opts.xcode_archive
            || vcfg
                .as_ref()
                .map(|c| c.uses_xcode_archive())
                .unwrap_or(false));

    let tf_archives_dir = vcfg
        .as_ref()
        .map(|c| c.archive_store_dir.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("XCLOOM_ARCHIVE_STORE_DIR")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .map(PathBuf::from);
    let env_and_discover_ms = elapsed_ms(t_env_discover);
    let t_git_sdk = Instant::now();
    let needs_archive_or_tf = opts.mode == "archive" || opts.mode == "testflight";
    let scope_key = format!("local-{repo_id}-{scheme}");
    let build_num = opts
        .build_number
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| next_monotonic_build_number(&scope_key, tf_archives_dir.as_deref()));
    // `git_sha` and `asc_creds` are only consumed by `archive`/`testflight` packaging and
    // upload paths; skip the `git rev-parse` subprocess and credential directory scan on
    // plain `build` runs.
    let git_sha = if needs_archive_or_tf {
        Command::new("git")
            .args([
                "-C",
                &repo_real.to_string_lossy(),
                "rev-parse",
                "--short=9",
                "HEAD",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "000000000".into())
    } else {
        String::new()
    };

    let asc_creds = if opts.asc_creds_override.is_some() {
        opts.asc_creds_override.clone()
    } else if needs_archive_or_tf && opts.allow_asc_writes {
        AscCredentials::discover_local()
    } else {
        None
    };
    let mut auth_flags = Vec::new();
    let asc_write_log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let record_asc_write = |entry: String| {
        if let Ok(mut g) = asc_write_log.lock() {
            g.push(entry);
        }
    };
    let snapshot_asc_writes = || -> Vec<String> {
        asc_write_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    };
    if needs_archive_or_tf {
        if opts.mode == "testflight" && !opts.dry_run && !opts.allow_asc_writes {
            bail!("local testflight upload requires `--allow-asc-writes` (ASC writes are disabled by default)");
        }
        if opts.mode == "testflight"
            && !opts.dry_run
            && asc_creds.is_none()
            && opts.p12_path.is_none()
        {
            bail!("local testflight upload requires App Store Connect API credentials (~/.appstoreconnect or ASC_* env)");
        }
        auth_flags = resolve_local_asc_auth_flags(opts.allow_asc_writes, asc_creds.as_ref());
    }

    let local_min_req = vcfg
        .as_ref()
        .and_then(|c| c.minimum_deployment_target.as_deref())
        .filter(|s| !s.trim().is_empty());
    let local_sdk_manifest: Option<SdkManifest> = if needs_archive_or_tf || local_min_req.is_some()
    {
        resolved_local_xcode
            .as_ref()
            .map(|xc| xc.sdk_dir(platform))
            .filter(|d| d.is_dir())
            .and_then(|d| SdkManifest::load_or_probe(&d).ok())
    } else {
        None
    };
    let local_resolved_min = if let Some(ref mf) = local_sdk_manifest {
        let _ = inject_sdk_manifest_metadata(mf, local_min_req, None, Some(&work_dir))?;
        if local_min_req.is_some() {
            Some(mf.resolve_deployment_target(local_min_req)?)
        } else {
            None
        }
    } else if let Some(req_m) = local_min_req {
        Some(SemanticVersion::parse(req_m)?.to_string())
    } else {
        None
    };
    let git_and_sdk_probe_ms = elapsed_ms(t_git_sdk);

    let prov_cache_for_build =
        xcloom_asc::resolve_provisioning_cache_dir(Some(&cache_base.join("provisioning")));
    let proj_signing_info = if opts.mode == "build" && platform == ApplePlatform::Ios {
        let proj_cand = vcfg
            .as_ref()
            .and_then(|c| {
                let ws = c.workspace.trim();
                let pj = c.project.trim();
                if !ws.is_empty() {
                    Some(repo_real.join(ws))
                } else if !pj.is_empty() {
                    Some(repo_real.join(pj))
                } else {
                    None
                }
            })
            .unwrap_or_else(|| repo_real.clone());
        crate::scheme_discovery::infer_headless_project_signing_info(
            &proj_cand, &scheme, &cfg_name, platform,
        )
    } else {
        crate::scheme_discovery::HeadlessProjectSigningInfo::default()
    };
    let effective_signing_team = if !team_id.trim().is_empty() {
        team_id.trim().to_string()
    } else {
        proj_signing_info.dev_team.clone().unwrap_or_default()
    };
    let use_keychainless_ios_build_signing = should_use_keychainless_ios_build_signing(
        &opts,
        platform,
        &effective_signing_team,
        &proj_signing_info.bundle_ids,
        prov_cache_for_build.as_deref(),
    );
    let allow_device_keychain_signing = opts.mode == "build"
        && platform == ApplePlatform::Ios
        && !opts.security().untrusted_source()
        && !opts.adhoc_inspect
        && opts.remote_cas_config_override.is_none()
        && !use_keychainless_ios_build_signing;

    // Check `product_reuse` BEFORE acquiring or syncing a warm build slot so reuse hits skip
    // slot locking, syncing, and CAS server startup completely.
    let mut reuse = product_reuse::ReuseSession::new(
        &repo_real,
        &dd_dir,
        &cache_base,
        &platform.products_dir_name(&cfg_name),
        reuse_eligible,
    );
    reuse.set_prefetched_tree(prefetched_tree);
    reuse.set_request(
        reuse_request.clone(),
        json!({ "scheme": scheme, "platform": platform.as_str() }),
    );
    let build_variant = opts.effective_build_variant();
    let source_tags_cas_dir = if opts.security().read_only_cache {
        cache_base.join("untrusted").join("direct-cas")
    } else {
        cache_base.join("direct-cas")
    };
    let repo_source_tags_overlay = if build_variant.source_tags {
        Some(
            xcloom_direct::prepare_repo_source_tags_vfsoverlay_for_variant(
                &repo_real,
                &build_variant,
                &source_tags_cas_dir,
            )
            .context("preparing -vfsoverlay for --source-tags xcodebuild")?,
        )
    } else {
        None
    };
    let mut pre_extra_xcode_args = opts.extra_xcode_args.clone();
    if let Some(ov_path) = repo_source_tags_overlay
        .as_ref()
        .and_then(|ov| ov.overlay_path.as_deref())
    {
        xcloom_direct::merge_vfsoverlay_into_xcodebuild_args(&mut pre_extra_xcode_args, ov_path);
    }
    ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
        opts.dev_layout,
        vcfg.as_ref(),
        &mut pre_extra_xcode_args,
    );
    let comp_mode_env = std::env::var("XCLOOM_COMPILATION_MODE").ok();
    let t_reuse_check = Instant::now();
    if reuse.is_enabled() {
        let t_pre_cache = Instant::now();
        let pre_sock_path = work_dir.join("cas-reuse-probe.sock");
        let pre_cas_env = xcloom_cas::xcode_build_env_for_socket(&pre_sock_path, xc_major);
        let pre_cache_flags = pre_wt_cache.prepare(
            &container_args,
            &pre_cas_env,
            xc_major,
            &build_env,
            vcfg.as_ref(),
            &pre_extra_xcode_args,
        );
        let pre_cache_prepare_ms = elapsed_ms(t_pre_cache);
        let pre_locked_packages = opts.locked_packages
            || ((opts.mode == "archive" || opts.mode == "testflight")
                && worktree_cache::package_resolved_path(&repo_real, &container_args).is_some());
        let mut pre_cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
            container_args: &container_args,
            scheme: &scheme,
            cfg_name: &cfg_name,
            platform,
            dd_dir: &dd_dir,
            archive_path: None,
            mode: &opts.mode,
            use_xcode_archive,
            export_symbols,
            team_id: &team_id,
            build_num: &build_num,
            vcfg: vcfg.as_ref(),
            comp_mode_override: comp_mode_env.as_deref(),
            local_resolved_min: local_resolved_min.as_deref(),
            cache_flags: &pre_cache_flags,
            extra_xcode_args: &pre_extra_xcode_args,
            auth_flags: &auth_flags,
            allow_untrusted_plugins: !opts.security().lock_hooks_and_plugins,
            locked_packages: pre_locked_packages,
            allow_device_keychain_signing,
        });
        if let Some(ref custom_xc) = opts.xcodebuild_bin_override {
            pre_cmd[0] = custom_xc.to_string_lossy().into_owned();
        }
        let pre_reuse_xcode_build = pre_wt_cache.xcode_build().to_string();
        let pre_reuse_identity = product_reuse::BuildIdentity {
            command: &pre_cmd,
            build_env: &build_env,
            worktree: &repo_real,
            derived_data: &dd_dir,
            cache_base: &cache_base,
            socket_dir: pre_sock_path.parent().unwrap_or(&work_dir),
            xcode_build: &pre_reuse_xcode_build,
        };
        if let Some(hit) = reuse.try_reuse(&pre_reuse_identity) {
            let product_reuse_check_ms = elapsed_ms(t_reuse_check);
            if !opts.quiet {
                println!("xcloom (local): source tree and build settings match an earlier build; using its products");
            }
            let mut reuse_json = reuse.json();
            if reuse_json["state"].as_str() == Some("cloned") {
                // The clone has no incremental build state behind it. With prewarming on, one
                // real build of this worktree starts now and runs after this command returns.
                reuse_json["background_build"] = product_reuse::start_background_build(
                    &cache_base
                        .join("local-work")
                        .join(format!("{repo_id}.background-build.log")),
                );
            }
            let reuse_products_dir = dd_dir
                .join("Build")
                .join("Products")
                .join(platform.products_dir_name(&cfg_name));
            if use_keychainless_ios_build_signing && let Some(ref reused_app) = hit.app_path {
                let reused_path = Path::new(reused_app);
                let (_team, did_resign) = ensure_ios_app_signed_keychainless(
                    reused_path,
                    &opts,
                    &effective_signing_team,
                    prov_cache_for_build.as_deref(),
                    &proj_signing_info.entitlements_by_bundle_id,
                    Some(&dd_dir),
                    &cfg_name,
                )
                .with_context(|| {
                    format!(
                        "signing reused iOS device build {} without Keychain",
                        reused_path.display()
                    )
                })?;
                if did_resign && let Err(e) = reuse.refresh_products_signature() {
                    eprintln!(
                        "xcloom: warning: failed to refresh product_reuse marker after signing {}: {e:#}",
                        reused_path.display()
                    );
                }
            }
            let reuse_dsym_paths = collect_dsym_bundles(&reuse_products_dir);
            let mut out = json!({
                "build_id": super::report::local_build_id("local_", &build_num),
                "status": "succeeded",
                "mode": opts.mode,
                "scheme": scheme,
                "platform": platform.as_str(),
                "app_path": hit.app_path,
                "dsym_paths": reuse_dsym_paths,
                "export_seconds": Value::Null,
                "upload_seconds": Value::Null,
                "total_seconds": t_start.elapsed().as_secs_f64(),
                "cache_hits": 0,
                "cache_misses": 0,
                "cache_hit_rate": Value::Null,
                "ipa_bytes": Value::Null,
                "build_number": "",
                "diagnostics": hit.diagnostics,
                "warnings": framework_env_warnings,
                "post_upload": Value::Null,
                "xcodebuild_log": Value::Null,
                "cache_setup": pre_wt_cache.setup_json(),
                "cache_report": Value::Null,
                "product_reuse": reuse_json,
                "warm_slot": super::warm_slots::WarmSlotReport::skipped("answered by product_reuse"),
                "phase_timings_ms": {
                    "pipeline_init_ms": pipeline_init_ms,
                    "xcode_resolve_ms": xcode_resolve_ms,
                    "cas_server_ready_ms": 0.0,
                    "env_and_discover_ms": env_and_discover_ms,
                    "git_and_sdk_probe_ms": git_and_sdk_probe_ms,
                    "cache_prepare_ms": pre_cache_prepare_ms,
                    "product_reuse_check_ms": product_reuse_check_ms,
                    "begin_build_ms": 0.0,
                    "xcodebuild_ms": 0.0,
                    "priors_fix_ms": 0.0,
                    "post_build_collect_ms": 0.0,
                },
            });
            attach_framework_env_warnings(&mut out, &framework_env_warnings);
            out["variant_id"] = json!(build_variant.id().as_str());
            if let Some(ref ov) = repo_source_tags_overlay
                && (ov.swift_files_transformed > 0 || ov.tagged_sites > 0)
            {
                out["transformed_swift_files"] = json!(ov.swift_files_transformed);
                out["source_tagged_sites"] = json!(ov.tagged_sites);
            }
            finalize_xcodebuild_pipeline_json(
                &mut out,
                opts.engine,
                engine_fallback_reason.as_deref(),
                0.0,
                elapsed_ms(t_start),
            );
            return Ok(out);
        }
    }
    let product_reuse_check_ms = elapsed_ms(t_reuse_check);

    // Absolutize relative `--archive-out` / `extra_xcode_args` paths before changing `current_dir`
    // into a warm slot `src/`, and run slot locking/sync off Tokio's async worker threads.
    let caller_cwd = std::env::current_dir().unwrap_or_else(|_| repo_real.clone());
    let abs_paths_res = super::warm_slots::absolutize_xcodebuild_paths(
        &caller_cwd,
        &repo_real,
        opts.archive_out.as_deref(),
        &opts.extra_xcode_args,
    );
    let dd_override_active = opts.derived_data_dir_override.is_some()
        || std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR")
            .ok()
            .is_some_and(|s| !s.trim().is_empty());
    let ws_root_hint = vcfg
        .as_ref()
        .map(|c| c.workspace_root.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let (
        warm_slot_lease,
        warm_slot_report,
        exec_repo,
        exec_dd,
        eff_archive_out,
        mut eff_extra_xcode_args,
    ) = match abs_paths_res {
        Err(reason) => (
            None,
            super::warm_slots::WarmSlotReport::skipped(reason),
            repo_real.clone(),
            dd_dir.clone(),
            opts.archive_out.clone(),
            opts.extra_xcode_args.clone(),
        ),
        Ok((abs_arch, abs_extra)) => {
            let req = super::warm_slots::WarmSlotRequest {
                caller_repo: repo_real.clone(),
                cache_dir: cache_base.clone(),
                workspace_root: ws_root_hint,
                no_warm_slots: opts.no_warm_slots,
                untrusted_pr: opts.security().untrusted_source(),
                derived_data_override: dd_override_active,
                quiet: opts.quiet,
            };
            let prep =
                tokio::task::spawn_blocking(move || super::warm_slots::prepare_warm_slot(&req))
                    .await
                    .context("warm build slot preparation task failed")?;
            match prep {
                super::warm_slots::WarmSlotPreparation::Active { lease, report } => {
                    let slot_src = lease.src_dir().to_path_buf();
                    let slot_dd = lease.derived_data_dir().to_path_buf();
                    (Some(lease), report, slot_src, slot_dd, abs_arch, abs_extra)
                }
                super::warm_slots::WarmSlotPreparation::Skipped(report) => (
                    None,
                    report,
                    repo_real.clone(),
                    dd_dir.clone(),
                    opts.archive_out.clone(),
                    opts.extra_xcode_args.clone(),
                ),
            }
        }
    };

    let exec_source_tags_overlay = if build_variant.source_tags {
        if exec_repo == repo_real {
            repo_source_tags_overlay
        } else {
            Some(
                xcloom_direct::prepare_repo_source_tags_vfsoverlay_for_variant(
                    &exec_repo,
                    &build_variant,
                    &source_tags_cas_dir,
                )
                .context("preparing -vfsoverlay for --source-tags warm-slot xcodebuild")?,
            )
        }
    } else {
        None
    };
    if let Some(ov_path) = exec_source_tags_overlay
        .as_ref()
        .and_then(|ov| ov.overlay_path.as_deref())
    {
        xcloom_direct::merge_vfsoverlay_into_xcodebuild_args(&mut eff_extra_xcode_args, ov_path);
    }
    ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
        opts.dev_layout,
        vcfg.as_ref(),
        &mut eff_extra_xcode_args,
    );

    let t_cas_ready = Instant::now();
    let sock_tmp = short_unix_socket_tempdir()?;
    let (sock_path, _sock_lock) = if opts.security().read_only_cache {
        // Untrusted local runs always get a private ephemeral socket backed by the isolated
        // untrusted L1 CAS directory so they never share a socket or CAS store with trusted builds.
        (sock_tmp.path().join("cas-untrusted.sock"), None)
    } else {
        worktree_cache::stable_cas_socket(&exec_dd, sock_tmp.path())
    };
    let l2_cas = options::resolve_local_xcodebuild_l2_s3_cas(
        opts.remote_cas_disabled,
        opts.remote_cas_url.as_deref(),
        opts.remote_cas_read_only,
        opts.security().untrusted_source(),
        &repo_real,
        opts.fallback_config_path.as_deref(),
    );
    if let Some(note) = l2_cas.note() {
        if !opts.quiet {
            eprintln!("xcloom (local): note: {note}");
        }
        framework_env_warnings.push(note.to_string());
    }
    let cas_xcode_build = resolved_local_xcode
        .as_ref()
        .map(|x| x.product_build_version.as_str())
        .unwrap_or("");
    let cas_sdk_ver = local_sdk_manifest
        .as_ref()
        .map(|m| m.sdk_version.as_str())
        .unwrap_or("");
    let cas_opts = options::build_local_xcodebuild_cas_options(
        opts.security().read_only_cache,
        cas_xcode_build,
        cas_sdk_ver,
        &l2_cas,
    );
    let cas_store = HybridCasStore::new_with_options(
        l1_dir.clone(),
        work_dir.join("cas-materialized"),
        l2_cas.s3_config().cloned(),
        cas_opts,
    )?;
    let mut cas_handle = start_unix_cas_server(&sock_path, cas_store)?;
    let cas_env = cas_handle.xcode_build_env_for(xc_major);
    let cas_metrics = cas_handle.metrics.clone();
    let cas_server_ready_ms = elapsed_ms(t_cas_ready);
    let mut wt_cache = if warm_slot_lease.is_some() {
        let mut sess =
            worktree_cache::LocalCacheSession::new(&exec_repo, &exec_dd, &cache_base, &l1_dir);
        sess.set_caller_worktree(repo_real.clone());
        sess.set_untrusted_pr(opts.security().untrusted_source());
        if let Some(ref xc) = resolved_local_xcode
            && !xc.product_build_version.is_empty()
        {
            sess.set_xcode_build(xc.product_build_version.clone());
        }
        if !opts.security().lock_hooks_and_plugins {
            let _ = sess.filter_env(std::env::vars());
        }
        sess
    } else {
        pre_wt_cache
    };

    let result = async {
        if !opts.quiet {
            println!("xcloom (local): building {scheme} ({cfg_name}) with embedded CAS...");
        }
        let t_arch = Instant::now();
        let t_cache_prep = Instant::now();
        let cache_flags = wt_cache.prepare(
            &container_args,
            &cas_env,
            xc_major,
            &build_env,
            vcfg.as_ref(),
            &eff_extra_xcode_args,
        );
        let cache_prepare_ms = elapsed_ms(t_cache_prep);
        if !scheme.trim().is_empty() {
            validate_scheme_name(&scheme)?;
        }
        let safe_scheme_stem = sanitize_artifact_stem(&scheme);
        let archive_path = eff_archive_out
            .clone()
            .unwrap_or_else(|| work_dir.join(format!("{safe_scheme_stem}.xcarchive")));
        // When an explicit `--archive-out` is given, validate it up front WITHOUT deleting any
        // pre-existing archive, build/assemble into a sibling staging `.xcarchive`, and atomically
        // swap it into `archive_path` only after archive creation succeeds.
        struct StagedArchiveGuard(Option<PathBuf>);
        impl Drop for StagedArchiveGuard {
            fn drop(&mut self) {
                if let Some(ref p) = self.0 {
                    let _ = fs::remove_dir_all(p);
                }
            }
        }
        let mut staged_guard = StagedArchiveGuard(None);
        let build_archive_path = if let Some(ref explicit_arch) = eff_archive_out {
            xcloom_pack::prepare_archive_out_dir(explicit_arch, opts.overwrite)?;
            static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            let seq = STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let parent = explicit_arch
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let stem = explicit_arch
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("Archive");
            let staged = parent.join(format!(".xcloom-stage-{}-{seq}-{stem}.xcarchive", std::process::id()));
            staged_guard.0 = Some(staged.clone());
            staged
        } else {
            if use_xcode_archive {
                if let Some(parent) = archive_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                if archive_path.exists() {
                    let _ = fs::remove_dir_all(&archive_path);
                }
            }
            archive_path.clone()
        };

        let effective_locked_packages = opts.locked_packages
            || ((opts.mode == "archive" || opts.mode == "testflight")
                && worktree_cache::package_resolved_path(&exec_repo, &container_args).is_some());
        let mut cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
            container_args: &container_args,
            scheme: &scheme,
            cfg_name: &cfg_name,
            platform,
            dd_dir: &exec_dd,
            archive_path: use_xcode_archive.then_some(build_archive_path.as_path()),
            mode: &opts.mode,
            use_xcode_archive,
            export_symbols,
            team_id: &team_id,
            build_num: &build_num,
            vcfg: vcfg.as_ref(),
            comp_mode_override: comp_mode_env.as_deref(),
            local_resolved_min: local_resolved_min.as_deref(),
            cache_flags: &cache_flags,
            extra_xcode_args: &eff_extra_xcode_args,
            auth_flags: &auth_flags,
            allow_untrusted_plugins: !opts.security().lock_hooks_and_plugins,
            locked_packages: effective_locked_packages,
            allow_device_keychain_signing,
        });
        #[cfg(target_os = "macos")]
        if opts.security().lock_hooks_and_plugins {
            let show_cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
                container_args: &container_args,
                scheme: &scheme,
                cfg_name: &cfg_name,
                platform,
                dd_dir: &exec_dd,
                archive_path: use_xcode_archive.then_some(archive_path.as_path()),
                mode: &opts.mode,
                use_xcode_archive,
                export_symbols,
                team_id: &team_id,
                build_num: &build_num,
                vcfg: vcfg.as_ref(),
                comp_mode_override: comp_mode_env.as_deref(),
                local_resolved_min: local_resolved_min.as_deref(),
                cache_flags: &[],
                extra_xcode_args: &eff_extra_xcode_args,
                auth_flags: &[],
                allow_untrusted_plugins: false,
                locked_packages: effective_locked_packages,
                allow_device_keychain_signing: false,
            });
            run_and_audit_expanded_xcode_build_settings(
                &exec_repo,
                &show_cmd[2..],
                platform,
                &build_env,
                "in local `--untrusted-pr` build",
            )?;
        }
        if let Some(ref custom_xc) = opts.xcodebuild_bin_override {
            cmd[0] = custom_xc.to_string_lossy().into_owned();
        }

        // Only record into `product_reuse` when building in-place (caller's own `dd_dir`); when a
        // warm slot is active, `reuse.try_reuse` already short-circuited above and skipping
        // `before_real_build`/`after_real_build` prevents stale/empty `dd_dir` poisoning.
        if warm_slot_lease.is_none() {
            reuse.before_real_build();
            if reuse.is_background_rebuild() {
                // Nobody is waiting for this build: let foreground work on a busy machine go first.
                let mut waited = 0u32;
                while xcloom_core::host_load::load_average_1m().unwrap_or(0.0) >= 60.0 && waited < 120 {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    waited += 1;
                }
            }
        }

        let intermediates_dir = exec_dd.join("Build").join("Intermediates.noindex");
        let xcodebuild_was_cold = !intermediates_dir.exists()
            || fs::read_dir(&intermediates_dir)
                .map(|mut rd| rd.next().is_none())
                .unwrap_or(true);
        let t_begin_build = Instant::now();
        wt_cache.begin_build();
        let begin_build_ms = elapsed_ms(t_begin_build);
        if needs_archive_or_tf
            && auth_flags.iter().any(|f| f == "-allowProvisioningUpdates")
        {
            record_asc_write("xcodebuild:allowProvisioningUpdates".to_string());
        }
        let t_xcodebuild = Instant::now();
        let build_started_at = std::time::SystemTime::now();
        let mut xc_cmd = Command::new(&cmd[0]);
        xc_cmd
            .args(&cmd[1..])
            .current_dir(&exec_repo)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        apply_clean_build_env(&mut xc_cmd, &build_env);
        if warm_slot_lease.is_some() {
            // Keep `xcodebuild`'s environment byte-identical across worktrees: set `PWD` to the
            // constant slot path and remove worktree-specific `GIT_*` overrides (slot-local
            // `<slot>/src/.git` -> `../gitdir` provides full Run Script git context).
            xc_cmd
                .env("PWD", &exec_repo)
                .env_remove("OLDPWD")
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_COMMON_DIR")
                .env_remove("GIT_INDEX_FILE");
        }
        let xc_limits = match opts.cancel.clone() {
            Some(cancel) => xcloom_core::process_guard::WaitLimits {
                cancel: Some(cancel),
                own_process_group: true,
                ..Default::default()
            },
            None => xcloom_core::process_guard::WaitLimits::default(),
        };
        if opts.cancel.is_some() {
            xc_cmd.stdin(Stdio::null());
        }
        let mut xc_child =
            xcloom_core::process_guard::spawn_limited(&mut xc_cmd, &xc_limits, "xcodebuild")?;

        let slot_rewriter = warm_slot_lease.as_ref().map(|_| {
            super::warm_slots::SlotPathRewriter::new(&exec_repo, &repo_real)
                .with_derived_data_products(&exec_dd, &dd_dir)
        });

        let xc_out = xc_child.stdout.take().unwrap();
        let xc_err = xc_child.stderr.take().unwrap();
        let (ltx, lrx) = std::sync::mpsc::channel::<String>();
        let ltx2 = ltx.clone();
        std::thread::spawn(move || {
            for l in BufReader::new(xc_out).lines().map_while(Result::ok) {
                let _ = ltx.send(l);
            }
        });
        std::thread::spawn(move || {
            for l in BufReader::new(xc_err).lines().map_while(Result::ok) {
                let _ = ltx2.send(l);
            }
        });

        let mut log_lines = Vec::new();
        let mut compiled_steps = 0usize;
        let mut progress =
            super::xcodebuild_progress::XcodebuildProgress::new(opts.direct_progress.clone());
        let status = if let Some(cancel) = opts.cancel.as_ref() {
            // Drain log lines while checking the cancel token so `SIGINT` kills `xcodebuild`'s
            // process group promptly instead of blocking until pipe EOF.
            loop {
                match lrx.recv_timeout(std::time::Duration::from_millis(25)) {
                    Ok(raw_line) => {
                        let line = match &slot_rewriter {
                            Some(rw) => rw.rewrite(&raw_line),
                            None => raw_line,
                        };
                        let trimmed = line.trim();
                        if trimmed.starts_with("CompileSwift ")
                            || trimmed.starts_with("SwiftCompile ")
                            || trimmed.starts_with("CompileC ")
                        {
                            compiled_steps += 1;
                        }
                        if let Some(text) = progress.observe(trimmed)
                            && !opts.quiet
                        {
                            eprintln!("{text}");
                        }
                        log_lines.push(line);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        if cancel.is_canceled() {
                            break;
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            xcloom_core::process_guard::wait_limited(&mut xc_child, &xc_limits, "xcodebuild")?
        } else {
            for raw_line in lrx {
                let line = match &slot_rewriter {
                    Some(rw) => rw.rewrite(&raw_line),
                    None => raw_line,
                };
                let trimmed = line.trim();
                if trimmed.starts_with("CompileSwift ")
                    || trimmed.starts_with("SwiftCompile ")
                    || trimmed.starts_with("CompileC ")
                {
                    compiled_steps += 1;
                }
                if let Some(text) = progress.observe(trimmed)
                    && !opts.quiet
                {
                    eprintln!("{text}");
                }
                log_lines.push(line);
            }
            xc_child.wait()?
        };
        let xcodebuild_ms = elapsed_ms(t_xcodebuild);
        let t_post_collect = Instant::now();
        let log_txt = log_lines.join("\n");
        let xcodebuild_log =
            wt_cache.after_build(&work_dir, &log_txt, &build_env, status.success());
        let after_build_detail = wt_cache.after_build_timings_ms();
        let priors_fix_ms = after_build_detail["priors_fix_ms"].as_f64().unwrap_or(0.0);
        let diagnostics = parse_xcode_diagnostics(&log_txt, Some(&repo_real), 50);
        let post_build_collect_ms = elapsed_ms(t_post_collect);
        if !status.success() {
            let human = format_diagnostics_human(&diagnostics, 10);
            let err_msg = if !human.is_empty() {
                if !opts.quiet {
                    eprintln!("xcloom: compiler diagnostics:\n{human}");
                }
                format!("xcodebuild failed:\n{human}")
            } else {
                let errs: Vec<&str> = log_txt
                    .lines()
                    .filter(|l| l.contains("error:") || l.contains("BUILD FAILED"))
                    .collect();
                format!(
                    "xcodebuild failed:\n{}",
                    errs[errs.len().saturating_sub(25)..].join("\n")
                )
            };
            let mut out = json!({
                "build_id": super::report::local_build_id("local_", &build_num),
                "status": "failed",
                "mode": opts.mode,
                "scheme": scheme,
                "platform": platform.as_str(),
                "dsym_paths": [],
                "total_seconds": t_start.elapsed().as_secs_f64(),
                "error": err_msg,
                "asc_write_calls": snapshot_asc_writes(),
                "diagnostics": diagnostics,
                "warnings": framework_env_warnings,
                "xcodebuild_log": xcodebuild_log,
                "warm_slot": warm_slot_report,
            });
            if !human.is_empty() && !opts.quiet {
                // Already on stderr above; the CLI does not print them a second time.
                out["diagnostics_printed"] = json!(true);
            }
            if opts.mode != "build" {
                out["archive_seconds"] = json!(t_arch.elapsed().as_secs_f64());
            }
            attach_framework_env_warnings(&mut out, &framework_env_warnings);
            return Ok(out);
        }

        // Locate built `.app` bundle (materializing out of a warm slot into the caller's own
        // products directory BEFORE releasing the slot lease so later builds never clobber it).
        let products_subpath = platform.products_dir_name(&cfg_name);
        let products_dir = dd_dir
            .join("Build")
            .join("Products")
            .join(&products_subpath);
        let built_app_path = if warm_slot_lease.is_some() {
            if let Err(err) = super::warm_slots::sync_package_resolved_back(
                &exec_repo,
                &repo_real,
                &container_args,
            ) {
                let warn = format!(
                    "failed to sync updated Package.resolved back from warm slot: {err:#}"
                );
                if !opts.quiet {
                    eprintln!("xcloom (local): warning: {warn}");
                }
                framework_env_warnings.push(warn);
            }
            super::warm_slots::materialize_slot_products(
                &exec_dd,
                &dd_dir,
                &products_subpath,
                &scheme,
                build_started_at,
            )?
            .map(|p| p.to_string_lossy().into_owned())
        } else {
            fs::read_dir(&products_dir)
                .ok()
                .and_then(|it| {
                    it.flatten()
                        .map(|e| e.path())
                        .find(|p| p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("app"))
                })
                .map(|p| p.to_string_lossy().into_owned())
        };

        // Sign BEFORE recording into `product_reuse` so failed signings are never cached and
        // `product_reuse` fingerprints the final signed products directory.
        if use_keychainless_ios_build_signing
            && let Some(ref built_app) = built_app_path
        {
            sign_built_ios_app_keychainless(
                Path::new(built_app),
                &opts,
                &effective_signing_team,
                prov_cache_for_build.as_deref(),
                &proj_signing_info.entitlements_by_bundle_id,
                Some(&exec_dd),
                &cfg_name,
            )
            .with_context(|| {
                format!(
                    "signing iOS device build {built_app} without Keychain"
                )
            })?;
        }

        if warm_slot_lease.is_none() {
            let reuse_xcode_build = wt_cache.xcode_build().to_string();
            let reuse_developer_dir = wt_cache.developer_dir().to_string();
            let reuse_identity = product_reuse::BuildIdentity {
                command: &cmd,
                build_env: &build_env,
                worktree: &repo_real,
                derived_data: &dd_dir,
                cache_base: &cache_base,
                socket_dir: sock_path.parent().unwrap_or(&sock_path),
                xcode_build: &reuse_xcode_build,
            };
            reuse.after_real_build(
                &reuse_identity,
                &serde_json::to_value(&diagnostics).unwrap_or_else(|_| json!([])),
                &reuse_developer_dir,
                wt_cache.has_resolved_packages(),
            );
        }

        // See `execute_job`: the stamp changes sealed bundles, so they are re-sealed here.
        let can_skip_resign = false;
        let mut async_dsym_guard = AsyncDsymJoinGuard::new(None, None);
        if (opts.mode == "archive" || opts.mode == "testflight") && use_xcode_archive {
            xcloom_pack::write_xcloom_archive_sentinel(&build_archive_path)?;
        }
        if (opts.mode == "archive" || opts.mode == "testflight") && !use_xcode_archive {
            let sdk_dt_defaults = local_sdk_manifest
                .as_ref()
                .and_then(|mf| {
                    inject_sdk_manifest_metadata(mf, local_min_req, None, Some(&work_dir)).ok()
                })
                .unwrap_or_default();
            let asm = assemble_and_stamp_archive(&AssembleArchiveOptions {
                archive_path: build_archive_path.clone(),
                build_number: build_num.clone(),
                commit_sha: git_sha,
                commit_plist_key: vcfg
                    .as_ref()
                    .map(|c| c.commit_plist_key.trim())
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                resign_identity: resign_id,
                assemble_from_derived_data: Some(exec_dd.clone()),
                configuration: cfg_name.clone(),
                scheme: scheme.clone(),
                platform,
                allow_async_dsym: !export_symbols,
                skip_resign: can_skip_resign,
                extra_app_info_plist_defaults: sdk_dt_defaults,
            })?;
            async_dsym_guard.set(asm.async_dsym_handle, &build_archive_path);
        }
        if (opts.mode == "archive" || opts.mode == "testflight") && eff_archive_out.is_some() {
            if let Some(Err(e)) = async_dsym_guard.join_now() {
                if opts.mode == "testflight" {
                    return Err(e.context("background dsymutil failed before committing archive"));
                }
                if !opts.quiet {
                    eprintln!("xcloom: warning: async dsymutil reported: {e}");
                }
            }
            xcloom_pack::commit_staged_archive_to_target(
                &build_archive_path,
                &archive_path,
                opts.overwrite,
            )?;
            staged_guard.0 = None;
        }
        let archive_sec = t_arch.elapsed().as_secs_f64();
        let snap = cas_metrics.snapshot();
        let stdout_hits = log_txt.lines().filter(|l| l.starts_with("Cache hit")).count() as u64;
        let stdout_misses = log_txt.lines().filter(|l| l.starts_with("Cache miss")).count() as u64;
        let hits = if stdout_hits + stdout_misses > 0 {
            stdout_hits
        } else {
            snap.action_hits()
        };
        let misses = if stdout_hits + stdout_misses > 0 {
            stdout_misses
        } else {
            snap.action_misses()
        };

        let mut export_sec = None;
        let mut upload_sec = None;
        let mut ipa_bytes = None;
        let mut kept_ipa_path: Option<PathBuf> = None;
        let mut post_upload = None;
        let mut auto_bumped_short_version_out: Option<String> = None;

        if opts.mode == "archive" || opts.mode == "testflight" {
            let temp_ipa_created = opts.out_ipa.is_none();
            let ipa_dest = opts
                .out_ipa
                .clone()
                .unwrap_or_else(|| work_dir.join(format!("{safe_scheme_stem}.ipa")));
            let mut temp_ipa_guard = TempFileCleanupGuard::new(ipa_dest.clone(), temp_ipa_created);

            let team_id_for_hint = team_id.clone();
            let pack_opts = build_local_xcodebuild_pack_ipa_options(
                archive_path.clone(),
                ipa_dest.clone(),
                team_id,
                export_method,
                export_internal,
                export_symbols,
                auth_flags,
                vcfg.as_ref(),
                &opts,
            );
            let packed = match pack_ipa_from_archive(&pack_opts) {
                Ok(p) => {
                    for w in &p.asc_write_calls {
                        record_asc_write(w.clone());
                    }
                    p
                }
                Err(e) => {
                    for w in xcloom_asc::extract_asc_write_calls(&e) {
                        record_asc_write(w);
                    }
                    if !opts.adhoc_inspect && opts.p12_path.is_none() && opts.cert_path.is_none() {
                        let (_, proj_team) = crate::scheme_discovery::infer_headless_project_bundle_ids_and_team(
                            &repo_real,
                            &scheme,
                            "Release",
                            platform,
                        );
                        let hint_team = if !team_id_for_hint.trim().is_empty() {
                            team_id_for_hint.trim().to_string()
                        } else {
                            proj_team.unwrap_or_default()
                        };
                        let is_dist = opts.mode == "archive" || opts.mode == "testflight";
                        let ch = if is_dist {
                            Some(xcloom_asc::IdentityChannel::Distribution)
                        } else {
                            Some(xcloom_asc::IdentityChannel::Development)
                        };
                        let hint_target = xcloom_asc::KeychainHintTarget {
                            platform: Some(platform),
                            simulator_alternative: !is_dist && platform == ApplePlatform::Ios,
                        };
                        if let Some(kc_err) = xcloom_asc::check_unimported_keychain_identity_error_for(
                            (!hint_team.is_empty()).then_some(hint_team.as_str()),
                            ch,
                            prov_cache_for_build.as_deref(),
                            None,
                            &hint_target,
                        ) {
                            return Err(xcloom_asc::attach_asc_write_calls(
                                kc_err.into(),
                                snapshot_asc_writes(),
                            ));
                        }
                    }
                    return Err(xcloom_asc::attach_asc_write_calls(e, snapshot_asc_writes()));
                }
            };
            export_sec = Some(packed.elapsed_ms as f64 / 1000.0);
            ipa_bytes = Some(packed.ipa_bytes);
            if opts.mode == "archive" || opts.out_ipa.is_some() {
                kept_ipa_path = Some(ipa_dest.clone());
            }
            if !opts.quiet {
                println!(
                    "xcloom (local): packaged {} ({:.2} MB) in {:.2}s ({:?})",
                    ipa_dest.display(),
                    packed.ipa_bytes as f64 / 1e6,
                    packed.elapsed_ms as f64 / 1000.0,
                    packed.method
                );
            }

            if let Some(Err(e)) = async_dsym_guard.join_now() {
                if opts.mode == "testflight" {
                    return Err(e.context("background dsymutil failed before TestFlight gate"));
                }
                if !opts.quiet {
                    eprintln!("xcloom: warning: async dsymutil reported: {e}");
                }
            }

            if opts.mode == "testflight" {
                // Un-bypassable App Store 2.5.2 zero-leak hard gate + offline ITMS-* preflight
                // (enforced even when `opts.dry_run == true`!)
                enforce_worker_testflight_gates(
                    &ipa_dest,
                    Some(&archive_path),
                    opts.skip_preflight,
                    opts.preflight_hook,
                )?;
            }

            let mut auto_bumped_short_version = None;
            if opts.mode == "testflight" && !opts.dry_run {
                let creds = asc_creds.as_ref().context(
                    "local testflight upload requires App Store Connect API credentials (~/.appstoreconnect or ASC_* env)",
                )?;
                let outcome = upload_local_testflight_with_closed_train_retry(
                    creds,
                    None,
                    &asc_write_log,
                    &record_asc_write,
                    &snapshot_asc_writes,
                    &archive_path,
                    &ipa_dest,
                    &format!("{scheme}.ipa"),
                    platform.asc_platform(),
                    Some(&build_num),
                    vcfg.as_ref().map(|c| c.export.app_id.as_str()),
                    &packed,
                    &pack_opts,
                    &opts,
                )
                .await?;
                post_upload = outcome.post_upload;
                upload_sec = Some(outcome.upload_sec);
                ipa_bytes = Some(outcome.ipa_bytes);
                export_sec = Some(outcome.export_sec);
                auto_bumped_short_version = outcome.auto_bumped_short_version;
            }
            if opts.mode == "archive" {
                temp_ipa_guard.disarm();
            }
            if auto_bumped_short_version.is_some() {
                auto_bumped_short_version_out = auto_bumped_short_version;
            }
        }

        let total_sec = t_start.elapsed().as_secs_f64();
        let trace_report = super::trace_store::build_trace_report_from_xcodebuild(
            &super::trace_store::XcodebuildTraceCapture {
                repo_dir: &repo_real,
                scheme: &scheme,
                dd_dir: &exec_dd,
                log_txt: &log_txt,
                total_wall_ms: total_sec * 1000.0,
                xcode_resolve_ms,
                cas_server_ready_ms,
                cache_prepare_ms,
                xcodebuild_ms,
                post_build_collect_ms,
                export_ms: export_sec.map(|s| s * 1000.0),
                upload_ms: upload_sec.map(|s| s * 1000.0),
                slot_rewriter: slot_rewriter.as_ref(),
            },
        );
        if let Err(err) = super::trace_store::persist_build_trace_report_scoped(
            &cache_base,
            opts.security().untrusted_source(),
            Some(&repo_id),
            &trace_report,
        )
            && !opts.quiet {
                eprintln!(
                    "xcloom (local): warning: persisting xcodebuild build trace failed: {err:#}"
                );
            }
        let rate: Option<f64> = if hits + misses > 0 {
            Some(hits as f64 / (hits + misses) as f64)
        } else {
            None
        };
        let dsym_paths = if opts.mode == "archive" || opts.mode == "testflight" {
            let archived_dsyms = collect_dsym_bundles(&archive_path.join("dSYMs"));
            if archived_dsyms.is_empty() {
                collect_dsym_bundles(&products_dir)
            } else {
                archived_dsyms
            }
        } else {
            collect_dsym_bundles(&products_dir)
        };
        let mut rep = assemble_xcodebuild_report(XcodebuildReportInput {
            build_num: &build_num,
            mode: &opts.mode,
            scheme: &scheme,
            configuration: &cfg_name,
            platform_str: platform.as_str(),
            built_app_path,
            dsym_paths,
            archive_path,
            kept_ipa_path,
            archive_sec,
            export_sec,
            upload_sec,
            total_sec,
            hits,
            misses,
            rate,
            ipa_bytes,
            asc_write_calls: snapshot_asc_writes(),
            diagnostics,
            post_upload,
            xcodebuild_log: json!(xcodebuild_log),
            cache_setup: wt_cache.setup_json(),
            cache_report: wt_cache.report_json(),
            product_reuse: reuse.json(),
            phase_timings_ms: json!({
                "pipeline_init_ms": pipeline_init_ms,
                "xcode_resolve_ms": xcode_resolve_ms,
                "warm_slot_sync_ms": warm_slot_report.sync_ms.unwrap_or(0.0),
                "cas_server_ready_ms": cas_server_ready_ms,
                "env_and_discover_ms": env_and_discover_ms,
                "git_and_sdk_probe_ms": git_and_sdk_probe_ms,
                "cache_prepare_ms": cache_prepare_ms,
                "product_reuse_check_ms": product_reuse_check_ms,
                "begin_build_ms": begin_build_ms,
                "xcodebuild_ms": xcodebuild_ms,
                "priors_fix_ms": priors_fix_ms,
                "post_build_collect_ms": post_build_collect_ms,
                "after_build_detail": after_build_detail,
            }),
            framework_env_warnings: &framework_env_warnings,
            auto_bumped_short_version: auto_bumped_short_version_out,
            warm_slot: Some(&warm_slot_report),
        });
        if let Some(obj) = rep.as_object_mut() {
            obj.insert(
                "build_kind".to_string(),
                json!(classify_xcodebuild_build_kind(
                    xcodebuild_was_cold,
                    compiled_steps
                )),
            );
            if let Some(url) = l2_cas.active_url() {
                obj.insert("remote_cas".to_string(), json!(url));
                obj.insert(
                    "remote_cas_read_only".to_string(),
                    json!(matches!(
                        l2_cas,
                        options::LocalXcodebuildL2CasResolution::S3Active {
                            read_only: true,
                            ..
                        }
                    )),
                );
            }
            if let Some(note) = l2_cas.note() {
                obj.insert("remote_cas_note".to_string(), json!(note));
            }
            obj.insert("variant_id".to_string(), json!(build_variant.id().as_str()));
            if let Some(ref ov) = exec_source_tags_overlay
                && (ov.swift_files_transformed > 0 || ov.tagged_sites > 0)
            {
                obj.insert(
                    "transformed_swift_files".to_string(),
                    json!(ov.swift_files_transformed),
                );
                obj.insert("source_tagged_sites".to_string(), json!(ov.tagged_sites));
            }
        }
        Ok(rep)
    }
    .await;

    let t_cas_shutdown = Instant::now();
    cas_handle.shutdown().await;
    drop(sock_tmp);
    drop(warm_slot_lease);
    let cas_shutdown_ms = elapsed_ms(t_cas_shutdown);
    let mut result = result;
    if let Ok(ref mut val) = result {
        finalize_xcodebuild_pipeline_json(
            val,
            opts.engine,
            engine_fallback_reason.as_deref(),
            cas_shutdown_ms,
            elapsed_ms(t_start),
        );
    }
    result
}

/// Build `PackIpaOptions` for both prebuilt-archive and fresh-archive local `xcodebuild` export
/// paths, forwarding explicit PEM (`--cert`/`--key`/`--cert-chain`), `.p12`, and `.appex`
/// extension provisioning profiles without dropping them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_local_xcodebuild_pack_ipa_options(
    archive_path: PathBuf,
    output_ipa: PathBuf,
    team_id: String,
    export_method: ExportMethod,
    export_internal: bool,
    export_symbols: bool,
    asc_auth_flags: Vec<String>,
    vcfg: Option<&XCLoomRepoConfig>,
    opts: &LocalBuildOptions,
) -> PackIpaOptions {
    let has_explicit_signing =
        opts.p12_path.is_some() || (opts.cert_path.is_some() && opts.key_path.is_some());
    let use_xcode_export = (opts.xcode_export
        || vcfg
            .as_ref()
            .map(|c| c.export.uses_xcode_automatic_export())
            .unwrap_or(false))
        && !has_explicit_signing;
    let signing_identity = if export_method == ExportMethod::Development {
        "Apple Development".into()
    } else {
        "Apple Distribution".into()
    };
    PackIpaOptions {
        archive_path,
        output_ipa,
        team_id,
        signing_identity,
        export_method,
        internal_only: export_internal && opts.groups.is_empty(),
        upload_symbols: export_symbols,
        profile_dirs: opts.profile_search_dirs.clone(),
        allow_xcodebuild_fallback: !has_explicit_signing,
        asc_auth_flags,
        cert_path: opts.cert_path.clone(),
        key_path: opts.key_path.clone(),
        cert_chain_path: opts.cert_chain_path.clone(),
        p12_path: opts.p12_path.clone(),
        p12_password: opts.p12_password.clone(),
        explicit_profile: opts.explicit_profile.clone(),
        extension_profiles: opts.extension_profiles.clone(),
        pure_rust_sign: has_explicit_signing,
        force_xcodebuild_export: use_xcode_export,
        allow_asc_auto_provision: resolve_local_allow_asc_auto_provision(
            opts.allow_asc_writes,
            use_xcode_export,
        ),
        asc_creds_override: opts.asc_creds_override.clone(),
        // Preserve `None` when no explicit `--cache-dir` override is set so `xcloom-pack` keeps
        // searching Xcode-managed profile directories alongside `~/.cache/xcloom/provisioning`.
        provisioning_cache_dir: opts.cache_dir_override.as_ref().and_then(|d| {
            let p = d.join("provisioning");
            xcloom_asc::resolve_provisioning_cache_dir(Some(&p)).or(Some(p))
        }),
        ..Default::default()
    }
}

/// Classify a real `xcodebuild` run strictly from verifiable build facts:
/// - `was_cold == true` (DerivedData `Build/Intermediates.noindex` absent or empty) -> `"cold"`
/// - otherwise `compiled_steps == 0` (`CompileSwift`/`SwiftCompile`/`CompileC`) -> `"noop"`
/// - otherwise -> `"incremental"`
pub(crate) fn classify_xcodebuild_build_kind(
    was_cold: bool,
    compiled_steps: usize,
) -> &'static str {
    if was_cold {
        "cold"
    } else if compiled_steps == 0 {
        "noop"
    } else {
        "incremental"
    }
}

#[cfg(test)]
mod build_kind_tests {
    use super::{build_local_xcodebuild_pack_ipa_options, classify_xcodebuild_build_kind};
    use crate::LocalBuildOptions;
    use std::path::PathBuf;
    use xcloom_core::config::ExportMethod;

    #[test]
    fn classify_xcodebuild_build_kind_distinguishes_cold_noop_and_incremental() {
        assert_eq!(classify_xcodebuild_build_kind(true, 0), "cold");
        assert_eq!(classify_xcodebuild_build_kind(true, 42), "cold");
        assert_eq!(classify_xcodebuild_build_kind(false, 0), "noop");
        assert_eq!(classify_xcodebuild_build_kind(false, 1), "incremental");
        assert_eq!(classify_xcodebuild_build_kind(false, 14), "incremental");
    }

    #[test]
    fn build_local_xcodebuild_pack_ipa_options_forwards_pem_cert_chain_and_extension_profiles() {
        let opts = LocalBuildOptions {
            cert_path: Some(PathBuf::from("/tmp/dist.cer")),
            key_path: Some(PathBuf::from("/tmp/dist.key.pem")),
            cert_chain_path: Some(PathBuf::from("/tmp/wwdr.pem")),
            explicit_profile: Some(PathBuf::from("/tmp/app.mobileprovision")),
            extension_profiles: vec![
                PathBuf::from("/tmp/widget.mobileprovision"),
                PathBuf::from("/tmp/share.mobileprovision"),
            ],
            profile_search_dirs: vec![PathBuf::from("/tmp/profiles")],
            xcode_export: true,
            ..Default::default()
        };
        let pack = build_local_xcodebuild_pack_ipa_options(
            PathBuf::from("/tmp/Demo.xcarchive"),
            PathBuf::from("/tmp/Demo.ipa"),
            "TEAM123456".into(),
            ExportMethod::AppStore,
            true,
            true,
            Vec::new(),
            None,
            &opts,
        );
        assert_eq!(pack.cert_path, opts.cert_path);
        assert_eq!(pack.key_path, opts.key_path);
        assert_eq!(pack.cert_chain_path, opts.cert_chain_path);
        assert_eq!(pack.explicit_profile, opts.explicit_profile);
        assert_eq!(pack.extension_profiles, opts.extension_profiles);
        assert_eq!(pack.profile_dirs, opts.profile_search_dirs);
        assert!(pack.upload_symbols);
        assert!(
            pack.pure_rust_sign,
            "explicit PEM cert+key must enable pure_rust_sign"
        );
        assert!(
            !pack.allow_xcodebuild_fallback,
            "explicit PEM cert+key must disable xcodebuild fallback"
        );
        assert!(
            !pack.force_xcodebuild_export,
            "explicit PEM cert+key must override xcode_export"
        );
        assert!(
            pack.provisioning_cache_dir.is_none(),
            "without cache_dir_override, provisioning_cache_dir must remain None so xcloom-pack searches Xcode profile directories too"
        );
    }

    #[test]
    fn build_local_xcodebuild_cmd_coalesces_other_swift_flags_without_clobbering_vcfg() {
        let mut vcfg = xcloom_core::config::XCLoomRepoConfig::default();
        vcfg.build_settings.insert(
            "OTHER_SWIFT_FLAGS".into(),
            "$(inherited) -D REPO_FLAG".into(),
        );
        vcfg.build_only_settings.insert(
            "OTHER_SWIFT_FLAGS".into(),
            "$(inherited) -D BUILD_ONLY".into(),
        );
        let mut extra =
            vec!["OTHER_SWIFT_FLAGS=$(inherited) -Xfrontend -enable-implicit-dynamic".to_string()];
        xcloom_direct::merge_vfsoverlay_into_xcodebuild_args(
            &mut extra,
            std::path::Path::new("/tmp/cache/vfs-overlays/repo-var.yaml"),
        );
        let container = vec!["-project".to_string(), "Demo.xcodeproj".to_string()];
        let cmd = super::build_local_xcodebuild_cmd(&super::LocalXcodebuildCmdInput {
            container_args: &container,
            scheme: "Demo",
            cfg_name: "Debug",
            platform: xcloom_core::config::ApplePlatform::MacOs,
            dd_dir: std::path::Path::new("/tmp/dd"),
            archive_path: None,
            mode: "build",
            use_xcode_archive: false,
            export_symbols: false,
            team_id: "",
            build_num: "1",
            vcfg: Some(&vcfg),
            comp_mode_override: None,
            local_resolved_min: None,
            cache_flags: &[],
            extra_xcode_args: &extra,
            auth_flags: &[],
            allow_untrusted_plugins: true,
            locked_packages: false,
            allow_device_keychain_signing: false,
        });
        let osf: Vec<&String> = cmd
            .iter()
            .filter(|a| a.starts_with("OTHER_SWIFT_FLAGS="))
            .collect();
        assert_eq!(
            osf.len(),
            1,
            "expected single coalesced OTHER_SWIFT_FLAGS: {osf:?}"
        );
        assert_eq!(
            osf[0],
            "OTHER_SWIFT_FLAGS=$(inherited) -D REPO_FLAG -D BUILD_ONLY -Xfrontend -enable-implicit-dynamic -vfsoverlay /tmp/cache/vfs-overlays/repo-var.yaml"
        );
    }

    #[test]
    fn two_layer_xcodebuild_fallback_injects_enable_debug_dylib_no_unless_explicitly_set() {
        let mut args_single = Vec::new();
        super::ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
            xcloom_direct::DevLayout::SingleBinary,
            None,
            &mut args_single,
        );
        assert!(args_single.is_empty());

        let mut args_two = Vec::new();
        super::ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
            xcloom_direct::DevLayout::TwoLayer,
            None,
            &mut args_two,
        );
        assert_eq!(args_two, vec!["ENABLE_DEBUG_DYLIB=NO"]);

        let mut args_explicit = vec!["ENABLE_DEBUG_DYLIB=YES".to_string()];
        super::ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
            xcloom_direct::DevLayout::TwoLayer,
            None,
            &mut args_explicit,
        );
        assert_eq!(args_explicit, vec!["ENABLE_DEBUG_DYLIB=YES"]);

        let mut vcfg = xcloom_core::config::XCLoomRepoConfig::default();
        vcfg.build_settings
            .insert("ENABLE_DEBUG_DYLIB".into(), "YES".into());
        let mut args_vcfg = Vec::new();
        super::ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
            xcloom_direct::DevLayout::TwoLayer,
            Some(&vcfg),
            &mut args_vcfg,
        );
        assert!(args_vcfg.is_empty());
    }
}
