//! Prebuilt `.ipa` and prebuilt `.xcarchive` fast paths for local `xcodebuild` pipelines.

use super::upload::{
    build_local_xcodebuild_pack_ipa_options, resolve_archive_upload_metadata,
    upload_local_testflight_with_closed_train_retry, ClosedTrainRetry, LocalPackIpaInput,
    LocalTestflightUploadRequest,
};
use crate::local_pipeline::direct::resolve_local_upload_symbols;
use crate::local_pipeline::ipa_export::pack_ipa_and_record_asc_writes;
use crate::local_pipeline::options::{self, LocalBuildOptions};
use crate::local_pipeline::remote_policy::resolve_local_asc_auth_flags;
use crate::local_pipeline::report::local_build_id;
use crate::local_pipeline::support::{enforce_worker_testflight_gates, TempFileCleanupGuard};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use xcloom_asc::AscCredentials;
use xcloom_core::config::{ApplePlatform, ExportMethod, XCLoomRepoConfig};
use xcloom_pack::{enforce_archive_dsyms_252_hard_gate, preflight_artifact};

pub(super) async fn run_prebuilt_ipa_fast_path(
    pre_ipa: &Path,
    opts: &LocalBuildOptions,
    vcfg_init: Option<&XCLoomRepoConfig>,
    platform_early: ApplePlatform,
    t_start: Instant,
) -> Result<Value> {
    if !pre_ipa.is_file() {
        bail!("prebuilt IPA does not exist: {}", pre_ipa.display());
    }
    let ipa_len = fs::metadata(pre_ipa)?.len();
    if opts.mode == "testflight" {
        if let Some(cfg) = vcfg_init {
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
    let asc_write_log = Arc::new(Mutex::new(Vec::<String>::new()));
    if opts.mode == "testflight" && !opts.dry_run {
        let creds = opts
            .asc_creds_override
            .clone()
            .or_else(AscCredentials::discover_local)
            .context(
                "local testflight upload requires App Store Connect API credentials (~/.appstoreconnect or ASC_* env)",
            )?;
        let pre_rep = preflight_artifact(pre_ipa, "app-store")?;
        let asc_app_target = vcfg_init
            .map(|c| c.export.app_id.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(&pre_rep.bundle_id)
            .to_string();
        let file_name = pre_ipa
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("App.ipa");
        let outcome =
            upload_local_testflight_with_closed_train_retry(LocalTestflightUploadRequest {
                creds: &creds,
                asc_base_url: None,
                asc_write_log: &asc_write_log,
                ipa_dest: pre_ipa,
                ipa_filename: file_name,
                asc_platform: platform_early.asc_platform(),
                asc_app_target,
                short_version: pre_rep.short_version,
                build_num: pre_rep.build_version,
                ipa_bytes: ipa_len,
                export_sec: 0.0,
                md5_hex: None,
                sha256_hex: None,
                retry: ClosedTrainRetry::PrebuiltIpaUnavailable,
                opts,
            })
            .await?;
        resolved_build_num = outcome.build_num;
        post_upload = outcome.post_upload;
        upload_sec = Some(outcome.upload_sec);
    }
    let asc_writes = asc_write_log
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Ok(json!({
        "build_id": "local_prebuilt_ipa",
        "status": "succeeded",
        "mode": opts.mode,
        "scheme": opts.scheme,
        "platform": platform_early.as_str(),
        "ipa_bytes": ipa_len,
        "upload_seconds": upload_sec,
        "total_seconds": t_start.elapsed().as_secs_f64(),
        "build_number": resolved_build_num,
        "asc_write_calls": asc_writes,
        "post_upload": post_upload,
    }))
}

pub(super) async fn run_prebuilt_archive_fast_path(
    pre_arch: &Path,
    opts: &LocalBuildOptions,
    vcfg_init: Option<&XCLoomRepoConfig>,
    platform_early: ApplePlatform,
    work_dir: &Path,
    t_start: Instant,
) -> Result<Value> {
    if !pre_arch.is_dir() {
        bail!("archive_path does not exist: {}", pre_arch.display());
    }
    if opts.mode == "testflight" {
        if let Some(cfg) = vcfg_init {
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
    let asc_write_log = Arc::new(Mutex::new(Vec::<String>::new()));
    let snapshot_asc_writes = || -> Vec<String> {
        asc_write_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    };
    let team_id_eff = if !opts.team_id.is_empty() {
        opts.team_id.clone()
    } else if let Some(cfg) = vcfg_init {
        cfg.team_id.clone()
    } else {
        std::env::var("ASC_TEAM_ID").unwrap_or_default()
    };
    let export_method = vcfg_init
        .map(|c| c.export.method.parse::<ExportMethod>())
        .transpose()?
        .unwrap_or_default();
    let export_internal = vcfg_init.map(|c| c.export.internal_only).unwrap_or(true);
    let export_symbols = resolve_local_upload_symbols(
        opts.upload_symbols,
        &opts.repo_dir,
        vcfg_init,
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

    let pack_opts = build_local_xcodebuild_pack_ipa_options(LocalPackIpaInput {
        archive_path: pre_arch.to_path_buf(),
        output_ipa: ipa_dest.clone(),
        team_id: team_id_eff,
        export_method,
        export_internal,
        export_symbols,
        asc_auth_flags: auth_flags,
        vcfg: vcfg_init,
        opts,
    });
    let packed = pack_ipa_and_record_asc_writes(&pack_opts, &asc_write_log)?;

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
        let meta = resolve_archive_upload_metadata(
            pre_arch,
            None,
            vcfg_init.map(|c| c.export.app_id.as_str()),
        )?;
        let outcome =
            upload_local_testflight_with_closed_train_retry(LocalTestflightUploadRequest {
                creds,
                asc_base_url: None,
                asc_write_log: &asc_write_log,
                ipa_dest: &ipa_dest,
                ipa_filename: &format!("{scheme_lbl}.ipa"),
                asc_platform: platform_early.asc_platform(),
                asc_app_target: meta.asc_app_target,
                short_version: meta.short_version,
                build_num: meta.build_num,
                ipa_bytes: packed.packed.ipa_bytes,
                export_sec: packed.packed.elapsed_ms as f64 / 1000.0,
                md5_hex: Some(packed.packed.md5_hex.clone()),
                sha256_hex: Some(packed.packed.sha256_hex.clone()),
                retry: ClosedTrainRetry::RepackArchive {
                    archive_path: pre_arch,
                    pack_opts: &pack_opts,
                },
                opts,
            })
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
        "build_id": local_build_id("local_", &build_num),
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
    Ok(out)
}
