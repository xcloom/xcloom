//! Direct `archive` mode assembly, signing-bundle resolution, IPA export, and report assembly.

use super::cas::{
    attach_direct_perf_audit, attach_host_stage_and_outbox_fields, attach_remote_cas_fallback,
    persist_direct_trace_and_cache_why, wait_for_cas_push, DirectTraceAndCacheWhyInput,
};
use super::{
    direct_signing_channel_probe_order, make_direct_invariant_failed_out,
    DirectInvariantFailedInput, DirectRunCommon, PreparedDirectInputs,
};
use crate::local_pipeline::archive_check;
use crate::local_pipeline::ipa_export::{
    effective_internal_only, pack_ipa_with_asc_provisioning, AscPackOptions,
};
use crate::local_pipeline::options::sanitize_artifact_stem;
use crate::local_pipeline::report::{
    assemble_direct_archive_report, attach_direct_pipeline_timings, DirectArchiveReportInput,
    DirectPipelineWallInput,
};
use crate::local_pipeline::support::attach_framework_env_warnings;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use xcloom_cas::DirectCasSyncStats;
use xcloom_core::config::{ApplePlatform, ExportMethod};
use xcloom_pack::{
    assemble_and_stamp_archive_from_products, AssembleArchiveOptions, PackIpaOptions,
};

fn resolve_direct_archive_signing_bundle(
    prep: &PreparedDirectInputs<'_>,
    res: &xcloom_direct::MacosDirectBuildResult,
    export_method: ExportMethod,
) -> Option<xcloom_asc::ResolvedSigningBundle> {
    let opts = prep.ctx.opts;
    if prep.has_explicit_signing_creds
        || opts.adhoc_inspect
        || prep.ctx.platform_early == ApplePlatform::IosSimulator
        || opts.security().untrusted_source()
    {
        return None;
    }
    let prov_cache =
        xcloom_asc::resolve_provisioning_cache_dir(Some(&prep.ctx.cache_base.join("provisioning")))
            .unwrap_or_else(|| prep.ctx.cache_base.join("provisioning"));
    if !prov_cache.is_dir() {
        return None;
    }
    let mut bids = vec![res.bundle_id.clone()];
    for b in &res.embedded_profile_bundle_ids {
        if !bids.contains(b) {
            bids.push(b.clone());
        }
    }
    for ch in direct_signing_channel_probe_order(&opts.mode, export_method, opts.out_ipa.is_some())
    {
        let req = xcloom_asc::LocalSigningResolveRequest {
            cache_root: prov_cache.clone(),
            team_id: (!prep.team_id_eff.is_empty()).then(|| prep.team_id_eff.clone()),
            channel: ch,
            bundle_ids: bids.clone(),
            required_device_udid: None,
            entitlements_by_bundle_id: BTreeMap::new(),
            require_refresh_margin: false,
            certificate_type: None,
            now_unix: None,
        };
        if let Ok(resolved) = xcloom_asc::resolve_local_signing_bundle(&req) {
            return Some(resolved);
        }
    }
    None
}

struct DirectArchiveExportCfg {
    export_method: ExportMethod,
    export_internal: bool,
    export_symbols: bool,
}

#[derive(Default)]
struct DirectArchiveIpaExport {
    export_sec: Option<f64>,
    ipa_path_out: Option<PathBuf>,
    ipa_bytes_out: Option<u64>,
}

async fn export_direct_archive_ipa(
    prep: &PreparedDirectInputs<'_>,
    res: &xcloom_direct::MacosDirectBuildResult,
    final_archive_path: &Path,
    export_cfg: &DirectArchiveExportCfg,
    archive_resolved_bundle: Option<&xcloom_asc::ResolvedSigningBundle>,
) -> Result<DirectArchiveIpaExport> {
    let opts = prep.ctx.opts;
    let Some(ref out_ipa) = opts.out_ipa else {
        return Ok(DirectArchiveIpaExport::default());
    };
    if prep.has_explicit_signing_creds || archive_resolved_bundle.is_some() {
        let mut profile_dirs = opts.profile_search_dirs.clone();
        if let Some(ref ep) = opts.explicit_profile
            && let Some(parent) = ep.parent()
        {
            let pb = parent.to_path_buf();
            if !profile_dirs.contains(&pb) {
                profile_dirs.push(pb);
            }
        }
        for ext_p in &opts.extension_profiles {
            if let Some(parent) = ext_p.parent() {
                let pb = parent.to_path_buf();
                if !profile_dirs.contains(&pb) {
                    profile_dirs.push(pb);
                }
            }
        }
        let (eff_cert, eff_key, eff_p12, eff_p12_pw, eff_pack_team) = if let Some(resolved) =
            archive_resolved_bundle
        {
            if !resolved.key_path.as_os_str().is_empty() && resolved.key_path.is_file() {
                (
                    Some(resolved.cert_path.clone()),
                    Some(resolved.key_path.clone()),
                    None,
                    String::new(),
                    resolved.team_id.clone(),
                )
            } else {
                let pw = resolved
                    .p12_password_path
                    .as_deref()
                    .map(|p| {
                        fs::read_to_string(p).map(|s| s.trim_end_matches(['\r', '\n']).to_string())
                    })
                    .transpose()?
                    .unwrap_or_default();
                (
                    None,
                    None,
                    Some(resolved.p12_path.clone()),
                    pw,
                    resolved.team_id.clone(),
                )
            }
        } else {
            (
                opts.cert_path.clone(),
                opts.key_path.clone(),
                opts.p12_path.clone(),
                opts.p12_password.clone(),
                prep.team_id_eff.clone(),
            )
        };
        let pack_identity = if export_cfg.export_method == ExportMethod::Development {
            "Apple Development".to_string()
        } else if prep.ctx.platform_early == ApplePlatform::MacOs {
            String::new()
        } else {
            "Apple Distribution".to_string()
        };
        let pack_opts = AscPackOptions {
            pack: PackIpaOptions {
                archive_path: final_archive_path.to_path_buf(),
                output_ipa: out_ipa.clone(),
                team_id: eff_pack_team,
                signing_identity: pack_identity,
                export_method: export_cfg.export_method,
                internal_only: effective_internal_only(export_cfg.export_internal, &opts.groups),
                upload_symbols: export_cfg.export_symbols,
                profile_dirs,
                allow_xcodebuild_fallback: false,
                asc_auth_flags: Vec::new(),
                cert_path: eff_cert,
                key_path: eff_key,
                cert_chain_path: opts.cert_chain_path.clone(),
                p12_path: eff_p12,
                p12_password: eff_p12_pw,
                explicit_profile: opts.explicit_profile.clone(),
                extension_profiles: opts.extension_profiles.clone(),
                pure_rust_sign: true,
                force_xcodebuild_export: false,
                provisioning_cache_dir: opts.cache_dir_override.as_ref().and_then(|d| {
                    let p = d.join("provisioning");
                    xcloom_asc::resolve_provisioning_cache_dir(Some(&p)).or(Some(p))
                }),
                ..Default::default()
            },
            allow_asc_auto_provision: false,
            asc_creds_override: opts.asc_creds_override.clone(),
            asc_base_url: None,
        };
        let packed =
            tokio::task::spawn_blocking(move || pack_ipa_with_asc_provisioning(&pack_opts))
                .await
                .context("joining direct archive IPA pack task")??;
        Ok(DirectArchiveIpaExport {
            export_sec: Some(packed.elapsed_ms as f64 / 1000.0),
            ipa_path_out: Some(packed.packed.ipa_path),
            ipa_bytes_out: Some(packed.packed.ipa_bytes),
        })
    } else if opts.adhoc_inspect || prep.ctx.platform_early == ApplePlatform::IosSimulator {
        let t_exp = Instant::now();
        let archived_app = final_archive_path
            .join("Products/Applications")
            .join(res.app_path.file_name().unwrap());
        if let Some(parent) = out_ipa.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let stage_tmp = tempfile::Builder::new()
            .prefix("xcloom-direct-arch-ipa-")
            .tempdir_in(prep.ctx.work_dir)?;
        let payload_app = stage_tmp
            .path()
            .join("Payload")
            .join(archived_app.file_name().unwrap());
        fs::create_dir_all(payload_app.parent().unwrap())?;
        xcloom_core::fs_clone::clone_or_copy_entry(&archived_app, &payload_app)?;
        let zip_info =
            xcloom_pack::pack_directory_to_ipa_zip(stage_tmp.path(), &["Payload"], out_ipa)?;
        Ok(DirectArchiveIpaExport {
            export_sec: Some(t_exp.elapsed().as_secs_f64()),
            ipa_path_out: Some(out_ipa.clone()),
            ipa_bytes_out: Some(zip_info.ipa_bytes),
        })
    } else {
        bail!(
            "XCLOOM-DIRECT-SIGNING: exporting `.ipa` with `xcloom archive --local --engine direct --out` requires `--p12 <file>` or `--cert <file> --key <file>` (or pass `--adhoc-inspect`)"
        );
    }
}

pub(super) async fn finalize_direct_archive_mode(
    mut common: DirectRunCommon<'_>,
    build_num: String,
) -> Result<Value> {
    let opts = common.prep.ctx.opts;
    let git_sha = Command::new("git")
        .args([
            "-C",
            &common.prep.ctx.repo_real.to_string_lossy(),
            "rev-parse",
            "--short=9",
            "HEAD",
        ])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "000000000".into());

    let effective_scheme = common
        .prep
        .scheme_opt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&common.res.target_name);
    let safe_stem = sanitize_artifact_stem(effective_scheme);
    let final_archive_path = opts.archive_out.clone().unwrap_or_else(|| {
        common
            .prep
            .ctx
            .work_dir
            .join(format!("{safe_stem}.xcarchive"))
    });
    let staged_archive_path = if opts.archive_out.is_some() {
        common
            .prep
            .ctx
            .work_dir
            .join(format!("{safe_stem}.staged.xcarchive"))
    } else {
        final_archive_path.clone()
    };
    let asm_opts = AssembleArchiveOptions {
        archive_path: staged_archive_path.clone(),
        build_number: build_num.clone(),
        commit_sha: git_sha,
        commit_plist_key: common
            .prep
            .ctx
            .vcfg_init
            .map(|c| c.commit_plist_key.trim())
            .filter(|s| !s.is_empty())
            .map(String::from),
        resign_identity: "-".to_string(),
        assemble_from_derived_data: None,
        configuration: common.prep.cfg_early.clone(),
        scheme: effective_scheme.to_string(),
        platform: common.prep.ctx.platform_early,
        allow_async_dsym: false,
        skip_resign: false,
        extra_app_info_plist_defaults: BTreeMap::new(),
    };
    let export_method = common
        .prep
        .ctx
        .vcfg_init
        .map(|c| c.export.method.parse::<ExportMethod>())
        .transpose()?
        .unwrap_or_default();
    let export_internal = common
        .prep
        .ctx
        .vcfg_init
        .map(|c| c.export.internal_only)
        .unwrap_or(true);

    // If `--p12`/`--cert` were omitted on a device archive, resolve cached XCLoom store credentials
    // using the channel matching the requested build mode / export method.
    let archive_resolved_bundle =
        resolve_direct_archive_signing_bundle(common.prep, &common.res, export_method);
    let asm_products = common.res.products_dir.clone();
    let (asm_mat, asm_team) = if let Some(ref resolved) = archive_resolved_bundle {
        (
            resolved.load_signing_material(None)?,
            resolved.team_id.clone(),
        )
    } else {
        (
            common.prep.direct_signing_material.clone(),
            common.prep.team_id_eff.clone(),
        )
    };
    tokio::task::spawn_blocking(move || {
        assemble_and_stamp_archive_from_products(
            &asm_opts,
            &asm_products,
            Some((&asm_mat, &asm_team)),
        )
    })
    .await
    .context("joining direct archive assembly task")??;

    // Checked while still staged, so a failing archive never replaces the user's --archive-out
    // or exports a broken .ipa. An --adhoc-inspect archive carries no provisioning profile.
    archive_check::verify_direct_archive(
        &staged_archive_path,
        common.prep.ctx.platform_early,
        !opts.adhoc_inspect,
    )?;
    let staged_archived_app_path = staged_archive_path
        .join("Products/Applications")
        .join(common.res.app_path.file_name().unwrap());
    let empty_push = DirectCasSyncStats::default();
    let staged_archive_invariants = match archive_check::check_direct_app_invariants_pre_publish(
        &staged_archived_app_path,
        opts.engine,
        Some(&staged_archive_path),
    )? {
        archive_check::PrePublishInvariantsOutcome::Skipped => common.pre_publish_invariants,
        archive_check::PrePublishInvariantsOutcome::Passed(rep) => Some(rep),
        archive_check::PrePublishInvariantsOutcome::DirectFailed { report, message } => {
            if staged_archive_path != final_archive_path {
                let _ = fs::remove_dir_all(&staged_archive_path);
            }
            return Ok(make_direct_invariant_failed_out(
                DirectInvariantFailedInput {
                    prep: common.prep,
                    hydration: common.hydration,
                    res: &common.res,
                    push_stats: &empty_push,
                    direct_call_ms: common.direct_call_ms,
                    framework_env_warnings: common.framework_env_warnings,
                    report: report.as_ref(),
                    message: &message,
                },
            ));
        }
    };
    if opts.archive_out.is_some() {
        xcloom_pack::commit_staged_archive_to_target(
            &staged_archive_path,
            &final_archive_path,
            opts.overwrite,
        )?;
    }

    let mut archived_dsyms: Vec<PathBuf> = fs::read_dir(final_archive_path.join("dSYMs"))
        .ok()
        .map(|it| {
            it.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("dSYM"))
                .collect()
        })
        .unwrap_or_default();
    archived_dsyms.sort();

    let export_cfg = DirectArchiveExportCfg {
        export_method,
        export_internal,
        export_symbols: common.export_symbols,
    };
    let ipa_export = export_direct_archive_ipa(
        common.prep,
        &common.res,
        &final_archive_path,
        &export_cfg,
        archive_resolved_bundle.as_ref(),
    )
    .await?;

    let mut push_stats = DirectCasSyncStats::default();
    let mut push_wait_ms = 0u64;
    if let Some(push) = common.publish.remote_push.take() {
        let (stats, wait_ms) = wait_for_cas_push(push, &mut common.res.warnings).await;
        push_stats = stats;
        push_wait_ms = wait_ms;
    }

    let post_direct_wall_ms = common.t_post_direct.elapsed().as_millis() as u64;
    let total_seconds = common.prep.ctx.t_start.elapsed().as_secs_f64();
    let (cache_setup, cache_report, cache_explain) =
        persist_direct_trace_and_cache_why(DirectTraceAndCacheWhyInput {
            prep: common.prep,
            res: &common.res,
            pull_stats: &common.hydration.pull_stats,
            push_stats: &push_stats,
            total_seconds,
            export_ms: ipa_export.export_sec.map(|s| s * 1000.0),
            cw_scheme: effective_scheme,
            trace_label: "archive",
        })
        .await;
    let archived_app_path = final_archive_path
        .join("Products/Applications")
        .join(common.res.app_path.file_name().unwrap());
    let mut out = assemble_direct_archive_report(DirectArchiveReportInput {
        engine_requested: opts.engine,
        mode: &opts.mode,
        scheme: common.prep.scheme_opt.as_deref(),
        configuration: &common.prep.cfg_early,
        build_num: &build_num,
        res: &common.res,
        archived_app_path,
        final_archive_path,
        archived_dsyms,
        ipa_path_out: ipa_export.ipa_path_out,
        ipa_bytes_out: ipa_export.ipa_bytes_out,
        export_sec: ipa_export.export_sec,
        total_seconds,
        pull_stats: &common.hydration.pull_stats,
        push_stats: &push_stats,
    });
    out["direct_build_ms"] = json!(common.direct_call_ms as u64);
    let export_ms = ipa_export
        .export_sec
        .filter(|v| v.is_finite() && *v > 0.0)
        .map_or(0, |s| (s * 1000.0).round() as u64);
    attach_direct_pipeline_timings(
        &mut out,
        &common.res,
        total_seconds,
        &DirectPipelineWallInput {
            pre_direct_wall_ms: common.pre_direct_wall_ms,
            post_direct_wall_ms,
            stage_hydrate_in_branch_ms: if common.hydration.hydrated_in_branch {
                common
                    .hydration
                    .stage_summary
                    .as_ref()
                    .map_or(0, |s| s.stage_hydrate_ms)
            } else {
                0
            },
            pull_in_branch_ms: if common.hydration.pulled_in_branch {
                common.hydration.pull_stats.remote_cas_pull_ms
            } else {
                0
            },
            push_wait_ms,
            host_outbox_ms: common.publish.host_outbox_ms.unwrap_or(0),
            export_ms,
        },
    );
    out["cache_setup"] = cache_setup;
    out["cache_report"] = cache_report;
    if let Some(explain) = cache_explain {
        out["cache_explain"] = explain;
    }
    attach_host_stage_and_outbox_fields(
        &mut out,
        common.hydration.stage_summary.as_ref(),
        common.publish.cas_push_mode,
        common.publish.host_outbox_staged,
        common.publish.host_outbox_ms,
    );
    attach_direct_perf_audit(
        &mut out,
        &common.res,
        common.hydration.remote_cas_used || common.publish.cas_push_mode.is_some(),
    );
    attach_framework_env_warnings(&mut out, common.framework_env_warnings);
    attach_remote_cas_fallback(&mut out, common.hydration.remote_cas_fallback.as_deref());
    if let Some(ref rep) = staged_archive_invariants {
        out["bundle_invariants"] = serde_json::to_value(rep).unwrap_or(Value::Null);
    }
    Ok(out)
}
