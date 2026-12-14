//! Subprocess execution, product materialization, post-build archive/export/upload, and report
//! assembly for `run_local_xcodebuild_branch`.

use super::cmd::{
    build_local_xcodebuild_cmd, classify_xcodebuild_build_kind, LocalXcodebuildCmdInput,
};
use super::prepare::{elapsed_ms, PreparedExecWorkspace, PreparedXcodebuildEnv, StartedLocalCas};
use super::upload::{
    build_local_xcodebuild_pack_ipa_options, resolve_archive_upload_metadata,
    upload_local_testflight_with_closed_train_retry, ClosedTrainRetry, LocalPackIpaInput,
    LocalTestflightUploadRequest,
};
use crate::job_io::{apply_clean_build_env, forward_lines_lossy};
use crate::local_pipeline::ios_signing::sign_built_ios_app_keychainless;
use crate::local_pipeline::ipa_export::pack_ipa_and_record_asc_writes;
use crate::local_pipeline::options::{
    sanitize_artifact_stem, validate_scheme_name, LocalXcodebuildL2CasResolution,
};
use crate::local_pipeline::report::{
    assemble_xcodebuild_report, collect_dsym_bundles, local_build_id, XcodebuildReportInput,
};
use crate::local_pipeline::support::{
    attach_framework_env_warnings, enforce_worker_testflight_gates, AsyncDsymJoinGuard,
    TempFileCleanupGuard,
};
use crate::local_pipeline::trace_store::{
    build_trace_report_from_xcodebuild, persist_build_trace_report_scoped, XcodebuildTraceCapture,
};
use crate::local_pipeline::warm_slots::{
    materialize_slot_products, sync_package_resolved_back, SlotPathRewriter,
};
use crate::local_pipeline::xcodebuild_progress::XcodebuildProgress;
use crate::product_reuse;
use crate::scheme_discovery::infer_headless_project_bundle_ids_and_team;
use crate::toolchain_select::inject_sdk_manifest_metadata;
use crate::worktree_cache;
#[cfg(target_os = "macos")]
use crate::zero_trust::run_and_audit_expanded_xcode_build_settings;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};
use xcloom_core::config::ApplePlatform;
use xcloom_core::diagnostics::{format_diagnostics_human, parse_xcode_diagnostics};
use xcloom_pack::{assemble_and_stamp_archive, AssembleArchiveOptions};

struct StagedArchiveGuard(Option<PathBuf>);

impl Drop for StagedArchiveGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = fs::remove_dir_all(p);
        }
    }
}

fn prepare_staged_archive_path(
    archive_path: &Path,
    eff_archive_out: Option<&Path>,
    use_xcode_archive: bool,
    overwrite: bool,
) -> Result<(PathBuf, StagedArchiveGuard)> {
    let mut staged_guard = StagedArchiveGuard(None);
    let build_archive_path = if let Some(explicit_arch) = eff_archive_out {
        xcloom_pack::prepare_archive_out_dir(explicit_arch, overwrite)?;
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
        let staged = parent.join(format!(
            ".xcloom-stage-{}-{seq}-{stem}.xcarchive",
            std::process::id()
        ));
        staged_guard.0 = Some(staged.clone());
        staged
    } else {
        if use_xcode_archive {
            if let Some(parent) = archive_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            if archive_path.exists() {
                let _ = fs::remove_dir_all(archive_path);
            }
        }
        archive_path.to_path_buf()
    };
    Ok((build_archive_path, staged_guard))
}

struct SubprocessRunResult {
    log_txt: String,
    xcodebuild_log: Value,
    diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
    compiled_steps: usize,
    xcodebuild_was_cold: bool,
    build_started_at: SystemTime,
    begin_build_ms: f64,
    xcodebuild_ms: f64,
    priors_fix_ms: f64,
    post_build_collect_ms: f64,
    after_build_detail: Value,
    slot_rewriter: Option<SlotPathRewriter>,
}

enum SubprocessOutcome {
    Failed(Value),
    Succeeded(Box<SubprocessRunResult>),
}

fn snapshot_writes(log: &std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> Vec<String> {
    log.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn run_xcodebuild_subprocess(
    env: &PreparedXcodebuildEnv,
    ws: &PreparedExecWorkspace,
    wt_cache: &mut worktree_cache::LocalCacheSession,
    cmd: &[String],
    t_arch: Instant,
) -> Result<SubprocessOutcome> {
    let intermediates_dir = ws.exec_dd.join("Build").join("Intermediates.noindex");
    let xcodebuild_was_cold = !intermediates_dir.exists()
        || fs::read_dir(&intermediates_dir)
            .map(|mut rd| rd.next().is_none())
            .unwrap_or(true);
    let t_begin_build = Instant::now();
    wt_cache.begin_build();
    let begin_build_ms = elapsed_ms(t_begin_build);
    if env.needs_archive_or_tf
        && env
            .auth_flags
            .iter()
            .any(|f| f == "-allowProvisioningUpdates")
        && let Ok(mut g) = env.asc_write_log.lock()
    {
        g.push("xcodebuild:allowProvisioningUpdates".to_string());
    }
    let t_xcodebuild = Instant::now();
    let build_started_at = SystemTime::now();
    let mut xc_cmd = Command::new(&cmd[0]);
    xc_cmd
        .args(&cmd[1..])
        .current_dir(&ws.exec_repo)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_clean_build_env(&mut xc_cmd, &env.build_env);
    if ws.warm_slot_lease.is_some() {
        xc_cmd
            .env("PWD", &ws.exec_repo)
            .env_remove("OLDPWD")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_INDEX_FILE");
    }
    let xc_limits = match env.opts.cancel.clone() {
        Some(cancel) => xcloom_core::process_guard::WaitLimits {
            cancel: Some(cancel),
            own_process_group: true,
            ..Default::default()
        },
        None => xcloom_core::process_guard::WaitLimits::default(),
    };
    if env.opts.cancel.is_some() {
        xc_cmd.stdin(Stdio::null());
    }
    let mut xc_child =
        xcloom_core::process_guard::spawn_limited(&mut xc_cmd, &xc_limits, "xcodebuild")?;

    let slot_rewriter = ws.warm_slot_lease.as_ref().map(|_| {
        SlotPathRewriter::new(&ws.exec_repo, &env.repo_real)
            .with_derived_data_products(&ws.exec_dd, &env.dd_dir)
    });

    let xc_out = xc_child.stdout.take().unwrap();
    let xc_err = xc_child.stderr.take().unwrap();
    let (ltx, lrx) = std::sync::mpsc::channel::<String>();
    let ltx2 = ltx.clone();
    std::thread::spawn(move || forward_lines_lossy(xc_out, &ltx));
    std::thread::spawn(move || forward_lines_lossy(xc_err, &ltx2));

    let mut log_lines = Vec::new();
    let mut compiled_steps = 0usize;
    let mut progress = XcodebuildProgress::new(env.opts.direct_progress.clone());
    let mut handle_line = |raw_line: String| {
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
            && !env.opts.quiet
        {
            eprintln!("{text}");
        }
        log_lines.push(line);
    };
    let status = if let Some(cancel) = env.opts.cancel.as_ref() {
        loop {
            match lrx.recv_timeout(Duration::from_millis(25)) {
                Ok(raw_line) => handle_line(raw_line),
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
            handle_line(raw_line);
        }
        xc_child.wait()?
    };

    let xcodebuild_ms = elapsed_ms(t_xcodebuild);
    let t_post_collect = Instant::now();
    let log_txt = log_lines.join("\n");
    let xcodebuild_log =
        wt_cache.after_build(&env.work_dir, &log_txt, &env.build_env, status.success());
    let after_build_detail = wt_cache.after_build_timings_ms();
    let priors_fix_ms = after_build_detail["priors_fix_ms"].as_f64().unwrap_or(0.0);
    let diagnostics = parse_xcode_diagnostics(&log_txt, Some(&env.repo_real), 50);
    let post_build_collect_ms = elapsed_ms(t_post_collect);
    if !status.success() {
        let human = format_diagnostics_human(&diagnostics, 10);
        let err_msg = if !human.is_empty() {
            if !env.opts.quiet {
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
            "build_id": local_build_id("local_", &env.build_num),
            "status": "failed",
            "mode": env.opts.mode,
            "scheme": env.scheme,
            "platform": env.platform.as_str(),
            "dsym_paths": [],
            "total_seconds": env.t_start.elapsed().as_secs_f64(),
            "error": err_msg,
            "asc_write_calls": snapshot_writes(&env.asc_write_log),
            "diagnostics": diagnostics,
            "warnings": env.framework_env_warnings,
            "xcodebuild_log": xcodebuild_log,
            "warm_slot": ws.warm_slot_report,
        });
        if !human.is_empty() && !env.opts.quiet {
            out["diagnostics_printed"] = json!(true);
        }
        if env.opts.mode != "build" {
            out["archive_seconds"] = json!(t_arch.elapsed().as_secs_f64());
        }
        attach_framework_env_warnings(&mut out, &env.framework_env_warnings);
        return Ok(SubprocessOutcome::Failed(out));
    }

    Ok(SubprocessOutcome::Succeeded(Box::new(
        SubprocessRunResult {
            log_txt,
            xcodebuild_log: json!(xcodebuild_log),
            diagnostics,
            compiled_steps,
            xcodebuild_was_cold,
            build_started_at,
            begin_build_ms,
            xcodebuild_ms,
            priors_fix_ms,
            post_build_collect_ms,
            after_build_detail,
            slot_rewriter,
        },
    )))
}

fn materialize_built_app_and_sign(
    env: &mut PreparedXcodebuildEnv,
    ws: &PreparedExecWorkspace,
    products_subpath: &str,
    products_dir: &Path,
    build_started_at: SystemTime,
) -> Result<Option<String>> {
    let built_app_path = if ws.warm_slot_lease.is_some() {
        if let Err(err) =
            sync_package_resolved_back(&ws.exec_repo, &env.repo_real, &env.container_args)
        {
            let warn =
                format!("failed to sync updated Package.resolved back from warm slot: {err:#}");
            if !env.opts.quiet {
                eprintln!("xcloom (local): warning: {warn}");
            }
            env.framework_env_warnings.push(warn);
        }
        materialize_slot_products(
            &ws.exec_dd,
            &env.dd_dir,
            products_subpath,
            &env.scheme,
            build_started_at,
        )?
        .map(|p| p.to_string_lossy().into_owned())
    } else {
        fs::read_dir(products_dir)
            .ok()
            .and_then(|it| {
                it.flatten()
                    .map(|e| e.path())
                    .find(|p| p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("app"))
            })
            .map(|p| p.to_string_lossy().into_owned())
    };

    if env.use_keychainless_ios_build_signing
        && let Some(ref built_app) = built_app_path
    {
        sign_built_ios_app_keychainless(
            Path::new(built_app),
            &env.opts,
            &env.effective_signing_team,
            env.prov_cache_for_build.as_deref(),
            &env.proj_signing_info.entitlements_by_bundle_id,
            Some(&ws.exec_dd),
            &env.cfg_name,
        )
        .with_context(|| format!("signing iOS device build {built_app} without Keychain"))?;
    }
    Ok(built_app_path)
}

#[derive(Default)]
struct ExportUploadResult {
    export_sec: Option<f64>,
    upload_sec: Option<f64>,
    ipa_bytes: Option<u64>,
    kept_ipa_path: Option<PathBuf>,
    post_upload: Option<xcloom_asc::PostUploadSummary>,
    auto_bumped_short_version: Option<String>,
}

async fn run_post_build_export_and_upload(
    env: &PreparedXcodebuildEnv,
    archive_path: &Path,
    safe_scheme_stem: &str,
    async_dsym_guard: &mut AsyncDsymJoinGuard,
) -> Result<ExportUploadResult> {
    if env.opts.mode != "archive" && env.opts.mode != "testflight" {
        return Ok(ExportUploadResult::default());
    }
    let temp_ipa_created = env.opts.out_ipa.is_none();
    let ipa_dest = env
        .opts
        .out_ipa
        .clone()
        .unwrap_or_else(|| env.work_dir.join(format!("{safe_scheme_stem}.ipa")));
    let mut temp_ipa_guard = TempFileCleanupGuard::new(ipa_dest.clone(), temp_ipa_created);

    let pack_opts = build_local_xcodebuild_pack_ipa_options(LocalPackIpaInput {
        archive_path: archive_path.to_path_buf(),
        output_ipa: ipa_dest.clone(),
        team_id: env.team_id.clone(),
        export_method: env.export_method,
        export_internal: env.export_internal,
        export_symbols: env.export_symbols,
        asc_auth_flags: env.auth_flags.clone(),
        vcfg: env.vcfg.as_ref(),
        opts: &env.opts,
    });
    let packed = match pack_ipa_and_record_asc_writes(&pack_opts, &env.asc_write_log) {
        Ok(p) => p,
        Err(e) => {
            if !env.opts.adhoc_inspect
                && env.opts.p12_path.is_none()
                && env.opts.cert_path.is_none()
            {
                let (_, proj_team) = infer_headless_project_bundle_ids_and_team(
                    &env.repo_real,
                    &env.scheme,
                    "Release",
                    env.platform,
                );
                let hint_team = if !env.team_id.trim().is_empty() {
                    env.team_id.trim().to_string()
                } else {
                    proj_team.unwrap_or_default()
                };
                let is_dist = env.opts.mode == "archive" || env.opts.mode == "testflight";
                let ch = if is_dist {
                    Some(xcloom_asc::IdentityChannel::Distribution)
                } else {
                    Some(xcloom_asc::IdentityChannel::Development)
                };
                let hint_target = xcloom_asc::KeychainHintTarget {
                    platform: Some(env.platform),
                    simulator_alternative: !is_dist && env.platform == ApplePlatform::Ios,
                };
                if let Some(kc_err) = xcloom_asc::check_unimported_keychain_identity_error_for(
                    (!hint_team.is_empty()).then_some(hint_team.as_str()),
                    ch,
                    env.prov_cache_for_build.as_deref(),
                    None,
                    &hint_target,
                ) {
                    return Err(xcloom_asc::attach_asc_write_calls(
                        kc_err.into(),
                        snapshot_writes(&env.asc_write_log),
                    ));
                }
            }
            return Err(e);
        }
    };

    let mut out = ExportUploadResult {
        export_sec: Some(packed.elapsed_ms as f64 / 1000.0),
        ipa_bytes: Some(packed.ipa_bytes),
        kept_ipa_path: (env.opts.mode == "archive" || env.opts.out_ipa.is_some())
            .then(|| ipa_dest.clone()),
        ..Default::default()
    };
    if !env.opts.quiet {
        println!(
            "xcloom (local): packaged {} ({:.2} MB) in {:.2}s ({:?})",
            ipa_dest.display(),
            packed.ipa_bytes as f64 / 1e6,
            packed.elapsed_ms as f64 / 1000.0,
            packed.method
        );
    }

    if let Some(Err(e)) = async_dsym_guard.join_now() {
        if env.opts.mode == "testflight" {
            return Err(e.context("background dsymutil failed before TestFlight gate"));
        }
        if !env.opts.quiet {
            eprintln!("xcloom: warning: async dsymutil reported: {e}");
        }
    }

    if env.opts.mode == "testflight" {
        enforce_worker_testflight_gates(
            &ipa_dest,
            Some(archive_path),
            env.opts.skip_preflight,
            env.opts.preflight_hook,
        )?;
    }

    if env.opts.mode == "testflight" && !env.opts.dry_run {
        let creds = env.asc_creds.as_ref().context(
            "local testflight upload requires App Store Connect API credentials (~/.appstoreconnect or ASC_* env)",
        )?;
        let meta = resolve_archive_upload_metadata(
            archive_path,
            Some(&env.build_num),
            env.vcfg.as_ref().map(|c| c.export.app_id.as_str()),
        )?;
        let outcome =
            upload_local_testflight_with_closed_train_retry(LocalTestflightUploadRequest {
                creds,
                asc_base_url: None,
                asc_write_log: &env.asc_write_log,
                ipa_dest: &ipa_dest,
                ipa_filename: &format!("{}.ipa", env.scheme),
                asc_platform: env.platform.asc_platform(),
                asc_app_target: meta.asc_app_target,
                short_version: meta.short_version,
                build_num: meta.build_num,
                ipa_bytes: packed.packed.ipa_bytes,
                export_sec: packed.packed.elapsed_ms as f64 / 1000.0,
                md5_hex: Some(packed.packed.md5_hex.clone()),
                sha256_hex: Some(packed.packed.sha256_hex.clone()),
                retry: ClosedTrainRetry::RepackArchive {
                    archive_path,
                    pack_opts: &pack_opts,
                },
                opts: &env.opts,
            })
            .await?;
        out.post_upload = outcome.post_upload;
        out.upload_sec = Some(outcome.upload_sec);
        out.ipa_bytes = Some(outcome.ipa_bytes);
        out.export_sec = Some(outcome.export_sec);
        out.auto_bumped_short_version = outcome.auto_bumped_short_version;
    }
    if env.opts.mode == "archive" {
        temp_ipa_guard.disarm();
    }
    Ok(out)
}

pub(super) async fn execute_local_xcodebuild_run(
    env: &mut PreparedXcodebuildEnv,
    ws: &PreparedExecWorkspace,
    cas: &StartedLocalCas,
    wt_cache: &mut worktree_cache::LocalCacheSession,
    product_reuse_check_ms: f64,
) -> Result<Value> {
    if !env.opts.quiet {
        println!(
            "xcloom (local): building {} ({}) with embedded CAS...",
            env.scheme, env.cfg_name
        );
    }
    let t_arch = Instant::now();
    let t_cache_prep = Instant::now();
    let cache_flags = wt_cache.prepare(
        &env.container_args,
        &cas.cas_env,
        env.xc_major,
        &env.build_env,
        env.vcfg.as_ref(),
        &ws.eff_extra_xcode_args,
    );
    let cache_prepare_ms = elapsed_ms(t_cache_prep);
    if !env.scheme.trim().is_empty() {
        validate_scheme_name(&env.scheme)?;
    }
    let safe_scheme_stem = sanitize_artifact_stem(&env.scheme);
    let archive_path = ws
        .eff_archive_out
        .clone()
        .unwrap_or_else(|| env.work_dir.join(format!("{safe_scheme_stem}.xcarchive")));
    let (build_archive_path, mut staged_guard) = prepare_staged_archive_path(
        &archive_path,
        ws.eff_archive_out.as_deref(),
        env.use_xcode_archive,
        env.opts.overwrite,
    )?;

    let effective_locked_packages = env.opts.locked_packages
        || ((env.opts.mode == "archive" || env.opts.mode == "testflight")
            && worktree_cache::package_resolved_path(&ws.exec_repo, &env.container_args).is_some());
    let mut cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &env.container_args,
        scheme: &env.scheme,
        cfg_name: &env.cfg_name,
        platform: env.platform,
        dd_dir: &ws.exec_dd,
        archive_path: env
            .use_xcode_archive
            .then_some(build_archive_path.as_path()),
        mode: &env.opts.mode,
        use_xcode_archive: env.use_xcode_archive,
        export_symbols: env.export_symbols,
        team_id: &env.team_id,
        build_num: &env.build_num,
        vcfg: env.vcfg.as_ref(),
        comp_mode_override: env.comp_mode_env.as_deref(),
        local_resolved_min: env.local_resolved_min.as_deref(),
        cache_flags: &cache_flags,
        extra_xcode_args: &ws.eff_extra_xcode_args,
        auth_flags: &env.auth_flags,
        allow_untrusted_plugins: !env.opts.security().lock_hooks_and_plugins,
        locked_packages: effective_locked_packages,
        allow_device_keychain_signing: env.allow_device_keychain_signing,
    });
    #[cfg(target_os = "macos")]
    if env.opts.security().lock_hooks_and_plugins {
        let show_cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
            container_args: &env.container_args,
            scheme: &env.scheme,
            cfg_name: &env.cfg_name,
            platform: env.platform,
            dd_dir: &ws.exec_dd,
            archive_path: env.use_xcode_archive.then_some(archive_path.as_path()),
            mode: &env.opts.mode,
            use_xcode_archive: env.use_xcode_archive,
            export_symbols: env.export_symbols,
            team_id: &env.team_id,
            build_num: &env.build_num,
            vcfg: env.vcfg.as_ref(),
            comp_mode_override: env.comp_mode_env.as_deref(),
            local_resolved_min: env.local_resolved_min.as_deref(),
            cache_flags: &[],
            extra_xcode_args: &ws.eff_extra_xcode_args,
            auth_flags: &[],
            allow_untrusted_plugins: false,
            locked_packages: effective_locked_packages,
            allow_device_keychain_signing: false,
        });
        run_and_audit_expanded_xcode_build_settings(
            &ws.exec_repo,
            &show_cmd[2..],
            env.platform,
            &env.build_env,
            "in local `--untrusted-pr` build",
        )?;
    }
    if let Some(ref custom_xc) = env.opts.xcodebuild_bin_override {
        cmd[0] = custom_xc.to_string_lossy().into_owned();
    }

    if ws.warm_slot_lease.is_none() {
        env.reuse.before_real_build();
        if env.reuse.is_background_rebuild() {
            let mut waited = 0u32;
            while xcloom_core::host_load::load_average_1m().unwrap_or(0.0) >= 60.0 && waited < 120 {
                tokio::time::sleep(Duration::from_secs(5)).await;
                waited += 1;
            }
        }
    }

    let run = match run_xcodebuild_subprocess(env, ws, wt_cache, &cmd, t_arch)? {
        SubprocessOutcome::Failed(out) => return Ok(out),
        SubprocessOutcome::Succeeded(run) => *run,
    };

    let products_subpath = env.platform.products_dir_name(&env.cfg_name);
    let products_dir = env
        .dd_dir
        .join("Build")
        .join("Products")
        .join(&products_subpath);
    let built_app_path = materialize_built_app_and_sign(
        env,
        ws,
        &products_subpath,
        &products_dir,
        run.build_started_at,
    )?;

    if ws.warm_slot_lease.is_none() {
        let reuse_xcode_build = wt_cache.xcode_build().to_string();
        let reuse_developer_dir = wt_cache.developer_dir().to_string();
        let reuse_identity = product_reuse::BuildIdentity {
            command: &cmd,
            build_env: &env.build_env,
            worktree: &env.repo_real,
            derived_data: &env.dd_dir,
            cache_base: &env.cache_base,
            socket_dir: cas.sock_path.parent().unwrap_or(&cas.sock_path),
            xcode_build: &reuse_xcode_build,
        };
        env.reuse.after_real_build(
            &reuse_identity,
            &serde_json::to_value(&run.diagnostics).unwrap_or_else(|_| json!([])),
            &reuse_developer_dir,
            wt_cache.has_resolved_packages(),
        );
    }

    let mut async_dsym_guard = AsyncDsymJoinGuard::new(None, None);
    if env.needs_archive_or_tf && env.use_xcode_archive {
        xcloom_pack::write_xcloom_archive_sentinel(&build_archive_path)?;
    }
    if env.needs_archive_or_tf && !env.use_xcode_archive {
        let sdk_dt_defaults = env
            .local_sdk_manifest
            .as_ref()
            .and_then(|mf| {
                inject_sdk_manifest_metadata(
                    mf,
                    env.local_min_req.as_deref(),
                    None,
                    Some(&env.work_dir),
                )
                .ok()
            })
            .unwrap_or_default();
        let asm = assemble_and_stamp_archive(&AssembleArchiveOptions {
            archive_path: build_archive_path.clone(),
            build_number: env.build_num.clone(),
            commit_sha: env.git_sha.clone(),
            commit_plist_key: env
                .vcfg
                .as_ref()
                .map(|c| c.commit_plist_key.trim())
                .filter(|s| !s.is_empty())
                .map(String::from),
            resign_identity: env.resign_id.clone(),
            assemble_from_derived_data: Some(ws.exec_dd.clone()),
            configuration: env.cfg_name.clone(),
            scheme: env.scheme.clone(),
            platform: env.platform,
            allow_async_dsym: !env.export_symbols,
            skip_resign: false,
            extra_app_info_plist_defaults: sdk_dt_defaults,
        })?;
        async_dsym_guard.set(asm.async_dsym_handle, &build_archive_path);
    }
    if env.needs_archive_or_tf && ws.eff_archive_out.is_some() {
        if let Some(Err(e)) = async_dsym_guard.join_now() {
            if env.opts.mode == "testflight" {
                return Err(e.context("background dsymutil failed before committing archive"));
            }
            if !env.opts.quiet {
                eprintln!("xcloom: warning: async dsymutil reported: {e}");
            }
        }
        xcloom_pack::commit_staged_archive_to_target(
            &build_archive_path,
            &archive_path,
            env.opts.overwrite,
        )?;
        staged_guard.0 = None;
    }
    let archive_sec = t_arch.elapsed().as_secs_f64();

    let exported = run_post_build_export_and_upload(
        env,
        &archive_path,
        &safe_scheme_stem,
        &mut async_dsym_guard,
    )
    .await?;

    Ok(assemble_final_build_report(FinalBuildReportInput {
        env,
        ws,
        cas,
        wt_cache,
        run,
        exported,
        products_dir: &products_dir,
        built_app_path,
        archive_path,
        archive_sec,
        cache_prepare_ms,
        product_reuse_check_ms,
    }))
}

struct FinalBuildReportInput<'a> {
    env: &'a PreparedXcodebuildEnv,
    ws: &'a PreparedExecWorkspace,
    cas: &'a StartedLocalCas,
    wt_cache: &'a worktree_cache::LocalCacheSession,
    run: SubprocessRunResult,
    exported: ExportUploadResult,
    products_dir: &'a Path,
    built_app_path: Option<String>,
    archive_path: PathBuf,
    archive_sec: f64,
    cache_prepare_ms: f64,
    product_reuse_check_ms: f64,
}

fn assemble_final_build_report(inp: FinalBuildReportInput<'_>) -> Value {
    let FinalBuildReportInput {
        env,
        ws,
        cas,
        wt_cache,
        run,
        exported,
        products_dir,
        built_app_path,
        archive_path,
        archive_sec,
        cache_prepare_ms,
        product_reuse_check_ms,
    } = inp;
    let snap = cas.cas_metrics.snapshot();
    let stdout_hits = run
        .log_txt
        .lines()
        .filter(|l| l.starts_with("Cache hit"))
        .count() as u64;
    let stdout_misses = run
        .log_txt
        .lines()
        .filter(|l| l.starts_with("Cache miss"))
        .count() as u64;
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
    let total_sec = env.t_start.elapsed().as_secs_f64();
    let trace_report = build_trace_report_from_xcodebuild(&XcodebuildTraceCapture {
        repo_dir: &env.repo_real,
        scheme: &env.scheme,
        dd_dir: &ws.exec_dd,
        log_txt: &run.log_txt,
        total_wall_ms: total_sec * 1000.0,
        xcode_resolve_ms: env.xcode_resolve_ms,
        cas_server_ready_ms: cas.cas_server_ready_ms,
        cache_prepare_ms,
        xcodebuild_ms: run.xcodebuild_ms,
        post_build_collect_ms: run.post_build_collect_ms,
        export_ms: exported.export_sec.map(|s| s * 1000.0),
        upload_ms: exported.upload_sec.map(|s| s * 1000.0),
        slot_rewriter: run.slot_rewriter.as_ref(),
    });
    if let Err(err) = persist_build_trace_report_scoped(
        &env.cache_base,
        env.opts.security().untrusted_source(),
        Some(&env.repo_id),
        &trace_report,
    ) && !env.opts.quiet
    {
        eprintln!("xcloom (local): warning: persisting xcodebuild build trace failed: {err:#}");
    }
    let rate: Option<f64> = if hits + misses > 0 {
        Some(hits as f64 / (hits + misses) as f64)
    } else {
        None
    };
    let dsym_paths = if env.needs_archive_or_tf {
        let archived_dsyms = collect_dsym_bundles(&archive_path.join("dSYMs"));
        if archived_dsyms.is_empty() {
            collect_dsym_bundles(products_dir)
        } else {
            archived_dsyms
        }
    } else {
        collect_dsym_bundles(products_dir)
    };
    let mut rep = assemble_xcodebuild_report(XcodebuildReportInput {
        build_num: &env.build_num,
        mode: &env.opts.mode,
        scheme: &env.scheme,
        configuration: &env.cfg_name,
        platform_str: env.platform.as_str(),
        built_app_path,
        dsym_paths,
        archive_path,
        kept_ipa_path: exported.kept_ipa_path,
        archive_sec,
        export_sec: exported.export_sec,
        upload_sec: exported.upload_sec,
        total_sec,
        hits,
        misses,
        rate,
        ipa_bytes: exported.ipa_bytes,
        asc_write_calls: snapshot_writes(&env.asc_write_log),
        diagnostics: run.diagnostics,
        post_upload: exported.post_upload,
        xcodebuild_log: run.xcodebuild_log,
        cache_setup: wt_cache.setup_json(),
        cache_report: wt_cache.report_json(),
        product_reuse: env.reuse.json(),
        phase_timings_ms: json!({
            "pipeline_init_ms": env.pipeline_init_ms,
            "xcode_resolve_ms": env.xcode_resolve_ms,
            "warm_slot_sync_ms": ws.warm_slot_report.sync_ms.unwrap_or(0.0),
            "cas_server_ready_ms": cas.cas_server_ready_ms,
            "env_and_discover_ms": env.env_and_discover_ms,
            "git_and_sdk_probe_ms": env.git_and_sdk_probe_ms,
            "cache_prepare_ms": cache_prepare_ms,
            "product_reuse_check_ms": product_reuse_check_ms,
            "begin_build_ms": run.begin_build_ms,
            "xcodebuild_ms": run.xcodebuild_ms,
            "priors_fix_ms": run.priors_fix_ms,
            "post_build_collect_ms": run.post_build_collect_ms,
            "after_build_detail": run.after_build_detail,
        }),
        framework_env_warnings: &env.framework_env_warnings,
        auto_bumped_short_version: exported.auto_bumped_short_version,
        warm_slot: Some(&ws.warm_slot_report),
    });
    if let Some(obj) = rep.as_object_mut() {
        obj.insert(
            "build_kind".to_string(),
            json!(classify_xcodebuild_build_kind(
                run.xcodebuild_was_cold,
                run.compiled_steps
            )),
        );
        if let Some(url) = cas.l2_cas.active_url() {
            obj.insert("remote_cas".to_string(), json!(url));
            obj.insert(
                "remote_cas_read_only".to_string(),
                json!(matches!(
                    cas.l2_cas,
                    LocalXcodebuildL2CasResolution::S3Active {
                        read_only: true,
                        ..
                    }
                )),
            );
        }
        if let Some(note) = cas.l2_cas.note() {
            obj.insert("remote_cas_note".to_string(), json!(note));
        }
        obj.insert(
            "variant_id".to_string(),
            json!(env.build_variant.id().as_str()),
        );
        if let Some(ref ov) = ws.exec_source_tags_overlay
            && (ov.swift_files_transformed > 0 || ov.tagged_sites > 0)
        {
            obj.insert(
                "transformed_swift_files".to_string(),
                json!(ov.swift_files_transformed),
            );
            obj.insert("source_tagged_sites".to_string(), json!(ov.tagged_sites));
        }
    }
    rep
}
