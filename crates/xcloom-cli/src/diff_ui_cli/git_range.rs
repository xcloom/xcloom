//! Git-range worktree checkout, simulator capture waves, Cloud audit upload, and GitHub PR
//! comment finalization for `xcloom diff-ui`.

use super::compare::{
    compare_artifact_directories, validate_pixel_budget_flags, CompareDirsRequest,
};
use super::fs_safety::{create_diff_ui_scratch_tempdir, sanitize_filename_token};
use super::types::{DiffUiCommandOutput, DiffUiOptions};
use crate::matrix_cli::{
    build_parallel_matrix_plan, parse_matrix_states, persist_standalone_matrix_output,
    resolve_app_bundle_id, resolve_effective_sim_slim, run_matrix_capture_on_sim,
    validate_parallel_workers, MatrixCaptureSettings, ParallelCancelContext,
};
use crate::output::CliError;
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use xcloom_canvas::diff_ui::{
    parse_diff_ui_range, BinarySizeSnapshot, DiffUiReport, DiffUiVerdict, DiffUiWorktreePair,
};
use xcloom_canvas::diff_ui_pr::{
    format_pr_comment_marker, render_pr_comment_body, upsert_github_pr_comment, validate_gh_repo,
    PrCommentRenderOptions, PrCommentUpsertAction, PrCommentUpsertOptions, PrCommentUpsertReport,
};
use xcloom_core::config::home_dir;
use xcloom_core::process_guard::CancelOnDrop;
use xcloom_sim::{
    ensure_matrix_probe_dylib_in_dir, execute_parallel_matrix_shards_with_cancel, AppSlimPlan,
    MatrixCellSpec, MatrixRawCellCapture, MatrixShardRunner, MatrixStateShard, ParallelMatrixPlan,
    ParallelMatrixTelemetry, SettleMode, SimLeaseGuard, SimLeaseTarget,
};
use xcloom_worker::{run_local_pipeline, LocalBuildEngine, LocalBuildOptions};
use xcloom_xray::analyze_target_with_linkmap;

struct WorktreeRetention {
    worktrees: DiffUiWorktreePair,
    _scratch_root: tempfile::TempDir,
}

struct DiffUiShardRunner {
    handle: tokio::runtime::Handle,
    app_path: PathBuf,
    bundle_id: String,
    probe_dylib_path: PathBuf,
    cells_by_id: BTreeMap<String, MatrixCellSpec>,
    slim_plan: Option<AppSlimPlan>,
    sim_target: SimLeaseTarget,
    seed: Option<String>,
    open_url: Option<String>,
    taps: Vec<String>,
    wait_for: Option<String>,
    capture_settings: MatrixCaptureSettings,
}

impl MatrixShardRunner for DiffUiShardRunner {
    type Output = MatrixRawCellCapture;

    fn run_shard(
        &self,
        shard: &MatrixStateShard,
        cancel: &AtomicBool,
    ) -> Result<Vec<Self::Output>> {
        if cancel.load(Ordering::Acquire) {
            bail!(
                "diff-ui shard {} canceled before simulator lease",
                shard.shard_index
            );
        }
        let shard_cells: Vec<MatrixCellSpec> = shard
            .states
            .iter()
            .map(|id| {
                self.cells_by_id
                    .get(id)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("unknown diff-ui matrix cell id '{id}'"))
            })
            .collect::<Result<Vec<_>>>()?;

        let sim_guard = SimLeaseGuard::acquire_for_target(&self.sim_target, self.slim_plan.clone())
            .with_context(|| {
                format!(
                    "acquiring simulator for diff-ui shard {}",
                    shard.shard_index
                )
            })?;
        if cancel.load(Ordering::Acquire) {
            let _ = sim_guard.release();
            bail!(
                "diff-ui shard {} canceled after simulator lease",
                shard.shard_index
            );
        }
        let udid = sim_guard.udid().to_string();
        let res = self.handle.block_on(run_matrix_capture_on_sim(
            &udid,
            &self.app_path,
            &self.bundle_id,
            &self.probe_dylib_path,
            self.seed.as_deref(),
            self.open_url.as_deref(),
            &self.taps,
            self.wait_for.as_deref(),
            &shard_cells,
            &self.capture_settings,
            cancel,
        ));
        let release_res = sim_guard.release();
        let raw_cells = res?.cells;
        release_res.with_context(|| {
            format!(
                "shutting down leased simulator after diff-ui shard {}",
                shard.shard_index
            )
        })?;
        Ok(raw_cells)
    }
}

struct RefCaptureEnv<'a> {
    probe_dylib_path: &'a Path,
    cells: &'a [MatrixCellSpec],
    slim_plan: Option<AppSlimPlan>,
    sim_target: SimLeaseTarget,
    effective_opts: &'a DiffUiOptions,
    cancel_ctx: &'a ParallelCancelContext,
}

struct RefCaptureTarget<'a> {
    label: &'a str,
    ref_name: &'a str,
    worktree_dir: &'a Path,
    app_path: &'a Path,
    artifact_out_dir: &'a Path,
}

async fn capture_ref_matrix_parallel(
    plan: &ParallelMatrixPlan,
    env: &RefCaptureEnv<'_>,
    target: &RefCaptureTarget<'_>,
    worktree_retention: Arc<WorktreeRetention>,
) -> Result<ParallelMatrixTelemetry> {
    let bundle_id = resolve_app_bundle_id(target.app_path, None)?;
    let cells_by_id: BTreeMap<String, MatrixCellSpec> = env
        .cells
        .iter()
        .map(|c| (c.id.clone(), c.clone()))
        .collect();
    let runner = DiffUiShardRunner {
        handle: tokio::runtime::Handle::current(),
        app_path: target.app_path.to_path_buf(),
        bundle_id,
        probe_dylib_path: env.probe_dylib_path.to_path_buf(),
        cells_by_id,
        slim_plan: env.slim_plan.clone(),
        sim_target: env.sim_target.clone(),
        seed: env.effective_opts.seed.clone(),
        open_url: env.effective_opts.open_url.clone(),
        taps: env.effective_opts.taps.clone(),
        wait_for: env.effective_opts.wait_for.clone(),
        capture_settings: env.effective_opts.capture_settings(),
    };
    let plan_clone = plan.clone();
    let cancel_flag = Arc::clone(&env.cancel_ctx.cancel);
    let worker_guard = env.cancel_ctx.track_worker();
    let outcome = tokio::task::spawn_blocking(move || {
        let _worker_guard = worker_guard;
        let _worktree_retention = worktree_retention;
        execute_parallel_matrix_shards_with_cancel(&plan_clone, &runner, cancel_flag)
    })
    .await
    .context("joining parallel diff-ui shard coordinator")??;
    let raw_cells: Vec<MatrixRawCellCapture> =
        outcome.items.into_iter().map(|it| it.output).collect();
    persist_ref_cells(target.worktree_dir, target.artifact_out_dir, raw_cells).await?;
    Ok(outcome.telemetry)
}

async fn persist_ref_cells(
    worktree_dir: &Path,
    artifact_out_dir: &Path,
    raw_cells: Vec<MatrixRawCellCapture>,
) -> Result<()> {
    let repo_copy = worktree_dir.to_path_buf();
    let out_copy = artifact_out_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        persist_standalone_matrix_output(
            &repo_copy,
            Some(&out_copy),
            &raw_cells,
            false,
            None,
            SettleMode::None,
            0,
        )
    })
    .await
    .context("joining matrix stitch worker")??;
    Ok(())
}

async fn capture_ref_matrix_on_leased_sim(
    udid: &str,
    env: &RefCaptureEnv<'_>,
    target: &RefCaptureTarget<'_>,
) -> Result<()> {
    let bundle_id = resolve_app_bundle_id(target.app_path, None)?;
    let capture_settings = env.effective_opts.capture_settings();
    let raw_cells = run_matrix_capture_on_sim(
        udid,
        target.app_path,
        &bundle_id,
        env.probe_dylib_path,
        env.effective_opts.seed.as_deref(),
        env.effective_opts.open_url.as_deref(),
        &env.effective_opts.taps,
        env.effective_opts.wait_for.as_deref(),
        env.cells,
        &capture_settings,
        &env.cancel_ctx.cancel,
    )
    .await?
    .cells;
    persist_ref_cells(target.worktree_dir, target.artifact_out_dir, raw_cells).await
}

async fn capture_ref_wave(
    plan: &ParallelMatrixPlan,
    env: &RefCaptureEnv<'_>,
    target: &RefCaptureTarget<'_>,
    retention: Arc<WorktreeRetention>,
) -> Result<Option<ParallelMatrixTelemetry>> {
    if plan.actual_workers > 1 {
        let tel = capture_ref_matrix_parallel(plan, env, target, retention)
            .await
            .with_context(|| {
                format!(
                    "capturing UI matrix in parallel for {} ref '{}'",
                    target.label, target.ref_name
                )
            })?;
        return Ok(Some(tel));
    }
    let sim_guard = SimLeaseGuard::acquire_for_target(&env.sim_target, env.slim_plan.clone())
        .with_context(|| {
            format!(
                "acquiring iOS Simulator for diff-ui {} capture",
                target.label
            )
        })?;
    let udid = sim_guard.udid().to_string();
    let cap_res = capture_ref_matrix_on_leased_sim(&udid, env, target).await;
    let rel_res = sim_guard.release();
    cap_res.with_context(|| {
        format!(
            "capturing UI matrix for {} ref '{}'",
            target.label, target.ref_name
        )
    })?;
    rel_res.with_context(|| {
        format!(
            "shutting down leased simulator after diff-ui {} capture",
            target.label
        )
    })?;
    Ok(None)
}

async fn capture_git_range_multi_device(
    env: &RefCaptureEnv<'_>,
    base_target: &RefCaptureTarget<'_>,
    head_target: &RefCaptureTarget<'_>,
) -> Result<()> {
    let opts = env.effective_opts;
    let capture_settings = opts.capture_settings();
    let mut base_all_cells: Vec<MatrixRawCellCapture> = Vec::new();
    let mut head_all_cells: Vec<MatrixRawCellCapture> = Vec::new();
    let base_bundle_id = resolve_app_bundle_id(base_target.app_path, None)?;
    let head_bundle_id = resolve_app_bundle_id(head_target.app_path, None)?;
    let per_dev_cells: Vec<MatrixCellSpec> = if opts.states.is_some() {
        env.cells.to_vec()
    } else {
        parse_matrix_states(Some("light"))?
    };
    for (d_idx, dev_query) in opts.devices.iter().enumerate() {
        let dev_target = SimLeaseTarget {
            udid: None,
            device_type: Some(dev_query.clone()),
            runtime: opts.runtime.clone(),
            min_os: opts.min_os.clone(),
            stock: opts.stock,
        };
        let sim_guard = SimLeaseGuard::acquire_for_target(&dev_target, env.slim_plan.clone())
            .with_context(|| {
                format!("acquiring simulator for diff-ui --devices entry '{dev_query}'")
            })?;
        let udid = sim_guard.udid().to_string();
        let dev_label = sim_guard.device_name().to_string();
        let dev_slug: String = dev_query
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        let base_cap = run_matrix_capture_on_sim(
            &udid,
            base_target.app_path,
            &base_bundle_id,
            env.probe_dylib_path,
            opts.seed.as_deref(),
            opts.open_url.as_deref(),
            &opts.taps,
            opts.wait_for.as_deref(),
            &per_dev_cells,
            &capture_settings,
            &env.cancel_ctx.cancel,
        )
        .await;
        let head_cap = match &base_cap {
            Ok(_) => Some(
                run_matrix_capture_on_sim(
                    &udid,
                    head_target.app_path,
                    &head_bundle_id,
                    env.probe_dylib_path,
                    opts.seed.as_deref(),
                    opts.open_url.as_deref(),
                    &opts.taps,
                    opts.wait_for.as_deref(),
                    &per_dev_cells,
                    &capture_settings,
                    &env.cancel_ctx.cancel,
                )
                .await,
            ),
            Err(_) => None,
        };
        let rel_res = sim_guard.release();
        let mut b_cells = base_cap?.cells;
        let mut h_cells = head_cap.unwrap()?.cells;
        rel_res.context("shutting down simulator after diff-ui device capture")?;
        for c in b_cells.iter_mut().chain(h_cells.iter_mut()) {
            c.id = format!("d{}_{}_{}", d_idx + 1, dev_slug, c.id);
            c.label = format!("{dev_label} · {}", c.label);
        }
        base_all_cells.extend(b_cells);
        head_all_cells.extend(h_cells);
    }
    persist_ref_cells(
        base_target.worktree_dir,
        base_target.artifact_out_dir,
        base_all_cells,
    )
    .await?;
    persist_ref_cells(
        head_target.worktree_dir,
        head_target.artifact_out_dir,
        head_all_cells,
    )
    .await
}

async fn build_worktree_sim_app(
    worktree_dir: &Path,
    derived_data_dir: PathBuf,
    work_dir: PathBuf,
    scheme: Option<&str>,
    quiet: bool,
) -> Result<PathBuf> {
    let build_res = run_local_pipeline(LocalBuildOptions {
        repo_dir: worktree_dir.to_path_buf(),
        mode: "build".to_string(),
        scheme: scheme.unwrap_or_default().to_string(),
        platform: "ios-simulator".to_string(),
        engine: LocalBuildEngine::Auto,
        derived_data_dir_override: Some(derived_data_dir),
        work_dir_override: Some(work_dir),
        quiet,
        ..Default::default()
    })
    .await?;
    if build_res["status"].as_str() != Some("succeeded") {
        bail!(
            "diff-ui build failed in {}: {}",
            worktree_dir.display(),
            build_res["error"]
                .as_str()
                .unwrap_or("unknown build failure")
        );
    }
    let app_path = PathBuf::from(build_res["app_path"].as_str().ok_or_else(|| {
        anyhow::anyhow!(
            "diff-ui build in {} succeeded without producing an `.app` bundle",
            worktree_dir.display()
        )
    })?);
    Ok(app_path)
}

fn collect_xray_size_snapshots(
    base_app: &Path,
    base_art_dir: &Path,
    head_app: &Path,
    head_art_dir: &Path,
) -> Result<Option<String>> {
    let mut size_errors = Vec::new();
    for (label, app, art_dir) in [
        ("base", base_app, base_art_dir),
        ("head", head_app, head_art_dir),
    ] {
        match analyze_target_with_linkmap(app, None) {
            Ok(rep) => {
                let snap = BinarySizeSnapshot::from_xray_report(&rep);
                fs::write(art_dir.join("xray.json"), serde_json::to_vec_pretty(&snap)?)?;
            }
            Err(err) => size_errors.push(format!("{label} xray failed: {err:#}")),
        }
    }
    Ok((!size_errors.is_empty()).then(|| size_errors.join("; ")))
}

/// Count actionable findings for a hosted `diff-ui` Cloud audit.
pub(crate) fn compute_diff_ui_audit_findings_count(report: &DiffUiReport) -> usize {
    let layout_new_issues: usize = report
        .states
        .iter()
        .map(|s| s.layout.as_ref().map_or(0, |l| l.new_issues.len()))
        .sum();
    let non_layout_fail_reasons = report
        .fail_reasons
        .iter()
        .filter(|reason| {
            !reason.contains("new critical layout regression(s)")
                && !reason.contains("new layout warning(s)")
        })
        .count();
    let mut total = layout_new_issues + non_layout_fail_reasons;
    if report.verdict == DiffUiVerdict::Fail && total == 0 {
        total = report.fail_reasons.len().max(1);
    }
    total
}

/// Whether `diff-ui` uploads to XCLoom Cloud without `--upload`.
pub(crate) fn should_auto_upload(
    comment_pr: Option<u64>,
    dry_run_comment: bool,
    composite_image_url: Option<&str>,
    has_credentials: bool,
) -> bool {
    comment_pr.is_some() && !dry_run_comment && composite_image_url.is_none() && has_credentials
}

async fn finalize_diff_ui_cloud_and_pr(
    mut out: DiffUiCommandOutput,
    repo_root: &Path,
    opts: &DiffUiOptions,
) -> Result<DiffUiCommandOutput> {
    let wants_pr = opts.comment_pr.is_some() || opts.dry_run_comment;
    let should_auto = should_auto_upload(
        opts.comment_pr,
        opts.dry_run_comment,
        opts.composite_image_url.as_deref(),
        xcloom_core::config::CloudCredentials::resolve_effective(None, None).is_some(),
    );

    let mut hosted_composite_url: Option<String> = None;
    let mut hosted_audit_url: Option<String> = None;

    if opts.upload || should_auto {
        let (repo_slug, branch, commit_sha) = crate::cloud_cli::detect_git_context(repo_root);
        let verdict = match out.verdict {
            DiffUiVerdict::Pass => "pass",
            DiffUiVerdict::Warn => "warn",
            DiffUiVerdict::Fail => "fail",
        };
        let findings_count = compute_diff_ui_audit_findings_count(&out.report);
        let report_json = fs::read_to_string(&out.report_json).unwrap_or_else(|_| {
            serde_json::to_string(&out.report).unwrap_or_else(|_| "{}".to_string())
        });
        let primary_state_id = out
            .report
            .states
            .iter()
            .find(|s| {
                s.visual.changed_percent > 0.0
                    || s.visual.size_mismatch
                    || s.layout.as_ref().is_some_and(|l| !l.new_issues.is_empty())
            })
            .or_else(|| out.report.states.first())
            .map(|s| s.state_id.as_str());
        let primary_base_png =
            primary_state_id.and_then(|id| out.state_base_pngs.get(id).map(PathBuf::as_path));
        let primary_head_png =
            primary_state_id.and_then(|id| out.state_head_pngs.get(id).map(PathBuf::as_path));
        let primary_diff_png =
            primary_state_id.and_then(|id| out.state_diff_pngs.get(id).map(PathBuf::as_path));
        let primary_tok = primary_state_id.map(sanitize_filename_token);
        let primary_base_name =
            primary_base_png.and_then(|_| primary_tok.as_deref().map(|t| format!("{t}_base.png")));
        let primary_head_name =
            primary_head_png.and_then(|_| primary_tok.as_deref().map(|t| format!("{t}_head.png")));
        let primary_diff_name =
            primary_diff_png.and_then(|_| primary_tok.as_deref().map(|t| format!("{t}_diff.png")));

        let mut extra_assets: Vec<(String, PathBuf)> = Vec::new();
        for (map, suffix, primary) in [
            (&out.state_base_pngs, "base", primary_base_name.as_deref()),
            (&out.state_head_pngs, "head", primary_head_name.as_deref()),
            (&out.state_diff_pngs, "diff", primary_diff_name.as_deref()),
        ] {
            for (state, p) in map {
                let name = format!("{}_{suffix}.png", sanitize_filename_token(state));
                if primary != Some(name.as_str()) {
                    extra_assets.push((name, p.clone()));
                }
            }
        }
        let upload_res =
            crate::cloud_cli::upload_cloud_audit(crate::cloud_cli::CloudAuditUploadRequest {
                kind: "diff-ui",
                repo: &repo_slug,
                pr_number: opts.comment_pr,
                build_id: opts.build_id.as_deref(),
                branch: &branch,
                commit_sha: &commit_sha,
                verdict,
                findings_count,
                report_json,
                composite_png: Some(&out.matrix_png),
                base_png: primary_base_png,
                base_png_name: primary_base_name,
                head_png: primary_head_png,
                head_png_name: primary_head_name,
                diff_png: primary_diff_png,
                diff_png_name: primary_diff_name,
                extra_assets,
            })
            .await;
        match upload_res {
            Ok(uploaded) => {
                hosted_composite_url = uploaded["composite_image_url"].as_str().map(str::to_string);
                hosted_audit_url = uploaded["url"].as_str().map(str::to_string);
                out.cloud_audit = Some(uploaded);
            }
            Err(err) if opts.upload => return Err(err),
            Err(err) => {
                if !opts.json {
                    eprintln!(
                        "xcloom diff-ui: warning: auto-upload to XCLoom Cloud failed (falling back to local image path): {err:#}"
                    );
                }
            }
        }
    }

    if wants_pr {
        let image_ref = opts
            .composite_image_url
            .clone()
            .or(hosted_composite_url)
            .unwrap_or_else(|| "diff-matrix.png".to_string());
        let effective_run_url = opts.run_url.clone().or(hosted_audit_url);
        let pr_body = render_pr_comment_body(
            &out.report,
            &PrCommentRenderOptions {
                scheme: opts.scheme.clone(),
                composite_image_url: Some(image_ref),
                state_image_urls: BTreeMap::new(),
                baseline_config_path: out
                    .baseline_config_path
                    .as_ref()
                    .map(|p| p.display().to_string()),
                repro_command: None,
                run_url: effective_run_url,
            },
        );
        out.pr_comment = if let Some(pr_number) = opts.comment_pr {
            Some(upsert_github_pr_comment(&PrCommentUpsertOptions {
                pr_number,
                gh_repo: opts.gh_repo.clone(),
                scheme: opts.scheme.clone(),
                body: pr_body,
                dry_run: opts.dry_run_comment,
                repo_dir: Some(repo_root.to_path_buf()),
            })?)
        } else {
            if let Some(ref slug) = opts.gh_repo {
                validate_gh_repo(slug)?;
            }
            Some(PrCommentUpsertReport {
                action: PrCommentUpsertAction::DryRun,
                dry_run: true,
                pr_number: 0,
                gh_repo: opts.gh_repo.clone(),
                marker: format_pr_comment_marker(opts.scheme.as_deref())?,
                comment_id: None,
                comment_url: None,
                planned_endpoint: "dry-run (pass --comment-pr <N> to target a GitHub PR)"
                    .to_string(),
                body: pr_body,
            })
        };
    }

    Ok(out)
}

async fn execute_git_range_diff_ui(
    opts: &DiffUiOptions,
    repo_real: &Path,
    out_dir: &Path,
    cancel_ctx: &ParallelCancelContext,
) -> Result<DiffUiCommandOutput> {
    let range_spec = opts
        .range
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliError::err(
                "missing_range",
                "pass a git ref range (e.g. `xcloom diff-ui main..HEAD`) or `--base-dir <dir> --head-dir <dir>`",
            )
        })?;
    let parsed_range = parse_diff_ui_range(range_spec)?;
    if !cfg!(target_os = "macos") {
        bail!(
            "xcloom diff-ui git-range mode requires macOS with CoreSimulator (use `--base-dir` and `--head-dir` to compare pre-captured artifacts on Linux)"
        );
    }

    let effective_opts = opts.with_repo_config_defaults(repo_real);
    let cells = parse_matrix_states(effective_opts.states.as_deref())?;
    let state_ids: Vec<String> = cells.iter().map(|c| c.id.clone()).collect();
    validate_parallel_workers(effective_opts.parallel)?;

    let scratch_root = create_diff_ui_scratch_tempdir()?;
    let worktrees =
        DiffUiWorktreePair::checkout_range(repo_real, &parsed_range, scratch_root.path())?;
    let run_dir = worktrees.run_dir().to_path_buf();
    let artifacts_tmp = tempfile::Builder::new()
        .prefix("artifacts-")
        .tempdir_in(scratch_root.path())
        .context("creating diff-ui capture staging")?;
    let base_art_dir = artifacts_tmp.path().join("base");
    let head_art_dir = artifacts_tmp.path().join("head");
    fs::create_dir_all(&base_art_dir)?;
    fs::create_dir_all(&head_art_dir)?;
    let retention = Arc::new(WorktreeRetention {
        worktrees,
        _scratch_root: scratch_root,
    });

    let base_app = build_worktree_sim_app(
        retention.worktrees.base_path(),
        run_dir.join("derived-data-base"),
        run_dir.join("local-work-base"),
        opts.scheme.as_deref(),
        opts.json,
    )
    .await
    .with_context(|| format!("building base ref '{}'", retention.worktrees.base_ref()))?;
    if cancel_ctx.is_cancelled() {
        bail!("xcloom diff-ui canceled after building base ref");
    }
    let head_app = build_worktree_sim_app(
        retention.worktrees.head_path(),
        run_dir.join("derived-data-head"),
        run_dir.join("local-work-head"),
        opts.scheme.as_deref(),
        opts.json,
    )
    .await
    .with_context(|| format!("building head ref '{}'", retention.worktrees.head_ref()))?;
    if cancel_ctx.is_cancelled() {
        bail!("xcloom diff-ui canceled after building head ref");
    }

    let size_unavailable =
        collect_xray_size_snapshots(&base_app, &base_art_dir, &head_app, &head_art_dir)?;

    let probe_cache_dir = home_dir().join(".cache").join("xcloom").join("sim-probes");
    let probe_dylib = ensure_matrix_probe_dylib_in_dir(&probe_cache_dir)
        .context("ensuring libxcloom_matrix_probe.dylib for diff-ui")?;

    let resolved_slim = xcloom_sim::resolve_slim_plan(xcloom_sim::SlimPlanInputs::for_app(
        &head_app,
        effective_opts.stock,
    ));
    for w in &resolved_slim.warnings {
        eprintln!("xcloom: {w}");
    }
    let slim_source = resolved_slim.source;
    let slim_plan = resolved_slim.plan;

    let sim_target = effective_opts.sim_target();
    let slim_enabled = !effective_opts.stock && resolve_effective_sim_slim()?;
    let base_plan = build_parallel_matrix_plan(
        effective_opts.parallel,
        state_ids.clone(),
        effective_opts.udid.as_deref(),
        slim_enabled,
    )?;

    let capture_env = RefCaptureEnv {
        probe_dylib_path: &probe_dylib.path,
        cells: &cells,
        slim_plan,
        sim_target,
        effective_opts: &effective_opts,
        cancel_ctx,
    };
    let base_target = RefCaptureTarget {
        label: "base",
        ref_name: retention.worktrees.base_ref(),
        worktree_dir: retention.worktrees.base_path(),
        app_path: &base_app,
        artifact_out_dir: &base_art_dir,
    };
    let head_target = RefCaptureTarget {
        label: "head",
        ref_name: retention.worktrees.head_ref(),
        worktree_dir: retention.worktrees.head_path(),
        app_path: &head_app,
        artifact_out_dir: &head_art_dir,
    };

    let (parallel_plan, parallel_telemetry) = if effective_opts.devices.len() >= 2 {
        capture_git_range_multi_device(&capture_env, &base_target, &head_target).await?;
        (base_plan, None)
    } else if effective_opts.parallel == 1 || effective_opts.udid.is_some() {
        let sim_guard = SimLeaseGuard::acquire_for_target(
            &capture_env.sim_target,
            capture_env.slim_plan.clone(),
        )
        .context("acquiring iOS Simulator for xcloom diff-ui")?;
        let udid = sim_guard.udid().to_string();
        for target in [&base_target, &head_target] {
            capture_ref_matrix_on_leased_sim(&udid, &capture_env, target)
                .await
                .with_context(|| {
                    format!(
                        "capturing UI matrix for {} ref '{}'",
                        target.label, target.ref_name
                    )
                })?;
        }
        sim_guard
            .release()
            .context("shutting down leased simulator after xcloom diff-ui")?;
        (base_plan, None)
    } else {
        let base_tel = capture_ref_wave(
            &base_plan,
            &capture_env,
            &base_target,
            Arc::clone(&retention),
        )
        .await?;
        if cancel_ctx.is_cancelled() {
            bail!("xcloom diff-ui canceled before head capture wave");
        }
        let head_slim_enabled = !effective_opts.stock && resolve_effective_sim_slim()?;
        let head_plan = build_parallel_matrix_plan(
            effective_opts.parallel,
            state_ids,
            effective_opts.udid.as_deref(),
            head_slim_enabled,
        )?;
        let head_tel = capture_ref_wave(
            &head_plan,
            &capture_env,
            &head_target,
            Arc::clone(&retention),
        )
        .await?;
        (head_plan, head_tel.or(base_tel))
    };

    let base_ref = retention.worktrees.base_ref().to_string();
    let head_ref = retention.worktrees.head_ref().to_string();
    let base_commit = Some(retention.worktrees.base_commit().to_string());
    let head_commit = Some(retention.worktrees.head_commit().to_string());
    let artifacts_out = compare_artifact_directories(CompareDirsRequest {
        repo_root: repo_real,
        base_dir: &base_art_dir,
        head_dir: &head_art_dir,
        base_ref,
        head_ref,
        base_commit,
        head_commit,
        scheme: opts.scheme.clone(),
        out_dir,
        out_md: opts.out_md.as_deref(),
        pixel_threshold: opts.pixel_threshold,
        max_changed_pct: opts.max_changed_pct,
        no_pixel_budget: opts.no_pixel_budget,
        baseline_config: opts.baseline_config.as_deref(),
        no_baseline_config: opts.no_baseline_config,
        parallel_plan: Some(parallel_plan),
        parallel_telemetry,
        comment_pr: None,
        gh_repo: opts.gh_repo.as_deref(),
        dry_run_comment: false,
        composite_image_url: opts.composite_image_url.as_deref(),
        run_url: opts.run_url.as_deref(),
        size_unavailable,
    });
    if let Ok(mut owned) = Arc::try_unwrap(retention) {
        owned.worktrees.cleanup()?;
    }
    let mut out = artifacts_out?;
    out.slim_source = Some(slim_source);
    finalize_diff_ui_cloud_and_pr(out, repo_real, opts).await
}

/// Core `xcloom diff-ui` executor shared by the CLI and MCP `xcloom_diff_ui`.
#[allow(dead_code)]
pub async fn execute_diff_ui(opts: &DiffUiOptions) -> Result<DiffUiCommandOutput> {
    execute_diff_ui_with_cancel(opts, ParallelCancelContext::new()).await
}

/// Cooperative-cancellation variant of [`execute_diff_ui`].
pub(crate) async fn execute_diff_ui_with_cancel(
    opts: &DiffUiOptions,
    cancel_ctx: ParallelCancelContext,
) -> Result<DiffUiCommandOutput> {
    validate_pixel_budget_flags(opts.no_pixel_budget, opts.max_changed_pct)?;
    let _cancel_on_drop = CancelOnDrop(Arc::clone(&cancel_ctx.cancel));
    let repo_real = fs::canonicalize(&opts.repo).unwrap_or_else(|_| opts.repo.clone());
    let out_dir = opts
        .out_dir
        .clone()
        .unwrap_or_else(|| repo_real.join(".xcloom").join("diff-ui"));

    match (&opts.base_dir, &opts.head_dir) {
        (Some(base_dir), Some(head_dir)) => {
            let (base_ref, head_ref) = match opts
                .range
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(spec) => {
                    let parsed = parse_diff_ui_range(spec)?;
                    (parsed.base_ref, parsed.head_ref)
                }
                None => (
                    base_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("base")
                        .to_string(),
                    head_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("head")
                        .to_string(),
                ),
            };
            let out = compare_artifact_directories(CompareDirsRequest {
                repo_root: &repo_real,
                base_dir,
                head_dir,
                base_ref,
                head_ref,
                base_commit: None,
                head_commit: None,
                scheme: opts.scheme.clone(),
                out_dir: &out_dir,
                out_md: opts.out_md.as_deref(),
                pixel_threshold: opts.pixel_threshold,
                max_changed_pct: opts.max_changed_pct,
                no_pixel_budget: opts.no_pixel_budget,
                baseline_config: opts.baseline_config.as_deref(),
                no_baseline_config: opts.no_baseline_config,
                parallel_plan: None,
                parallel_telemetry: None,
                comment_pr: None,
                gh_repo: opts.gh_repo.as_deref(),
                dry_run_comment: false,
                composite_image_url: opts.composite_image_url.as_deref(),
                run_url: opts.run_url.as_deref(),
                size_unavailable: None,
            })?;
            finalize_diff_ui_cloud_and_pr(out, &repo_real, opts).await
        }
        (Some(_), None) | (None, Some(_)) => Err(CliError::err(
            "invalid_arguments",
            "pass both `--base-dir <dir>` and `--head-dir <dir>` together, or pass a git `<range>` (e.g. `main..HEAD`)",
        )),
        (None, None) => execute_git_range_diff_ui(opts, &repo_real, &out_dir, &cancel_ctx).await,
    }
}
