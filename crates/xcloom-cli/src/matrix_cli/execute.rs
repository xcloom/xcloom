//! Standalone `xcloom matrix` execution pipeline: app resolution/building, multi-device sweeps,
//! parallel or single-shard main simulator sweeps, and compact SE sweeps.

use super::capture::{
    persist_standalone_matrix_output, run_matrix_capture_on_sim, ParallelSimMatrixRunner,
    SimMatrixCapture,
};
use super::matrix_sim;
use super::types::{
    build_parallel_matrix_plan, merge_partitioned_cells, parse_matrix_states,
    partition_matrix_cells, resolve_effective_sim_slim, slugify_device_query, state_token_to_cell,
    validate_matrix_devices, validate_matrix_states, validate_parallel_workers, IndexedMatrixCell,
    MatrixCaptureSettings, MatrixCommandReport, MatrixDeviceFacetReport, MatrixOptions,
    MatrixSimulatorInfo, ParallelCancelContext,
};
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use xcloom_core::config::home_dir;
use xcloom_core::process_guard::CancelOnDrop;
use xcloom_sim::{
    ensure_matrix_probe_dylib_in_dir, execute_parallel_matrix_shards_with_cancel,
    format_device_type_short_name, is_compact_device_type, resolve_app_bundle_id,
    runtime_device_type, CompactSimulatorInfo, MatrixCapturePolicy, MatrixCellSpec,
    MatrixRawCellCapture, ParallelMatrixPlan, ParallelMatrixTelemetry, SettleMode, SimLeaseGuard,
    SimLeaseTarget, SlimPlanSummary, COMPACT_DEVICE_CLASS,
};
use xcloom_worker::{run_local_pipeline, LocalBuildOptions};

struct PreparedMatrixRun {
    repo_real: PathBuf,
    app_path: PathBuf,
    bundle_id: String,
    engine: String,
    engine_fallback_reason: Option<String>,
    probe_dylib_path: PathBuf,
    slim_source: xcloom_sim::SlimPlanSource,
    slim_plan: Option<xcloom_sim::AppSlimPlan>,
    settings: MatrixCaptureSettings,
    settle_mode: SettleMode,
    taps: Vec<String>,
}

async fn resolve_or_build_matrix_app(
    opts: &MatrixOptions,
    repo_real: &Path,
) -> Result<(PathBuf, String, Option<String>)> {
    if let Some(ref explicit_app) = opts.app {
        if !explicit_app.is_dir() {
            bail!(
                "xcloom matrix: --app path does not exist or is not a .app directory: {}",
                explicit_app.display()
            );
        }
        let canon = fs::canonicalize(explicit_app).unwrap_or_else(|_| explicit_app.clone());
        return Ok((canon, "prebuilt".to_string(), None));
    }
    let vcfg = xcloom_core::config::XCLoomRepoConfig::load_optional(repo_real)
        .ok()
        .flatten();
    let container_path =
        crate::devux::run_helpers::discover_repo_container_path(repo_real, vcfg.as_ref());
    let scheme_hint = opts
        .scheme
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            vcfg.as_ref()
                .map(|c| c.scheme.trim())
                .filter(|s| !s.is_empty())
        });
    let confine_root = crate::devux::run_helpers::resolve_cli_confine_root(
        repo_real,
        container_path.as_deref(),
        vcfg.as_ref(),
        false,
    );
    let effective_configuration = crate::devux::run_helpers::resolve_cli_configuration(
        opts.configuration.as_deref().unwrap_or(""),
        vcfg.as_ref(),
        container_path.as_deref(),
        scheme_hint,
        "build",
        Some(&confine_root),
    );
    let build_res = run_local_pipeline(LocalBuildOptions {
        repo_dir: repo_real.to_path_buf(),
        mode: "build".to_string(),
        scheme: opts.scheme.clone().unwrap_or_default(),
        configuration: effective_configuration,
        platform: "ios-simulator".to_string(),
        engine: xcloom_worker::resolve_local_build_engine(opts.engine.as_deref())?,
        remote_cas_disabled: crate::build_flow::note_auto_remote_cas_without_login(
            xcloom_worker::resolve_direct_remote_cas(
                opts.remote_cas.as_deref(),
                opts.remote_cas_token.as_deref(),
                opts.remote_cas_read_only,
                false,
                repo_real,
                None,
            ),
            opts.json,
        ),
        remote_cas_url: opts.remote_cas.clone(),
        remote_cas_token: opts.remote_cas_token.clone(),
        remote_cas_read_only: opts.remote_cas_read_only,
        quiet: opts.json,
        ..Default::default()
    })
    .await?;
    if build_res["status"].as_str() != Some("succeeded") {
        bail!(
            "xcloom matrix: build failed: {}",
            build_res["error"]
                .as_str()
                .unwrap_or("unknown build failure")
        );
    }
    let built_app = PathBuf::from(build_res["app_path"].as_str().ok_or_else(|| {
        anyhow::anyhow!("xcloom matrix: build succeeded without producing an `.app` bundle")
    })?);
    let eng = build_res["engine"].as_str().unwrap_or("auto").to_string();
    let fallback = build_res["engine_fallback_reason"]
        .as_str()
        .map(str::to_string);
    Ok((built_app, eng, fallback))
}

async fn execute_multi_device_matrix(
    opts: &MatrixOptions,
    run: PreparedMatrixRun,
    cancel_ctx: &ParallelCancelContext,
    t0: Instant,
) -> Result<MatrixCommandReport> {
    let multi_cells = match opts
        .states
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => parse_matrix_states(Some(raw))?,
        None => vec![state_token_to_cell("light")?],
    };
    let multi_state = multi_cells.len() > 1;
    let base_out_dir = opts
        .out
        .clone()
        .unwrap_or_else(|| run.repo_real.join(".xcloom").join("matrix"));
    let mut overview_cells: Vec<MatrixRawCellCapture> = Vec::new();
    let mut device_facets: Vec<MatrixDeviceFacetReport> = Vec::new();
    let mut first_sim_info: Option<MatrixSimulatorInfo> = None;
    let mut action_performed = false;
    let mut action_summary = None;
    let mut settle_waited_ms = 0u64;
    let mut content_size_sync_timed_out = false;
    let mut all_ok = true;

    for (idx, dev_query) in opts.devices.iter().enumerate() {
        if cancel_ctx.is_cancelled() {
            bail!("xcloom matrix canceled before device '{dev_query}'");
        }
        let dev_target = SimLeaseTarget {
            udid: None,
            device_type: Some(dev_query.clone()),
            runtime: opts.runtime.clone(),
            min_os: opts.min_os.clone(),
            stock: opts.stock,
        };
        let sim_guard = SimLeaseGuard::acquire_for_target(&dev_target, run.slim_plan.clone())
            .with_context(|| {
                format!("acquiring simulator for --devices entry '{dev_query}' in xcloom matrix")
            })?;
        let dev_udid = sim_guard.udid().to_string();
        let dev_name = sim_guard.device_name().to_string();
        let dev_backend = sim_guard.boot_backend().to_string();
        let dev_temp = sim_guard.created_temporary();
        let dev_slim_plan = sim_guard.slim_plan().cloned();

        let dev_specs: Vec<MatrixCellSpec> = multi_cells
            .iter()
            .map(|c| {
                let mut s = c.clone();
                s.device_class = None;
                s
            })
            .collect();

        let cap_res = run_matrix_capture_on_sim(
            &dev_udid,
            &run.app_path,
            &run.bundle_id,
            &run.probe_dylib_path,
            opts.seed.as_deref(),
            opts.open_url.as_deref(),
            &run.taps,
            opts.wait_for.as_deref(),
            &dev_specs,
            &run.settings,
            &cancel_ctx.cancel,
        )
        .await;
        let rel_res = sim_guard.release();
        let dev_cap = cap_res
            .with_context(|| format!("capturing matrix on device '{dev_name}' ({dev_udid})"))?;
        rel_res.with_context(|| {
            format!("shutting down simulator '{dev_name}' ({dev_udid}) after matrix capture")
        })?;

        action_performed |= dev_cap.action_performed;
        if action_summary.is_none() {
            action_summary = dev_cap.action_summary.clone();
        }
        settle_waited_ms = settle_waited_ms.max(dev_cap.settle_waited_ms);
        content_size_sync_timed_out |= dev_cap.content_size_sync_timed_out;
        if first_sim_info.is_none() {
            first_sim_info = Some(MatrixSimulatorInfo {
                udid: dev_udid.clone(),
                device_name: Some(dev_name.clone()),
                boot_backend: dev_backend,
                slim_plan: dev_slim_plan,
                slim_source: Some(run.slim_source.clone()),
                created_temporary: dev_temp,
                ..Default::default()
            });
        }

        let slug = format!("{:02}-{}", idx + 1, slugify_device_query(dev_query));
        let short_dev_label = if dev_name.trim().is_empty()
            || dev_name.to_ascii_lowercase().contains("(temporary)")
        {
            runtime_device_type(&dev_udid)
                .map(|dt| format_device_type_short_name(&dt))
                .unwrap_or_else(|| format_device_type_short_name(dev_query))
        } else {
            dev_name.clone()
        };

        if multi_state {
            let facet_out = base_out_dir.join(&slug);
            let repo_copy = run.repo_real.clone();
            let facet_cells = dev_cap.cells.clone();
            let facet_act = dev_cap.action_performed;
            let facet_sum = dev_cap.action_summary.clone();
            let facet_waited = dev_cap.settle_waited_ms;
            let settle_mode = run.settle_mode;
            let (facet_resp, facet_manifest) = tokio::task::spawn_blocking(move || {
                persist_standalone_matrix_output(
                    &repo_copy,
                    Some(&facet_out),
                    &facet_cells,
                    facet_act,
                    facet_sum,
                    settle_mode,
                    facet_waited,
                )
            })
            .await
            .context("joining per-device matrix stitch worker")??;
            all_ok &= facet_resp.ok;
            device_facets.push(MatrixDeviceFacetReport {
                device_query: dev_query.clone(),
                device_name: short_dev_label.clone(),
                slug: slug.clone(),
                udid: dev_udid,
                created_temporary: dev_temp,
                composite_png: facet_resp.composite_png_path,
                manifest_json: facet_manifest,
                findings_count: facet_resp.total_findings_count,
                ok: facet_resp.ok,
            });
        }

        if let Some(mut first_cell) = dev_cap.cells.into_iter().next() {
            let state_suffix = if multi_cells[0].id == "light_standard" {
                String::new()
            } else {
                format!(" ({})", multi_cells[0].label)
            };
            first_cell.id = format!("device_{}_{}", idx + 1, slugify_device_query(dev_query));
            first_cell.label = format!("{short_dev_label}{state_suffix}");
            overview_cells.push(first_cell);
        }
    }

    let out_opt = opts.out.clone();
    let repo_for_stitch = run.repo_real.clone();
    let settle_mode = run.settle_mode;
    let (act_resp, manifest_path) = tokio::task::spawn_blocking(move || {
        persist_standalone_matrix_output(
            &repo_for_stitch,
            out_opt.as_deref(),
            &overview_cells,
            action_performed,
            action_summary,
            settle_mode,
            settle_waited_ms,
        )
    })
    .await
    .context("joining multi-device matrix PNG stitching worker")??;

    let devices_index_json = if !device_facets.is_empty() {
        let idx_path = base_out_dir.join("devices-index.json");
        let idx_doc = json!({
            "devices": opts.devices,
            "states": multi_cells.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            "overview_composite_png": act_resp.composite_png_path,
            "facets": device_facets,
        });
        crate::diff_ui_cli::write_bytes_atomic_nofollow(
            &idx_path,
            &serde_json::to_vec_pretty(&idx_doc)?,
            "matrix devices-index.json",
        )?;
        Some(idx_path)
    } else {
        None
    };

    let total_findings = if device_facets.is_empty() {
        act_resp.total_findings_count
    } else {
        device_facets.iter().map(|f| f.findings_count).sum()
    };

    Ok(MatrixCommandReport {
        ok: act_resp.ok && all_ok,
        composite_png: act_resp.composite_png_path,
        manifest_json: manifest_path,
        composite_width_px: act_resp.composite_width_px,
        composite_height_px: act_resp.composite_height_px,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        findings_count: total_findings,
        action_performed: act_resp.action_performed,
        action_summary: act_resp.action_summary,
        bundle_id: run.bundle_id,
        app_path: run.app_path,
        engine: run.engine,
        engine_fallback_reason: run.engine_fallback_reason,
        simulator: first_sim_info.unwrap_or(MatrixSimulatorInfo {
            udid: "multi-device".to_string(),
            boot_backend: "slim".to_string(),
            ..Default::default()
        }),
        compact_simulator: None,
        parallel_plan: None,
        parallel_telemetry: None,
        device_facets,
        devices_index_json,
        cloud_audit: None,
        content_size_sync_timed_out,
        cells: act_resp.cells,
    })
}

struct MainSweepOutcome {
    udid: String,
    device_name: Option<String>,
    boot_backend: String,
    created_temporary: bool,
    slim_plan: Option<SlimPlanSummary>,
    reused_warm: bool,
    kept_running_reason: Option<String>,
    cells: Vec<(usize, MatrixRawCellCapture)>,
    action_performed: bool,
    action_summary: Option<String>,
    settle_waited_ms: u64,
    content_size_sync_timed_out: bool,
    parallel_telemetry: Option<ParallelMatrixTelemetry>,
}

async fn execute_main_sim_sweep(
    opts: &MatrixOptions,
    run: &PreparedMatrixRun,
    sim_target: &SimLeaseTarget,
    main_indexed: &[IndexedMatrixCell],
    parallel_plan: &ParallelMatrixPlan,
    cancel_ctx: &ParallelCancelContext,
) -> Result<MainSweepOutcome> {
    let main_specs: Vec<MatrixCellSpec> = main_indexed.iter().map(|(_, c)| c.clone()).collect();
    if main_specs.is_empty() {
        return Ok(MainSweepOutcome {
            udid: String::new(),
            device_name: None,
            boot_backend: String::new(),
            created_temporary: false,
            slim_plan: None,
            reused_warm: false,
            kept_running_reason: None,
            cells: Vec::new(),
            action_performed: false,
            action_summary: None,
            settle_waited_ms: 0,
            content_size_sync_timed_out: false,
            parallel_telemetry: None,
        });
    }

    if parallel_plan.actual_workers > 1 {
        let cells_by_id: BTreeMap<String, MatrixCellSpec> = main_specs
            .iter()
            .map(|c| (c.id.clone(), c.clone()))
            .collect();
        let runner = ParallelSimMatrixRunner {
            handle: tokio::runtime::Handle::current(),
            app_path: run.app_path.clone(),
            bundle_id: run.bundle_id.clone(),
            probe_dylib_path: run.probe_dylib_path.clone(),
            seed: opts.seed.clone(),
            open_url: opts.open_url.clone(),
            taps: run.taps.clone(),
            wait_for: opts.wait_for.clone(),
            sim_target: sim_target.clone(),
            cells_by_id,
            settings: run.settings.clone(),
            slim_plan: run.slim_plan.clone(),
            leased_info: std::sync::Mutex::new(None),
            action_info: std::sync::Mutex::new((false, None)),
            settle_waited_ms: AtomicU64::new(0),
            content_size_sync_timed_out: AtomicBool::new(false),
        };
        let plan_clone = parallel_plan.clone();
        let cancel_flag = Arc::clone(&cancel_ctx.cancel);
        let worker_guard = cancel_ctx.track_worker();
        let (outcome, leased, act_performed, act_summary, waited, cs_timed_out) =
            tokio::task::spawn_blocking(move || -> Result<_> {
                let _worker_guard = worker_guard;
                let outcome =
                    execute_parallel_matrix_shards_with_cancel(&plan_clone, &runner, cancel_flag)?;
                let leased = runner
                    .leased_info
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .unwrap_or_else(|| {
                        (
                            "parallel-pool".to_string(),
                            None,
                            "slim".to_string(),
                            false,
                            None,
                        )
                    });
                let (act_performed, act_summary) = runner
                    .action_info
                    .lock()
                    .ok()
                    .map(|g| g.clone())
                    .unwrap_or((false, None));
                let waited = runner.settle_waited_ms.load(Ordering::Acquire);
                let cs_timed_out = runner.content_size_sync_timed_out.load(Ordering::Acquire);
                Ok((
                    outcome,
                    leased,
                    act_performed,
                    act_summary,
                    waited,
                    cs_timed_out,
                ))
            })
            .await
            .context("joining parallel matrix worker coordinator")??;

        let indexed = main_indexed
            .iter()
            .map(|(i, _)| *i)
            .zip(outcome.items.into_iter().map(|it| it.output))
            .collect();
        return Ok(MainSweepOutcome {
            udid: leased.0,
            device_name: leased.1,
            boot_backend: leased.2,
            created_temporary: leased.3,
            slim_plan: leased.4,
            reused_warm: false,
            kept_running_reason: None,
            cells: indexed,
            action_performed: act_performed,
            action_summary: act_summary,
            settle_waited_ms: waited,
            content_size_sync_timed_out: cs_timed_out,
            parallel_telemetry: Some(outcome.telemetry),
        });
    }

    let main_sim =
        matrix_sim::MainSim::acquire(opts, sim_target, run.slim_plan.as_ref(), &run.repo_real)?;
    let main_udid = main_sim.udid().to_string();
    let main_dev_name = Some(main_sim.device_name().to_string());
    let main_backend = main_sim.boot_backend().to_string();
    let main_temp = main_sim.created_temporary();
    let main_slim_plan = main_sim.slim_plan().cloned();
    let main_reused_warm = main_sim.reused_warm();
    let cap_res = run_matrix_capture_on_sim(
        &main_udid,
        &run.app_path,
        &run.bundle_id,
        &run.probe_dylib_path,
        opts.seed.as_deref(),
        opts.open_url.as_deref(),
        &run.taps,
        opts.wait_for.as_deref(),
        &main_specs,
        &run.settings,
        &cancel_ctx.cancel,
    )
    .await;
    let rel_res = main_sim.release(matrix_sim::keep_after_capture(opts.keep_sim, &cap_res));
    let (capture, kept) = matrix_sim::capture_with_release(cap_res, rel_res)?;
    let indexed = main_indexed
        .iter()
        .map(|(i, _)| *i)
        .zip(capture.cells)
        .collect();
    Ok(MainSweepOutcome {
        udid: main_udid,
        device_name: main_dev_name,
        boot_backend: main_backend,
        created_temporary: main_temp,
        slim_plan: main_slim_plan,
        reused_warm: main_reused_warm,
        kept_running_reason: kept,
        cells: indexed,
        action_performed: capture.action_performed,
        action_summary: capture.action_summary,
        settle_waited_ms: capture.settle_waited_ms,
        content_size_sync_timed_out: capture.content_size_sync_timed_out,
        parallel_telemetry: None,
    })
}

/// Core standalone `xcloom matrix` execution shared by the CLI and MCP `xcloom_matrix`.
#[allow(dead_code)]
pub async fn execute_standalone_matrix(opts: &MatrixOptions) -> Result<MatrixCommandReport> {
    execute_standalone_matrix_with_cancel(opts, ParallelCancelContext::new()).await
}

/// Cooperative-cancellation variant of [`execute_standalone_matrix`] used by CLI `SIGINT` handling
/// and MCP `notifications/cancelled`.
pub(crate) async fn execute_standalone_matrix_with_cancel(
    opts: &MatrixOptions,
    cancel_ctx: ParallelCancelContext,
) -> Result<MatrixCommandReport> {
    let _cancel_on_drop = CancelOnDrop(Arc::clone(&cancel_ctx.cancel));
    let t0 = Instant::now();

    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(
        fs::canonicalize(&opts.repo).unwrap_or_else(|_| opts.repo.clone()),
    );
    let mut effective_opts = opts.with_repo_config_defaults(&repo_real);
    if effective_opts.devices.len() > 4 {
        bail!(
            "xcloom matrix --devices accepts at most 4 devices (got {}: {})",
            effective_opts.devices.len(),
            effective_opts.devices.join(", ")
        );
    }
    validate_matrix_states(effective_opts.states.as_deref())?;
    validate_matrix_devices(&effective_opts.devices)?;
    if effective_opts.devices.len() == 1
        && effective_opts.udid.is_none()
        && effective_opts.device_type.is_none()
    {
        effective_opts.device_type = effective_opts.devices.pop();
    }
    let opts = &effective_opts;
    let taps = opts.effective_taps();
    validate_parallel_workers(opts.parallel)?;
    matrix_sim::validate_keep_sim(opts)?;

    let (app_path, engine, engine_fallback_reason) =
        resolve_or_build_matrix_app(opts, &repo_real).await?;

    if cancel_ctx.is_cancelled() {
        bail!("xcloom matrix canceled before simulator capture");
    }

    let bundle_id = resolve_app_bundle_id(&app_path, opts.bundle_id.as_deref())?;
    if !cfg!(target_os = "macos") {
        bail!("xcloom matrix requires macOS with CoreSimulator");
    }

    let probe_cache_dir = home_dir().join(".cache").join("xcloom").join("sim-probes");
    let probe_dylib = ensure_matrix_probe_dylib_in_dir(&probe_cache_dir)
        .context("ensuring libxcloom_matrix_probe.dylib for iphonesimulator")?;

    let resolved_slim =
        xcloom_sim::resolve_slim_plan(xcloom_sim::SlimPlanInputs::for_app(&app_path, opts.stock));
    for w in &resolved_slim.warnings {
        eprintln!("xcloom: {w}");
    }
    let settings = MatrixCaptureSettings::from_options(opts);
    let settle_mode = settings.settle_mode();
    let run = PreparedMatrixRun {
        repo_real,
        app_path,
        bundle_id,
        engine,
        engine_fallback_reason,
        probe_dylib_path: probe_dylib.path,
        slim_source: resolved_slim.source,
        slim_plan: resolved_slim.plan,
        settings,
        settle_mode,
        taps,
    };

    if opts.devices.len() >= 2 {
        return execute_multi_device_matrix(opts, run, &cancel_ctx, t0).await;
    }

    let cells = parse_matrix_states(opts.states.as_deref())?;
    let state_ids: Vec<String> = cells.iter().map(|c| c.id.clone()).collect();
    let sim_target = opts.sim_target();

    let has_compact_cell = cells
        .iter()
        .any(|c| c.device_class.as_deref() == Some(COMPACT_DEVICE_CLASS));
    let requested_compact_device = opts
        .device_type
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .is_some_and(|low| {
            matches!(
                low.as_str(),
                "iphone-se" | "iphone se" | "se" | "compact" | "compact-se"
            ) || is_compact_device_type(&low)
        });
    let main_udid_is_compact = opts.compact_udid.is_none()
        && (requested_compact_device
            || opts
                .udid
                .as_deref()
                .and_then(runtime_device_type)
                .as_deref()
                .is_some_and(is_compact_device_type));
    let offscreen_mode = opts.capture == MatrixCapturePolicy::Offscreen;
    let use_separate_compact = has_compact_cell && !offscreen_mode && !main_udid_is_compact;
    let (main_indexed, compact_indexed) =
        partition_matrix_cells(&cells, use_separate_compact, offscreen_mode);
    matrix_sim::validate_keep_sim_cells(opts.keep_sim, main_indexed.len())?;
    let main_state_ids: Vec<String> = main_indexed.iter().map(|(_, c)| c.id.clone()).collect();

    let slim_enabled = !opts.stock && resolve_effective_sim_slim()?;
    let parallel_plan = build_parallel_matrix_plan(
        opts.parallel,
        if main_state_ids.is_empty() {
            state_ids
        } else {
            main_state_ids
        },
        opts.udid.as_deref(),
        slim_enabled,
    )?;

    let mut main = execute_main_sim_sweep(
        opts,
        &run,
        &sim_target,
        &main_indexed,
        &parallel_plan,
        &cancel_ctx,
    )
    .await?;

    let mut compact_simulator_info: Option<CompactSimulatorInfo> = None;
    let mut compact_out: Vec<(usize, MatrixRawCellCapture)> = Vec::new();
    if !compact_indexed.is_empty() {
        let (compact_guard, compact_info) =
            matrix_sim::acquire_compact_sim(opts, run.slim_plan.as_ref())?;
        let compact_specs: Vec<MatrixCellSpec> =
            compact_indexed.iter().map(|(_, c)| c.clone()).collect();
        let compact_backend = compact_guard.boot_backend().to_string();
        let compact_slim_plan = compact_guard.slim_plan().cloned();
        let compact_capture_res = run_matrix_capture_on_sim(
            &compact_info.udid,
            &run.app_path,
            &run.bundle_id,
            &run.probe_dylib_path,
            opts.seed.as_deref(),
            opts.open_url.as_deref(),
            &run.taps,
            opts.wait_for.as_deref(),
            &compact_specs,
            &run.settings,
            &cancel_ctx.cancel,
        )
        .await;
        let release_res = compact_guard.release();
        let compact_capture = compact_capture_res?;
        release_res.context("releasing the compact simulator after xcloom matrix")?;

        if main.udid.is_empty() {
            main.udid = compact_info.udid.clone();
            main.device_name = Some(format_device_type_short_name(&compact_info.device_type));
            main.boot_backend = compact_backend;
            main.created_temporary = compact_info.created;
            main.slim_plan = compact_slim_plan;
        }
        main.action_performed |= compact_capture.action_performed;
        if main.action_summary.is_none() {
            main.action_summary = compact_capture.action_summary;
        }
        main.settle_waited_ms = main.settle_waited_ms.max(compact_capture.settle_waited_ms);
        main.content_size_sync_timed_out |= compact_capture.content_size_sync_timed_out;
        compact_out = compact_indexed
            .iter()
            .map(|(i, _)| *i)
            .zip(compact_capture.cells)
            .collect();
        compact_simulator_info = Some(compact_info);
    }

    let merged_cells =
        merge_partitioned_cells(cells.len(), std::mem::take(&mut main.cells), compact_out)?;
    let capture = SimMatrixCapture {
        cells: merged_cells,
        action_performed: main.action_performed,
        action_summary: main.action_summary,
        settle_waited_ms: main.settle_waited_ms,
        content_size_sync_timed_out: main.content_size_sync_timed_out,
    };

    let out_opt = opts.out.clone();
    let repo_for_stitch = run.repo_real.clone();
    let settle_mode = run.settle_mode;
    let (act_resp, manifest_path) = tokio::task::spawn_blocking(move || {
        persist_standalone_matrix_output(
            &repo_for_stitch,
            out_opt.as_deref(),
            &capture.cells,
            capture.action_performed,
            capture.action_summary,
            settle_mode,
            capture.settle_waited_ms,
        )
    })
    .await
    .context("joining matrix PNG stitching worker")??;

    Ok(MatrixCommandReport {
        ok: act_resp.ok,
        composite_png: act_resp.composite_png_path,
        manifest_json: manifest_path,
        composite_width_px: act_resp.composite_width_px,
        composite_height_px: act_resp.composite_height_px,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        findings_count: act_resp.total_findings_count,
        action_performed: act_resp.action_performed,
        action_summary: act_resp.action_summary,
        bundle_id: run.bundle_id,
        app_path: run.app_path,
        engine: run.engine,
        engine_fallback_reason: run.engine_fallback_reason,
        simulator: MatrixSimulatorInfo {
            udid: main.udid,
            device_name: main.device_name,
            boot_backend: main.boot_backend,
            slim_plan: main.slim_plan,
            slim_source: Some(run.slim_source),
            created_temporary: main.created_temporary,
            reused_warm: main.reused_warm,
            kept_running_reason: main.kept_running_reason,
        },
        compact_simulator: compact_simulator_info,
        parallel_plan: Some(parallel_plan),
        parallel_telemetry: main.parallel_telemetry,
        device_facets: Vec::new(),
        devices_index_json: None,
        cloud_audit: None,
        content_size_sync_timed_out: capture.content_size_sync_timed_out,
        cells: act_resp.cells,
    })
}
