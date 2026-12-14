//! Per-simulator matrix probe launch, UI actions (`--open-url`, `--tap`, `--wait-for`),
//! accessibility tree hints, parallel shard runner, and atomic artifact persistence.

use super::types::MatrixCaptureSettings;
use anyhow::{bail, Context, Result};
use rand::TryRng;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use xcloom_canvas::matrix_act::{
    finalize_and_persist_matrix_capture, load_persisted_matrix_hashes, MatrixActResponse,
};
use xcloom_sim::{
    get_simulator_app_data_container, group_matrix_cells_by_content_size, plan_cell_captures,
    run_matrix_sweep, sim_install_app, MatrixCapturePolicy, MatrixCellSpec, MatrixProbeClient,
    MatrixProbeDiscovery, MatrixRawCellCapture, MatrixShardRunner, MatrixStateShard,
    MatrixWindowGeometry, SettleMode, SimContentSizeGuard, SimLeaseGuard, SimLeaseTarget,
    SlimPlanSummary, MATRIX_PROBE_DISCOVERY_FILENAME,
};

fn generate_runner_token() -> String {
    let mut raw = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut raw)
        .expect("OS CSPRNG failed");
    hex::encode(raw)
}

fn load_hashes_from_manifest(manifest_path: &Path) -> BTreeMap<String, String> {
    let Ok(meta) = fs::symlink_metadata(manifest_path) else {
        return BTreeMap::new();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return BTreeMap::new();
    }
    let Ok(bytes) = fs::read(manifest_path) else {
        return BTreeMap::new();
    };
    let Ok(prev) = serde_json::from_slice::<MatrixActResponse>(&bytes) else {
        return BTreeMap::new();
    };
    prev.cells.into_iter().map(|c| (c.id, c.sha256)).collect()
}

/// Persist the finalized `2x2` composite PNG, per-cell PNGs, and `manifest.json` via
/// `xcloom_canvas::matrix_act::finalize_and_persist_matrix_capture`.
#[allow(clippy::too_many_arguments)]
pub fn persist_standalone_matrix_output(
    repo_root: &Path,
    explicit_out: Option<&Path>,
    raw_cells: &[xcloom_sim::MatrixRawCellCapture],
    action_performed: bool,
    action_summary: Option<String>,
    settle_mode: SettleMode,
    settle_ms: u64,
) -> Result<(MatrixActResponse, PathBuf)> {
    if let Some(out_dir) = explicit_out {
        if let Ok(meta) = fs::symlink_metadata(out_dir)
            && meta.file_type().is_symlink()
        {
            bail!(
                "refusing symlinked matrix output dir '{}'",
                out_dir.display()
            );
        }
        fs::create_dir_all(out_dir)
            .with_context(|| format!("creating matrix output dir {}", out_dir.display()))?;
        let canonical_out = fs::canonicalize(out_dir).unwrap_or_else(|_| out_dir.to_path_buf());
        let prev_hashes = load_hashes_from_manifest(&canonical_out.join("manifest.json"));
        let stage = tempfile::tempdir_in(&canonical_out).with_context(|| {
            format!(
                "creating matrix staging dir inside {}",
                canonical_out.display()
            )
        })?;
        let (mut resp, _) = finalize_and_persist_matrix_capture(
            "standalone",
            stage.path(),
            raw_cells,
            &prev_hashes,
            action_performed,
            action_summary,
            settle_mode,
            settle_ms,
        )?;
        let stage_matrix = stage.path().join("matrix");
        let final_composite = canonical_out.join("composite.png");
        let composite_bytes = fs::read(stage_matrix.join("composite.png"))
            .context("reading staged matrix composite PNG")?;
        crate::diff_ui_cli::write_bytes_atomic_nofollow(
            &final_composite,
            &composite_bytes,
            "matrix composite.png",
        )?;
        resp.composite_png_path = final_composite;
        for cell in &mut resp.cells {
            if let Some(fname) = cell.cell_png_path.file_name().map(PathBuf::from) {
                let dst = canonical_out.join(&fname);
                let cell_bytes = fs::read(&cell.cell_png_path).with_context(|| {
                    format!("reading staged cell PNG {}", cell.cell_png_path.display())
                })?;
                crate::diff_ui_cli::write_bytes_atomic_nofollow(
                    &dst,
                    &cell_bytes,
                    "matrix cell PNG",
                )?;
                cell.cell_png_path = dst;
            }
        }
        let manifest_path = canonical_out.join("manifest.json");
        let manifest_bytes = serde_json::to_vec_pretty(&resp)?;
        crate::diff_ui_cli::write_bytes_atomic_nofollow(
            &manifest_path,
            &manifest_bytes,
            "matrix manifest.json",
        )?;
        return Ok((resp, manifest_path));
    }

    let base_dir = repo_root.join(".xcloom");
    let prev_hashes = load_persisted_matrix_hashes(&base_dir);
    let (resp, _) = finalize_and_persist_matrix_capture(
        "standalone",
        &base_dir,
        raw_cells,
        &prev_hashes,
        action_performed,
        action_summary,
        settle_mode,
        settle_ms,
    )?;
    let manifest_path = base_dir.join("matrix").join("manifest.json");
    Ok((resp, manifest_path))
}

/// Extract up to `max_items` readable visible accessibility elements from a matrix probe `/tree`
/// JSON response so `--tap` failures and `--wait-for` timeouts tell the caller what is actually on
/// screen.
pub(crate) fn format_visible_tree_hints(tree: &Value, max_items: usize) -> String {
    let mut interactive = Vec::new();
    let mut passive = Vec::new();
    let mut seen = BTreeSet::new();

    fn visit(
        node: &Value,
        seen: &mut BTreeSet<String>,
        interactive: &mut Vec<String>,
        passive: &mut Vec<String>,
    ) {
        if let Some(arr) = node.as_array() {
            for item in arr {
                visit(item, seen, interactive, passive);
            }
            return;
        }
        let Some(obj) = node.as_object() else {
            return;
        };
        let label = obj
            .get("label")
            .or_else(|| obj.get("title"))
            .or_else(|| obj.get("text"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let id = obj
            .get("identifier")
            .or_else(|| obj.get("accessibility_id"))
            .or_else(|| obj.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let role = obj
            .get("role")
            .or_else(|| obj.get("class"))
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("Element");
        let hidden = obj.get("hidden").and_then(Value::as_bool).unwrap_or(false);
        if !hidden && (!label.is_empty() || !id.is_empty()) {
            let desc = match (!label.is_empty(), !id.is_empty()) {
                (true, true) if label != id => format!("[{role}] \"{label}\" (id: {id})"),
                (true, _) => format!("[{role}] \"{label}\""),
                (false, true) => format!("[{role}] (id: {id})"),
                (false, false) => String::new(),
            };
            if !desc.is_empty() && seen.insert(desc.clone()) {
                let role_low = role.to_ascii_lowercase();
                let is_interactive = role_low.contains("button")
                    || role_low.contains("field")
                    || role_low.contains("cell")
                    || role_low.contains("link")
                    || role_low.contains("tab")
                    || role_low.contains("switch")
                    || role_low.contains("control")
                    || obj
                        .get("interactive")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                if is_interactive {
                    interactive.push(desc);
                } else {
                    passive.push(desc);
                }
            }
        }
        for key in ["elements", "children", "nodes", "tree"] {
            if let Some(sub) = obj.get(key) {
                visit(sub, seen, interactive, passive);
            }
        }
    }

    visit(tree, &mut seen, &mut interactive, &mut passive);
    let combined: Vec<String> = interactive
        .into_iter()
        .chain(passive)
        .take(max_items)
        .collect();
    if combined.is_empty() {
        return "  (no labeled or identified accessibility elements visible on screen)".to_string();
    }
    combined
        .into_iter()
        .map(|s| format!("  - {s}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// True when any visible element in a matrix probe `/tree` response matches `selector` by exact
/// accessibility identifier, exact label, or case-insensitive substring.
pub(crate) fn tree_contains_selector(tree: &Value, selector: &str) -> bool {
    let needle = selector.trim();
    if needle.is_empty() {
        return true;
    }
    let needle_low = needle.to_ascii_lowercase();
    fn visit(node: &Value, needle: &str, needle_low: &str) -> bool {
        if let Some(arr) = node.as_array() {
            return arr.iter().any(|item| visit(item, needle, needle_low));
        }
        let Some(obj) = node.as_object() else {
            return false;
        };
        if obj.get("hidden").and_then(Value::as_bool).unwrap_or(false) {
            return false;
        }
        for field in ["identifier", "accessibility_id", "label", "title", "text"] {
            if let Some(val) = obj.get(field).and_then(Value::as_str).map(str::trim)
                && !val.is_empty()
                && (val.eq_ignore_ascii_case(needle)
                    || val.to_ascii_lowercase().contains(needle_low))
            {
                return true;
            }
        }
        for key in ["elements", "children", "nodes", "tree"] {
            if let Some(sub) = obj.get(key)
                && visit(sub, needle, needle_low)
            {
                return true;
            }
        }
        false
    }
    visit(tree, needle, &needle_low)
}

/// Cells captured on one simulator plus the `--tap` outcome and settle time.
pub(crate) struct SimMatrixCapture {
    pub(crate) cells: Vec<MatrixRawCellCapture>,
    pub(crate) action_performed: bool,
    pub(crate) action_summary: Option<String>,
    pub(crate) settle_waited_ms: u64,
    pub(crate) content_size_sync_timed_out: bool,
}

struct SingleLaunchMatrixGroupCtx<'a> {
    udid: &'a str,
    bundle_id: &'a str,
    probe_dylib_path: &'a Path,
    seed: Option<&'a str>,
    open_url: Option<&'a str>,
    taps: &'a [String],
    wait_for: Option<&'a str>,
    settings: &'a MatrixCaptureSettings,
    cancel: &'a AtomicBool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_matrix_capture_on_sim(
    udid: &str,
    app_path: &Path,
    bundle_id: &str,
    probe_dylib_path: &Path,
    seed: Option<&str>,
    open_url: Option<&str>,
    taps: &[String],
    wait_for: Option<&str>,
    cells: &[MatrixCellSpec],
    settings: &MatrixCaptureSettings,
    cancel: &AtomicBool,
) -> Result<SimMatrixCapture> {
    if cancel.load(Ordering::Acquire) {
        bail!("matrix capture canceled before app install on {udid}");
    }

    sim_install_app(udid, app_path)
        .with_context(|| format!("installing {} onto simulator {udid}", app_path.display()))?;

    if cancel.load(Ordering::Acquire) {
        bail!("matrix capture canceled after app install on {udid}");
    }

    let groups = group_matrix_cells_by_content_size(cells, settings.sweep.policy);
    let mut content_size_guard = if settings.sweep.policy != MatrixCapturePolicy::Offscreen {
        let udid_owned = udid.to_string();
        Some(
            tokio::task::spawn_blocking(move || SimContentSizeGuard::new(udid_owned))
                .await
                .context("joining simulator content_size reader")?,
        )
    } else {
        None
    };

    let mut ordered_cells: Vec<Option<MatrixRawCellCapture>> = vec![None; cells.len()];
    let mut action_performed = false;
    let mut action_summary: Option<String> = None;
    let mut settle_waited_ms = 0u64;
    let mut content_size_sync_timed_out = false;
    let group_ctx = SingleLaunchMatrixGroupCtx {
        udid,
        bundle_id,
        probe_dylib_path,
        seed,
        open_url,
        taps,
        wait_for,
        settings,
        cancel,
    };

    let run_res: Result<()> = async {
        for (target_content_size, group_entries) in groups {
            if cancel.load(Ordering::Acquire) {
                bail!(
                    "matrix capture canceled before content_size group '{target_content_size}' on {udid}"
                );
            }
            if let Some(mut guard) = content_size_guard.take() {
                let target_owned = target_content_size.clone();
                let (guard, set_res) = tokio::task::spawn_blocking(move || {
                    let res = guard.set(&target_owned);
                    (guard, res)
                })
                .await
                .context("joining simulator content_size update")?;
                content_size_guard = Some(guard);
                let applied = set_res.with_context(|| {
                    format!("setting simulator {udid} content_size to '{target_content_size}'")
                })?;
                if !applied {
                    content_size_sync_timed_out = true;
                }
            }
            let group_cells: Vec<MatrixCellSpec> =
                group_entries.iter().map(|(_, c)| c.clone()).collect();
            let cap = run_single_launch_matrix_group(&group_ctx, &group_cells).await?;
            action_performed |= cap.action_performed;
            if action_summary.is_none() {
                action_summary = cap.action_summary;
            }
            settle_waited_ms += cap.settle_waited_ms;
            content_size_sync_timed_out |= cap.content_size_sync_timed_out;
            for ((orig_idx, _), captured) in group_entries.into_iter().zip(cap.cells) {
                ordered_cells[orig_idx] = Some(captured);
            }
        }
        Ok(())
    }
    .await;

    let restore_res = if let Some(mut guard) = content_size_guard {
        tokio::task::spawn_blocking(move || guard.restore())
            .await
            .context("joining simulator content_size restore")?
    } else {
        Ok(())
    };
    run_res?;
    restore_res.context("restoring simulator content_size after matrix capture")?;

    let final_cells = ordered_cells
        .into_iter()
        .map(|c| c.context("matrix capture missing expected cell"))
        .collect::<Result<Vec<_>>>()?;

    Ok(SimMatrixCapture {
        cells: final_cells,
        action_performed,
        action_summary,
        settle_waited_ms,
        content_size_sync_timed_out,
    })
}

async fn run_single_launch_matrix_group(
    ctx: &SingleLaunchMatrixGroupCtx<'_>,
    cells: &[MatrixCellSpec],
) -> Result<SimMatrixCapture> {
    let udid = ctx.udid;
    let bundle_id = ctx.bundle_id;
    let settings = ctx.settings;
    let cancel = ctx.cancel;

    let mut app_guard = xcloom_sim::SimAppRunGuard::new(udid.to_string(), bundle_id.to_string());

    if let Some(seed_name) = ctx.seed.map(str::trim).filter(|s| !s.is_empty()) {
        let store = xcloom_sim::snapshot::SimSnapshotStore::open_default()?;
        xcloom_sim::snapshot::apply_seed_snapshot(&store, udid, bundle_id, seed_name)
            .with_context(|| {
                format!("applying seed snapshot '{seed_name}' onto simulator {udid}")
            })?;
    }

    if cancel.load(Ordering::Acquire) {
        bail!("matrix capture canceled before app launch on {udid}");
    }

    let data_container = get_simulator_app_data_container(udid, bundle_id)
        .with_context(|| format!("resolving simulator container for {bundle_id} on {udid}"))?;
    let app_tmp = data_container.join("tmp");
    fs::create_dir_all(&app_tmp)
        .with_context(|| format!("creating simulator app tmp dir {}", app_tmp.display()))?;
    let injected_dylib = app_tmp.join("libxcloom_matrix_probe.dylib");
    fs::copy(ctx.probe_dylib_path, &injected_dylib).with_context(|| {
        format!(
            "staging {} -> {}",
            ctx.probe_dylib_path.display(),
            injected_dylib.display()
        )
    })?;
    let disc_file = app_tmp.join(MATRIX_PROBE_DISCOVERY_FILENAME);
    if disc_file.exists() {
        fs::remove_file(&disc_file).ok();
    }

    let runner_token = generate_runner_token();
    let launch_udid = udid.to_string();
    let launch_bid = bundle_id.to_string();
    let launch_args = settings.launch_args.clone();
    let launch_env = vec![
        (
            "SIMCTL_CHILD_DYLD_INSERT_LIBRARIES".to_string(),
            injected_dylib.to_string_lossy().into_owned(),
        ),
        (
            "SIMCTL_CHILD_XCLOOM_MATRIX_PORT".to_string(),
            "0".to_string(),
        ),
        (
            "SIMCTL_CHILD_XCLOOM_MATRIX_READY_FILE".to_string(),
            disc_file.to_string_lossy().into_owned(),
        ),
        (
            "SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN".to_string(),
            runner_token.clone(),
        ),
    ];
    tokio::task::spawn_blocking(move || {
        xcloom_sim::sim_launch_app_with_terminate(
            &launch_udid,
            &launch_bid,
            &launch_args,
            &launch_env,
            true,
        )
    })
    .await
    .context("joining simulator launch worker")?
    .with_context(|| format!("launching {bundle_id} with matrix probe on {udid}"))?;

    let mut poll = tokio::time::interval(Duration::from_millis(80));
    let mut ready: Option<(MatrixProbeClient, Value)> = None;
    let mut last_state = String::from("probe discovery file not written yet");
    for _ in 0..250 {
        if cancel.load(Ordering::Acquire) {
            bail!("matrix capture canceled while waiting for probe readiness on {udid}");
        }
        poll.tick().await;
        if cancel.load(Ordering::Acquire) {
            bail!("matrix capture canceled while waiting for probe readiness on {udid}");
        }
        if let Ok(disc) = MatrixProbeDiscovery::from_json_file(&disc_file)
            && let Ok(ep) = disc.to_endpoint()
        {
            let candidate = MatrixProbeClient::new(ep)
                .with_token(&runner_token)
                .with_private_views(settings.include_private_views);
            match candidate.health().await {
                Ok(h) => {
                    last_state = format!("disc={disc:?} health={h}");
                    if h.get("has_window").and_then(Value::as_bool) == Some(true) {
                        ready = Some((candidate, h));
                        break;
                    }
                }
                Err(e) => {
                    last_state = format!("disc={disc:?} health_err={e:#}");
                }
            }
        }
    }
    let (client, health) = ready.ok_or_else(|| {
        anyhow::anyhow!(
            "timed out waiting for injected libxcloom_matrix_probe UIWindow on {udid} ({last_state})"
        )
    })?;
    let geometry = MatrixWindowGeometry::from_health(&health)?;
    let mut cells = cells.to_vec();
    let plan = plan_cell_captures(&mut cells, &geometry, settings.sweep.policy)?;

    if cancel.load(Ordering::Acquire) {
        bail!("matrix capture canceled before probe action on {udid}");
    }

    let mut action_performed = false;
    let mut action_steps: Vec<String> = Vec::new();
    if let Some(url) = ctx.open_url.map(str::trim).filter(|s| !s.is_empty()) {
        let open_out = xcloom_core::simctl_runner::SimctlCommand::openurl(udid, url)
            .output()
            .with_context(|| format!("opening deep link '{url}' on simulator {udid}"))?;
        if !open_out.status.success() {
            bail!(
                "simctl openurl '{url}' failed on {udid}: {}",
                String::from_utf8_lossy(&open_out.stderr).trim()
            );
        }
        action_performed = true;
        action_steps.push(format!("open-url '{url}'"));
        tokio::time::sleep(Duration::from_millis(350)).await;
    }

    for (idx, raw_target) in ctx.taps.iter().enumerate() {
        let target = raw_target.trim();
        if target.is_empty() {
            continue;
        }
        if cancel.load(Ordering::Acquire) {
            bail!(
                "matrix capture canceled before tap step {} on {udid}",
                idx + 1
            );
        }
        match client
            .accessibility_act(&json!({
                "op": "tap",
                "target_id": target,
                "target": target,
            }))
            .await
        {
            Ok(receipt) => {
                action_performed |= receipt.performed;
                action_steps.push(format!(
                    "tap {} '{}' ({})",
                    receipt.hit_element.role, receipt.hit_element.label, receipt.resolved_by
                ));
                if idx + 1 < ctx.taps.len() {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            Err(err) => {
                let hints = match client.fetch_tree().await {
                    Ok(tree) => format!(
                        "\nVisible elements on screen (top 10):\n{}",
                        format_visible_tree_hints(&tree, 10)
                    ),
                    Err(_) => String::new(),
                };
                bail!(
                    "tapping '{target}' (step {}/{}) via matrix probe failed: {err:#}{hints}",
                    idx + 1,
                    ctx.taps.len()
                );
            }
        }
    }

    if let Some(selector) = ctx.wait_for.map(str::trim).filter(|s| !s.is_empty()) {
        let max_wait = Duration::from_millis(settings.sweep.settle_max_ms.max(5000));
        let deadline = Instant::now() + max_wait;
        let mut wait_tick = tokio::time::interval(Duration::from_millis(150));
        let mut matched = false;
        let mut last_tree: Option<Value> = None;
        while Instant::now() <= deadline {
            if cancel.load(Ordering::Acquire) {
                bail!("matrix capture canceled while waiting for '{selector}' on {udid}");
            }
            wait_tick.tick().await;
            if let Ok(tree) = client.fetch_tree().await {
                if tree_contains_selector(&tree, selector) {
                    matched = true;
                    break;
                }
                last_tree = Some(tree);
            }
        }
        if !matched {
            let hints = last_tree
                .as_ref()
                .map(|t| {
                    format!(
                        "\nVisible elements on screen (top 10):\n{}",
                        format_visible_tree_hints(t, 10)
                    )
                })
                .unwrap_or_default();
            bail!(
                "timed out after {} ms waiting for '--wait-for {selector}' on {udid}{hints}",
                max_wait.as_millis()
            );
        }
        action_steps.push(format!("wait-for '{selector}'"));
    }
    let action_summary = (!action_steps.is_empty()).then(|| action_steps.join(" -> "));

    if cancel.load(Ordering::Acquire) {
        bail!("matrix capture canceled before capturing states on {udid}");
    }

    let sweep = run_matrix_sweep(&client, udid, &cells, &plan, &geometry, settings.sweep)
        .await
        .context("capturing trait/viewport matrix from simulator app")?;

    app_guard.finish();
    Ok(SimMatrixCapture {
        cells: sweep.cells,
        action_performed,
        action_summary,
        settle_waited_ms: sweep.settle_waited_ms,
        content_size_sync_timed_out: sweep.content_size_sync_timed_out,
    })
}

pub(super) type LeasedShardSimInfo = (
    String,
    Option<String>,
    String,
    bool,
    Option<SlimPlanSummary>,
);

pub(super) struct ParallelSimMatrixRunner {
    pub(super) handle: tokio::runtime::Handle,
    pub(super) app_path: PathBuf,
    pub(super) bundle_id: String,
    pub(super) probe_dylib_path: PathBuf,
    pub(super) seed: Option<String>,
    pub(super) open_url: Option<String>,
    pub(super) taps: Vec<String>,
    pub(super) wait_for: Option<String>,
    pub(super) sim_target: SimLeaseTarget,
    pub(super) cells_by_id: BTreeMap<String, MatrixCellSpec>,
    pub(super) settings: MatrixCaptureSettings,
    pub(super) slim_plan: Option<xcloom_sim::AppSlimPlan>,
    pub(super) leased_info: std::sync::Mutex<Option<LeasedShardSimInfo>>,
    pub(super) action_info: std::sync::Mutex<(bool, Option<String>)>,
    pub(super) settle_waited_ms: AtomicU64,
    pub(super) content_size_sync_timed_out: AtomicBool,
}

impl MatrixShardRunner for ParallelSimMatrixRunner {
    type Output = MatrixRawCellCapture;

    fn run_shard(
        &self,
        shard: &MatrixStateShard,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Vec<Self::Output>> {
        if cancel.load(Ordering::Acquire) {
            bail!(
                "matrix shard {} canceled before simulator lease",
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
                    .ok_or_else(|| anyhow::anyhow!("unknown matrix cell id '{id}'"))
            })
            .collect::<Result<Vec<_>>>()?;

        let sim_guard = SimLeaseGuard::acquire_for_target(&self.sim_target, self.slim_plan.clone())
            .with_context(|| {
                format!("acquiring simulator for matrix shard {}", shard.shard_index)
            })?;
        if cancel.load(Ordering::Acquire) {
            let _ = sim_guard.release();
            bail!(
                "matrix shard {} canceled after simulator lease",
                shard.shard_index
            );
        }
        let udid = sim_guard.udid().to_string();
        let device_name = Some(sim_guard.device_name().to_string());
        let boot_backend = sim_guard.boot_backend().to_string();
        let created_temp = sim_guard.created_temporary();
        if let Ok(mut slot) = self.leased_info.lock()
            && slot.is_none()
        {
            *slot = Some((
                udid.clone(),
                device_name,
                boot_backend,
                created_temp,
                sim_guard.slim_plan().cloned(),
            ));
        }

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
            &self.settings,
            cancel,
        ));
        let release_res = sim_guard.release();
        let capture = res?;
        release_res.with_context(|| {
            format!(
                "shutting down leased simulator after matrix shard {}",
                shard.shard_index
            )
        })?;
        self.settle_waited_ms
            .fetch_max(capture.settle_waited_ms, Ordering::AcqRel);
        if capture.content_size_sync_timed_out {
            self.content_size_sync_timed_out
                .store(true, Ordering::Release);
        }
        if capture.action_performed
            && let Ok(mut act) = self.action_info.lock()
        {
            act.0 = true;
            if act.1.is_none() {
                act.1 = capture.action_summary;
            }
        }
        Ok(capture.cells)
    }
}
