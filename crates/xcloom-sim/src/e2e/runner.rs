//! Deterministic declarative E2E runner executing YAML flows over the resident `xcloom sim daemon`.

use super::schema::{
    discover_e2e_flow_files, load_e2e_flow_file, E2eAssertStep, E2eFlowSpec, E2eStep,
};
use crate::assert::{evaluate_sim_assertions_with, SimAssertEvidence, SimAssertSpec};
use crate::daemon::{
    default_daemon_idle_secs, default_daemon_socket_path, DaemonRequest, DaemonSnapshotResult,
    SimDaemonClient,
};
use crate::png_diff::{compare_png_bytes, VisualDiffSummary};
use crate::session::SettleMode;
use crate::telemetry::{sim_recent_crashes, sim_recent_logs};
use crate::tree::UiTreeSnapshot;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// Execution knobs for `xcloom e2e run`.
#[derive(Debug, Clone)]
pub struct E2eRunOptions {
    pub udid: Option<String>,
    pub inspect: bool,
    pub fail_fast: bool,
    pub daemon_socket: Option<PathBuf>,
    pub default_timeout_ms: u64,
    /// Optional base directory for relative `screenshot` / `diff_ui.diff_out` output paths
    /// (when omitted, relative paths resolve against the flow file's absolute directory).
    pub artifacts_dir: Option<PathBuf>,
}

impl Default for E2eRunOptions {
    fn default() -> Self {
        Self {
            udid: None,
            inspect: false,
            fail_fast: false,
            daemon_socket: None,
            default_timeout_ms: 8000,
            artifacts_dir: None,
        }
    }
}

/// Receipt for a single executed E2E step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eStepReport {
    pub step_index: usize,
    pub op: String,
    pub ok: bool,
    pub elapsed_ms: u64,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<VisualDiffSummary>,
}

/// Result of running one E2E YAML flow.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eFlowReport {
    pub name: String,
    pub path: PathBuf,
    pub udid: String,
    pub ok: bool,
    pub startup_overhead_ms: u64,
    pub elapsed_ms: u64,
    pub steps_passed: usize,
    pub steps_failed: usize,
    pub steps: Vec<E2eStepReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregate report across all executed E2E flows (`xcloom e2e run <flow.yaml|dir>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eRunReport {
    pub ok: bool,
    pub total_flows: usize,
    pub passed_flows: usize,
    pub failed_flows: usize,
    pub total_steps: usize,
    pub daemon_connect_ms: u64,
    pub elapsed_ms: u64,
    pub flows: Vec<E2eFlowReport>,
    pub summary: String,
}

/// Low-level driver abstraction allowing `run_e2e_flow_with_driver` to execute against either
/// the live resident `SimDaemonClient` or a deterministic mock driver in unit tests.
pub trait E2eDriver {
    fn ensure_ready(&self) -> Result<()>;

    #[allow(clippy::too_many_arguments)]
    fn launch(
        &self,
        udid: &str,
        bundle_id: &str,
        args: &[String],
        terminate_existing: bool,
        clear_state: bool,
        inspect: bool,
        inspect_port: Option<u16>,
        settle_ms: u64,
    ) -> Result<String>;

    fn snapshot(&self, udid: &str, include_private_views: bool) -> Result<DaemonSnapshotResult>;

    fn tap(
        &self,
        udid: &str,
        target: &str,
        settle: SettleMode,
        after_snapshot: bool,
    ) -> Result<String>;

    fn type_text(&self, udid: &str, target: Option<&str>, text: &str) -> Result<String>;

    fn swipe(
        &self,
        udid: &str,
        direction: Option<&str>,
        distance: f64,
        start: Option<(f64, f64)>,
        end: Option<(f64, f64)>,
        duration_ms: u64,
    ) -> Result<String>;

    fn button(&self, udid: &str, button: &str) -> Result<String>;

    fn key(&self, udid: &str, key: &str) -> Result<String>;

    fn open_url(&self, udid: &str, url: &str) -> Result<String>;

    fn settle(&self, udid: &str, mode: SettleMode) -> Result<String>;

    /// Capture a screenshot to `out_path`. `allow_blank` tells a live daemon to accept a
    /// near-uniform frame; the runner still classifies the saved PNG itself.
    fn screenshot(
        &self,
        udid: &str,
        out_path: &Path,
        settle_ms: u64,
        allow_blank: bool,
    ) -> Result<(PathBuf, usize)>;

    fn poll_interval(&self) -> Duration {
        Duration::from_millis(120)
    }

    fn recent_crashes(&self, app: Option<&str>) -> Result<Vec<crate::SymbolicatedCrashSummary>> {
        sim_recent_crashes(app, None, 30)
    }

    fn recent_error_logs(&self, udid: &str, app: Option<&str>) -> Result<Vec<String>> {
        sim_recent_logs(udid, app, 30)
    }

    /// What an `assert` step judges on screen: the tree, which elements a later layer covers,
    /// and the text OCR reads on a screenshot, as `xcloom sim assert` captures them.
    fn assert_view(&self, udid: &str, spec: &SimAssertSpec) -> Result<crate::SimAssertView>;
}

/// Judge a captured E2E frame: a near-uniform frame passes with `allow_blank`, or when the
/// accessibility tree (queried only in that case) shows rendered app UI.
fn e2e_frame_verdict(
    driver: &dyn E2eDriver,
    udid: &str,
    png: &[u8],
    allow_blank: bool,
) -> crate::capture::FrameContentVerdict {
    crate::capture::classify_frame_content(
        crate::capture::is_near_uniform_frame(png),
        allow_blank,
        || {
            driver
                .snapshot(udid, false)
                .is_ok_and(|s| crate::capture::is_app_ui_ready_tree(&s.snapshot, None))
        },
    )
}

/// Step-detail suffix saying why a near-uniform frame was accepted.
fn uniform_frame_note(verdict: crate::capture::FrameContentVerdict) -> &'static str {
    use crate::capture::FrameContentVerdict as V;
    match verdict {
        V::UniformWithAppUi => {
            "; near-uniform frame accepted: accessibility tree shows rendered app UI"
        }
        V::UniformAllowed => "; near-uniform frame accepted: allow_blank",
        V::Drawn | V::Blank => "",
    }
}

/// Live E2E driver speaking over `AF_UNIX` to the resident `xcloom sim daemon`.
pub struct DaemonE2eDriver {
    client: SimDaemonClient,
}

impl DaemonE2eDriver {
    pub fn new(client: SimDaemonClient) -> Self {
        Self { client }
    }
}

impl E2eDriver for DaemonE2eDriver {
    fn ensure_ready(&self) -> Result<()> {
        self.client.ensure_running()
    }

    fn launch(
        &self,
        udid: &str,
        bundle_id: &str,
        args: &[String],
        terminate_existing: bool,
        clear_state: bool,
        inspect: bool,
        inspect_port: Option<u16>,
        settle_ms: u64,
    ) -> Result<String> {
        let resp = self.client.call(&DaemonRequest::Launch {
            udid: udid.to_string(),
            bundle_id: bundle_id.to_string(),
            args: args.to_vec(),
            terminate_existing,
            clear_state,
            inspect,
            inspect_port,
            settle_ms,
        })?;
        if !resp.ok {
            bail!("{}", resp.error.unwrap_or_else(|| "launch failed".into()));
        }
        crate::daemon::protocol::verify_launch_state_cleared(clear_state, resp.launch.as_ref())?;
        Ok(resp
            .launch
            .map(|l| l.detail)
            .unwrap_or_else(|| format!("launched {bundle_id}")))
    }

    fn assert_view(&self, udid: &str, spec: &SimAssertSpec) -> Result<crate::SimAssertView> {
        crate::capture_sim_assert_view(udid, None, spec)
    }

    fn snapshot(&self, udid: &str, include_private_views: bool) -> Result<DaemonSnapshotResult> {
        let resp = self.client.call(&DaemonRequest::Snapshot {
            udid: udid.to_string(),
            display: None,
            include_private_views,
            inspect_bundle_id: None,
            inspect_port: None,
        })?;
        if !resp.ok {
            bail!("{}", resp.error.unwrap_or_else(|| "snapshot failed".into()));
        }
        resp.snapshot
            .ok_or_else(|| anyhow::anyhow!("daemon snapshot response missing payload"))
    }

    fn tap(
        &self,
        udid: &str,
        target: &str,
        settle: SettleMode,
        after_snapshot: bool,
    ) -> Result<String> {
        let resp = self.client.call(&DaemonRequest::Tap {
            udid: udid.to_string(),
            target: target.to_string(),
            settle,
            after_snapshot,
            display: None,
            include_private_views: false,
            inspect_bundle_id: None,
            first: false,
        })?;
        if !resp.ok {
            bail!("{}", resp.error.unwrap_or_else(|| "tap failed".into()));
        }
        Ok(resp
            .action
            .map(|a| format!("{} ({}, {}ms)", a.detail, a.driver, a.elapsed_ms))
            .unwrap_or_else(|| format!("tapped {target}")))
    }

    fn type_text(&self, udid: &str, target: Option<&str>, text: &str) -> Result<String> {
        let resp = self.client.call(&DaemonRequest::Type {
            udid: udid.to_string(),
            target: target.map(String::from),
            text: text.to_string(),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
            first: false,
        })?;
        if !resp.ok {
            bail!("{}", resp.error.unwrap_or_else(|| "type failed".into()));
        }
        Ok(resp
            .action
            .map(|a| a.detail)
            .unwrap_or_else(|| format!("typed {} chars", text.chars().count())))
    }

    fn swipe(
        &self,
        udid: &str,
        direction: Option<&str>,
        distance: f64,
        start: Option<(f64, f64)>,
        end: Option<(f64, f64)>,
        duration_ms: u64,
    ) -> Result<String> {
        let resp = self.client.call(&DaemonRequest::Swipe {
            udid: udid.to_string(),
            direction: direction.map(String::from),
            distance,
            start,
            end,
            duration_ms,
            settle: SettleMode::Stable {
                quiet_ms: 150,
                max_wait_ms: 1200,
            },
            after_snapshot: false,
            display: None,
            include_private_views: false,
        })?;
        if !resp.ok {
            bail!("{}", resp.error.unwrap_or_else(|| "swipe failed".into()));
        }
        Ok(resp
            .action
            .map(|a| a.detail)
            .unwrap_or_else(|| "swiped".into()))
    }

    fn button(&self, udid: &str, button: &str) -> Result<String> {
        let resp = self.client.call(&DaemonRequest::Button {
            udid: udid.to_string(),
            button: button.to_string(),
            settle: SettleMode::None,
        })?;
        if !resp.ok {
            bail!("{}", resp.error.unwrap_or_else(|| "button failed".into()));
        }
        Ok(resp
            .action
            .map(|a| a.detail)
            .unwrap_or_else(|| format!("pressed {button}")))
    }

    fn key(&self, udid: &str, key: &str) -> Result<String> {
        let resp = self.client.call(&DaemonRequest::Key {
            udid: udid.to_string(),
            key: key.to_string(),
            settle: SettleMode::None,
        })?;
        if !resp.ok {
            bail!("{}", resp.error.unwrap_or_else(|| "key failed".into()));
        }
        Ok(resp
            .action
            .map(|a| a.detail)
            .unwrap_or_else(|| format!("pressed key {key}")))
    }

    fn open_url(&self, udid: &str, url: &str) -> Result<String> {
        let resp = self.client.call(&DaemonRequest::OpenUrl {
            udid: udid.to_string(),
            url: url.to_string(),
        })?;
        if !resp.ok {
            bail!("{}", resp.error.unwrap_or_else(|| "open_url failed".into()));
        }
        Ok(resp
            .action
            .map(|a| a.detail)
            .unwrap_or_else(|| format!("opened {url}")))
    }

    fn settle(&self, udid: &str, mode: SettleMode) -> Result<String> {
        let resp = self.client.call(&DaemonRequest::Settle {
            udid: udid.to_string(),
            mode,
        })?;
        if !resp.ok {
            bail!("{}", resp.error.unwrap_or_else(|| "settle failed".into()));
        }
        let s = resp
            .settle
            .ok_or_else(|| anyhow::anyhow!("daemon settle response missing payload"))?;
        Ok(format!(
            "settled={} in {}ms ({} frames)",
            s.settled, s.waited_ms, s.frames_observed
        ))
    }

    fn screenshot(
        &self,
        udid: &str,
        out_path: &Path,
        settle_ms: u64,
        allow_blank: bool,
    ) -> Result<(PathBuf, usize)> {
        // Resident daemon may run with a different working directory than the CLI caller;
        // always transmit an absolute path over AF_UNIX.
        let abs_out = if out_path.is_absolute() {
            out_path.to_path_buf()
        } else {
            std::env::current_dir()
                .context("resolving current working directory for E2E screenshot")?
                .join(out_path)
        };
        let resp = self.client.call(&DaemonRequest::Screenshot {
            udid: udid.to_string(),
            out_path: abs_out,
            settle_ms,
            allow_blank,
        })?;
        if !resp.ok {
            bail!(
                "{}",
                resp.error.unwrap_or_else(|| "screenshot failed".into())
            );
        }
        let sc = resp
            .screenshot
            .ok_or_else(|| anyhow::anyhow!("daemon screenshot response missing payload"))?;
        Ok((sc.path, sc.bytes))
    }
}

/// Run a single E2E flow YAML file or a directory of flows over the resident simulator daemon.
pub fn run_e2e_path(path: &Path, opts: &E2eRunOptions) -> Result<E2eRunReport> {
    let sock = opts
        .daemon_socket
        .clone()
        .unwrap_or_else(default_daemon_socket_path);
    let client = SimDaemonClient::new(sock, default_daemon_idle_secs());
    let driver = DaemonE2eDriver::new(client);
    run_e2e_path_with_driver(path, opts, &driver)
}

/// Run a single E2E flow file or directory against any [`E2eDriver`].
pub fn run_e2e_path_with_driver(
    path: &Path,
    opts: &E2eRunOptions,
    driver: &dyn E2eDriver,
) -> Result<E2eRunReport> {
    let total_t0 = Instant::now();
    let conn_t0 = Instant::now();
    driver.ensure_ready()?;
    let daemon_connect_ms = conn_t0.elapsed().as_millis() as u64;

    let flow_files = discover_e2e_flow_files(path)?;
    let mut flows = Vec::with_capacity(flow_files.len());
    let mut total_steps = 0usize;

    for flow_path in &flow_files {
        let flow_start = Instant::now();
        let spec = match load_e2e_flow_file(flow_path) {
            Ok(s) => s,
            Err(err) => {
                flows.push(E2eFlowReport {
                    name: flow_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("flow")
                        .to_string(),
                    path: flow_path.clone(),
                    udid: opts.udid.clone().unwrap_or_else(|| "booted".into()),
                    ok: false,
                    startup_overhead_ms: flow_start.elapsed().as_millis() as u64,
                    elapsed_ms: flow_start.elapsed().as_millis() as u64,
                    steps_passed: 0,
                    steps_failed: 0,
                    steps: Vec::new(),
                    error: Some(format!("{err:#}")),
                });
                if opts.fail_fast {
                    break;
                }
                continue;
            }
        };
        let startup_overhead_ms = flow_start.elapsed().as_millis() as u64;
        let report = execute_flow_spec(
            &spec,
            flow_path,
            opts,
            driver,
            startup_overhead_ms,
            flow_start,
        );
        total_steps += report.steps.len();
        let failed = !report.ok;
        flows.push(report);
        if failed && opts.fail_fast {
            break;
        }
    }

    let passed_flows = flows.iter().filter(|f| f.ok).count();
    let failed_flows = flows.len().saturating_sub(passed_flows);
    let ok = failed_flows == 0;
    let elapsed_ms = total_t0.elapsed().as_millis() as u64;
    let summary = if ok {
        format!(
            "PASS: {passed_flows}/{} E2E flow(s) passed ({total_steps} steps, {}ms total, daemon_connect={}ms)",
            flows.len(),
            elapsed_ms,
            daemon_connect_ms
        )
    } else {
        format!(
            "FAIL: {failed_flows}/{} E2E flow(s) failed ({passed_flows} passed, {total_steps} steps, {}ms)",
            flows.len(),
            elapsed_ms
        )
    };

    Ok(E2eRunReport {
        ok,
        total_flows: flows.len(),
        passed_flows,
        failed_flows,
        total_steps,
        daemon_connect_ms,
        elapsed_ms,
        flows,
        summary,
    })
}

fn execute_flow_spec(
    spec: &E2eFlowSpec,
    flow_path: &Path,
    opts: &E2eRunOptions,
    driver: &dyn E2eDriver,
    startup_overhead_ms: u64,
    flow_start: Instant,
) -> E2eFlowReport {
    let udid = opts
        .udid
        .as_deref()
        .or(spec.udid.as_deref())
        .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("auto"))
        .unwrap_or("booted")
        .to_string();
    let flow_name = spec.name.clone().unwrap_or_else(|| {
        flow_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("flow")
            .to_string()
    });
    let mut visited = HashSet::new();
    let canonical = fs::canonicalize(flow_path).unwrap_or_else(|_| flow_path.to_path_buf());
    visited.insert(canonical);

    let flow_base_dir = flow_path.parent().unwrap_or_else(|| Path::new("."));
    let mut step_reports = Vec::new();
    let res = execute_steps(
        &spec.steps,
        flow_base_dir,
        opts.artifacts_dir.as_deref(),
        &udid,
        spec.app.as_deref(),
        opts.inspect || spec.inspect,
        spec.timeout_ms.unwrap_or(opts.default_timeout_ms),
        driver,
        &mut visited,
        &mut step_reports,
    );

    let steps_passed = step_reports.iter().filter(|s| s.ok).count();
    let steps_failed = step_reports.len().saturating_sub(steps_passed);
    let (ok, error) = match res {
        Ok(()) if steps_failed == 0 => (true, None),
        Ok(()) => (false, Some(format!("{steps_failed} step(s) failed"))),
        Err(e) => (false, Some(format!("{e:#}"))),
    };

    E2eFlowReport {
        name: flow_name,
        path: flow_path.to_path_buf(),
        udid,
        ok,
        startup_overhead_ms,
        elapsed_ms: flow_start.elapsed().as_millis() as u64,
        steps_passed,
        steps_failed,
        steps: step_reports,
        error,
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_steps(
    steps: &[E2eStep],
    base_dir: &Path,
    artifacts_dir: Option<&Path>,
    udid: &str,
    default_app: Option<&str>,
    default_inspect: bool,
    default_timeout_ms: u64,
    driver: &dyn E2eDriver,
    visited_flows: &mut HashSet<PathBuf>,
    out_reports: &mut Vec<E2eStepReport>,
) -> Result<()> {
    for step in steps {
        let step_index = out_reports.len();
        let st = Instant::now();
        let op = step.op_name().to_string();

        if let E2eStep::RunFlow(rel) = step {
            let prep = (|| -> Result<(PathBuf, PathBuf, E2eFlowSpec)> {
                let child_path = resolve_e2e_input_path(base_dir, Path::new(rel))?;
                let canon = fs::canonicalize(&child_path).unwrap_or_else(|_| child_path.clone());
                if !visited_flows.insert(canon.clone()) {
                    bail!("cyclic run_flow detected: {}", child_path.display());
                }
                match load_e2e_flow_file(&child_path) {
                    Ok(spec) => Ok((child_path, canon, spec)),
                    Err(err) => {
                        visited_flows.remove(&canon);
                        Err(err)
                    }
                }
            })();
            match prep {
                Ok((child_path, canon, child_spec)) => {
                    let res = execute_steps(
                        &child_spec.steps,
                        child_path.parent().unwrap_or(base_dir),
                        artifacts_dir,
                        udid,
                        child_spec.app.as_deref().or(default_app),
                        child_spec.inspect || default_inspect,
                        child_spec.timeout_ms.unwrap_or(default_timeout_ms),
                        driver,
                        visited_flows,
                        out_reports,
                    );
                    visited_flows.remove(&canon);
                    res?;
                    continue;
                }
                Err(err) => {
                    let msg = format!("{err:#}");
                    out_reports.push(E2eStepReport {
                        step_index,
                        op,
                        ok: false,
                        elapsed_ms: st.elapsed().as_millis() as u64,
                        detail: String::new(),
                        error: Some(msg.clone()),
                        diff: None,
                    });
                    return Err(anyhow::anyhow!("step #{step_index} failed: {msg}"));
                }
            }
        }

        let mut step_diff: Option<VisualDiffSummary> = None;
        let step_res: Result<String> = (|| -> Result<String> {
            match step {
                E2eStep::Launch(l) => {
                    let bid = l.bundle_id.as_deref().or(default_app).ok_or_else(|| {
                        anyhow::anyhow!("launch step missing bundle_id and flow `app:`")
                    })?;
                    driver.launch(
                        udid,
                        bid,
                        &l.args,
                        l.clear_state,
                        l.clear_state,
                        l.inspect || default_inspect,
                        l.inspect_port,
                        l.settle_ms.unwrap_or(800),
                    )
                }
                E2eStep::Relaunch(l) => {
                    let bid = l.bundle_id.as_deref().or(default_app).ok_or_else(|| {
                        anyhow::anyhow!("relaunch step missing bundle_id and flow `app:`")
                    })?;
                    driver.launch(
                        udid,
                        bid,
                        &l.args,
                        true,
                        l.clear_state,
                        l.inspect || default_inspect,
                        l.inspect_port,
                        l.settle_ms.unwrap_or(800),
                    )
                }
                E2eStep::Tap(t) => {
                    let sel = t.resolved_selector()?;
                    let settle = match t.settle.as_deref() {
                        Some(raw) if !raw.trim().is_empty() => parse_tap_settle_mode(raw)?,
                        _ => SettleMode::None,
                    };
                    match driver.tap(udid, &sel, settle, t.after_snapshot) {
                        Ok(detail) => Ok(detail),
                        Err(_) if t.optional => {
                            Ok(format!("skipped optional tap '{sel}' (not found)"))
                        }
                        Err(e) => Err(e),
                    }
                }
                E2eStep::Type(t) => driver.type_text(udid, t.target.as_deref(), &t.text),
                E2eStep::Swipe(sw) => driver.swipe(
                    udid,
                    sw.direction.as_deref(),
                    sw.distance,
                    sw.start.map(|p| (p[0], p[1])),
                    sw.end.map(|p| (p[0], p[1])),
                    sw.duration_ms,
                ),
                E2eStep::Scroll(sc) => {
                    if let Some(ref until_sel) = sc.until_visible {
                        let mut found_msg = None;
                        for attempt in 0..=sc.max_scrolls.max(1) {
                            let snap = driver.snapshot(udid, false)?;
                            if selector_visible(&snap.snapshot, until_sel) {
                                found_msg =
                                    Some(format!("found '{until_sel}' after {attempt} scroll(s)"));
                                break;
                            }
                            if attempt < sc.max_scrolls.max(1) {
                                let _ = driver.swipe(
                                    udid,
                                    Some(&sc.direction),
                                    sc.distance,
                                    None,
                                    None,
                                    320,
                                )?;
                            }
                        }
                        match found_msg {
                            Some(m) => Ok(m),
                            None => bail!(
                                "scroll until_visible '{until_sel}' not found after {} scrolls",
                                sc.max_scrolls
                            ),
                        }
                    } else {
                        driver.swipe(udid, Some(&sc.direction), sc.distance, None, None, 320)
                    }
                }
                E2eStep::Await(aw) => {
                    let timeout =
                        Duration::from_millis(aw.timeout_ms.unwrap_or(default_timeout_ms).max(100));
                    if aw.idle {
                        let mode = SettleMode::Stable {
                            quiet_ms: aw.quiet_ms.unwrap_or(150),
                            max_wait_ms: timeout.as_millis() as u64,
                        };
                        driver.settle(udid, mode)
                    } else if let Some(ref vis) = aw.visible {
                        let t0 = Instant::now();
                        let mut matched = false;
                        while t0.elapsed() < timeout {
                            if let Ok(snap) = driver.snapshot(udid, false)
                                && selector_visible(&snap.snapshot, vis)
                            {
                                matched = true;
                                break;
                            }
                            thread::sleep(driver.poll_interval());
                        }
                        if matched {
                            Ok(format!(
                                "visible '{vis}' after {}ms",
                                t0.elapsed().as_millis()
                            ))
                        } else {
                            bail!(
                                "timed out after {}ms awaiting visible '{vis}'",
                                timeout.as_millis()
                            )
                        }
                    } else if let Some(ref hid) = aw.hidden {
                        let t0 = Instant::now();
                        let mut gone = false;
                        while t0.elapsed() < timeout {
                            if let Ok(snap) = driver.snapshot(udid, false)
                                && !selector_visible(&snap.snapshot, hid)
                            {
                                gone = true;
                                break;
                            }
                            thread::sleep(driver.poll_interval());
                        }
                        if gone {
                            Ok(format!(
                                "hidden '{hid}' after {}ms",
                                t0.elapsed().as_millis()
                            ))
                        } else {
                            bail!(
                                "timed out after {}ms awaiting hidden '{hid}'",
                                timeout.as_millis()
                            )
                        }
                    } else {
                        bail!("await step has no condition")
                    }
                }
                E2eStep::Assert(a) => {
                    let spec = build_assert_spec(a);
                    if !spec.has_any_check() {
                        bail!("assert step specifies no checks");
                    }
                    let view = driver.assert_view(udid, &spec)?;
                    let crashes = if spec.no_crashes {
                        driver.recent_crashes(default_app)?
                    } else {
                        Vec::new()
                    };
                    let logs = if spec.no_error_logs {
                        driver.recent_error_logs(udid, default_app)?
                    } else {
                        Vec::new()
                    };
                    let rep = evaluate_sim_assertions_with(
                        udid,
                        &spec,
                        &SimAssertEvidence {
                            tree: view.tree.as_ref(),
                            occlusion: view.occlusion.as_ref(),
                            ocr: view.ocr.as_ref(),
                            crashes: &crashes,
                            error_logs: &logs,
                        },
                    );
                    if !rep.ok {
                        let failed_details: Vec<String> = rep
                            .checks
                            .iter()
                            .filter(|c| !c.passed)
                            .map(|c| format!("{}({}): {}", c.kind, c.target, c.detail))
                            .collect();
                        bail!("assertion failed: {}", failed_details.join("; "));
                    }
                    Ok(rep.summary)
                }
                E2eStep::Button(btn) => {
                    if btn.eq_ignore_ascii_case("back") {
                        // iOS has no hardware Back button: try navigation Back button, else left-edge swipe.
                        let nav_attempt = driver.tap(udid, "label:Back", SettleMode::None, false);
                        let detail = match nav_attempt {
                            Ok(d) => format!("back via nav button ({d})"),
                            Err(_) => {
                                let sw = driver.swipe(
                                    udid,
                                    None,
                                    240.0,
                                    Some((8.0, 400.0)),
                                    Some((260.0, 400.0)),
                                    280,
                                )?;
                                format!("back via left-edge swipe ({sw})")
                            }
                        };
                        Ok(detail)
                    } else {
                        driver.button(udid, btn)
                    }
                }
                E2eStep::Key(k) => driver.key(udid, k),
                E2eStep::OpenUrl(url) => driver.open_url(udid, url),
                E2eStep::Screenshot(sc) => {
                    let out_base = artifacts_dir.unwrap_or(base_dir);
                    let resolved = resolve_e2e_output_path(out_base, &sc.path)?;
                    let (saved, bytes) =
                        driver.screenshot(udid, &resolved, sc.settle_ms, sc.allow_blank)?;
                    let png_bytes = fs::read(&saved).with_context(|| {
                        format!("reading saved E2E screenshot {}", saved.display())
                    })?;
                    let verdict = e2e_frame_verdict(driver, udid, &png_bytes, sc.allow_blank);
                    if !verdict.accepted() {
                        bail!(
                            "screenshot '{}' is blank/uniform (at least 99.5% one color between 10% and 90% height) and the accessibility tree shows no rendered app UI; app drew no content within settle_ms={} (set `allow_blank: true` on this step for an intentionally solid-color screen)",
                            saved.display(),
                            sc.settle_ms
                        );
                    }
                    Ok(format!(
                        "wrote {} ({} KB){}",
                        saved.display(),
                        bytes / 1024,
                        uniform_frame_note(verdict)
                    ))
                }
                E2eStep::DiffUi(du) => {
                    let baseline_p = resolve_e2e_input_path(base_dir, &du.baseline)?;
                    let out_base = artifacts_dir.unwrap_or(base_dir);
                    let diff_out_p = match du.diff_out.as_ref() {
                        Some(p) => Some(resolve_e2e_output_path(out_base, p)?),
                        None => None,
                    };
                    let tmp_cand = std::env::temp_dir().join(format!(
                        "xcloom-e2e-diff-{}-{}-{step_index}.png",
                        std::process::id(),
                        DIFF_TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    ));
                    let _tmp_guard = TempFileCleanupGuard(tmp_cand.clone());
                    let _ = driver.screenshot(udid, &tmp_cand, 600, du.allow_blank)?;
                    let cand_bytes = fs::read(&tmp_cand).with_context(|| {
                        format!("reading captured screenshot {}", tmp_cand.display())
                    })?;
                    let verdict = e2e_frame_verdict(driver, udid, &cand_bytes, du.allow_blank);
                    if !verdict.accepted() {
                        bail!(
                            "diff_ui candidate screenshot is blank/uniform and the accessibility tree shows no rendered app UI; app drew no content before visual comparison (set `allow_blank: true` on this step for an intentionally solid-color screen)"
                        );
                    }
                    let base_bytes = fs::read(&baseline_p).with_context(|| {
                        format!("reading diff-ui baseline {}", baseline_p.display())
                    })?;
                    let (sum, diff_png) = compare_png_bytes(
                        &base_bytes,
                        &cand_bytes,
                        du.tolerance,
                        du.max_mismatch_pct,
                        diff_out_p.is_some(),
                    )?;
                    if let (Some(dp), Some(img)) = (diff_out_p.as_ref(), diff_png) {
                        if let Some(parent) = dp.parent().filter(|p| !p.as_os_str().is_empty()) {
                            fs::create_dir_all(parent)?;
                        }
                        fs::write(dp, img)?;
                    }
                    let mismatch_pct = sum.mismatch_pct;
                    let passed = sum.passed;
                    step_diff = Some(sum);
                    if !passed {
                        bail!(
                            "diff_ui mismatch {:.4}% > {:.4}% threshold (baseline={})",
                            mismatch_pct,
                            du.max_mismatch_pct,
                            baseline_p.display()
                        );
                    }
                    Ok(format!(
                        "diff_ui passed ({:.4}% mismatch <= {:.4}%){}",
                        mismatch_pct,
                        du.max_mismatch_pct,
                        uniform_frame_note(verdict)
                    ))
                }
                E2eStep::RunFlow(_) => unreachable!("handled above"),
            }
        })();

        let elapsed_ms = st.elapsed().as_millis() as u64;
        match step_res {
            Ok(detail) => {
                out_reports.push(E2eStepReport {
                    step_index,
                    op,
                    ok: true,
                    elapsed_ms,
                    detail,
                    error: None,
                    diff: step_diff,
                });
            }
            Err(err) => {
                let msg = format!("{err:#}");
                out_reports.push(E2eStepReport {
                    step_index,
                    op,
                    ok: false,
                    elapsed_ms,
                    detail: String::new(),
                    error: Some(msg.clone()),
                    diff: step_diff,
                });
                return Err(anyhow::anyhow!("step #{step_index} failed: {msg}"));
            }
        }
    }
    Ok(())
}

fn build_assert_spec(a: &E2eAssertStep) -> SimAssertSpec {
    let mut exists = a.exists.clone();
    if let Some(ref v) = a.visible {
        exists.push(v.clone());
    }
    let mut not_exists = a.not_exists.clone();
    if let Some(ref nv) = a.not_visible {
        not_exists.push(nv.clone());
    }
    SimAssertSpec {
        exists,
        not_exists,
        text_contains: a.text_contains.clone(),
        no_truncation: a.no_truncation,
        no_crashes: a.no_crashes,
        no_error_logs: a.no_error_logs,
        include_private_views: a.include_private_views,
        first: false,
        strict_coverage: a.strict_coverage,
    }
}

fn selector_visible(snap: &UiTreeSnapshot, selector: &str) -> bool {
    if crate::selector::first_match(selector, snap).is_some() {
        return true;
    }
    let trimmed = selector.trim();
    if !trimmed.contains(':') {
        return snap
            .elements
            .iter()
            .any(|el| el.label == trimmed || el.identifier == trimmed || el.value == trimmed);
    }
    false
}

static DIFF_TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct TempFileCleanupGuard(PathBuf);

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn parse_tap_settle_mode(raw: &str) -> Result<SettleMode> {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "none" => Ok(SettleMode::None),
        "first_change" | "first-change" => Ok(SettleMode::FirstChange { max_wait_ms: 1500 }),
        "stable" => Ok(SettleMode::Stable {
            quiet_ms: 150,
            max_wait_ms: 1500,
        }),
        _ => serde_json::from_str::<SettleMode>(trimmed).map_err(|_| {
            anyhow::anyhow!(
                "invalid tap settle mode '{trimmed}' (expected none, first_change, or stable)"
            )
        }),
    }
}

fn absolutize_base_dir_no_follow(base_dir: &Path, label: &str) -> Result<PathBuf> {
    if base_dir.to_string_lossy().contains('\0') {
        bail!("{label} must not contain NUL bytes");
    }
    let abs = if base_dir.as_os_str().is_empty() || base_dir == Path::new(".") {
        std::env::current_dir().context("resolving current working directory")?
    } else if base_dir.is_absolute() {
        base_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolving current working directory")?
            .join(base_dir)
    };
    crate::ux_explore::report::reject_symlink_components(&abs, label)?;
    Ok(abs)
}

/// Resolve an E2E output path (`screenshot` or `diff_ui.diff_out`) into a safe absolute path,
/// rejecting empty paths, NUL bytes, `..` traversal, and ANY symlinked ancestor/leaf component
/// (including dangling symlinks and symlinked `--artifacts-dir`, while allowing only macOS
/// `/tmp` and `/var` root aliases via `reject_symlink_components`).
pub(crate) fn resolve_e2e_output_path(base_dir: &Path, raw: &Path) -> Result<PathBuf> {
    let raw_str = raw.to_string_lossy();
    if raw_str.trim().is_empty() {
        bail!("E2E output path must not be empty");
    }
    if raw_str.contains('\0') {
        bail!("E2E output path must not contain NUL bytes");
    }
    if raw
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!(
            "E2E output path '{}' must not contain '..' traversal components",
            raw.display()
        );
    }
    if raw.is_absolute() {
        crate::ux_explore::report::reject_symlink_components(raw, "E2E output path")?;
        return Ok(raw.to_path_buf());
    }

    let abs_base = absolutize_base_dir_no_follow(base_dir, "E2E artifacts/base directory")?;
    let candidate = abs_base.join(raw);
    crate::ux_explore::report::reject_symlink_components(&candidate, "E2E output path")?;
    Ok(candidate)
}

fn resolve_e2e_input_path(base_dir: &Path, raw: &Path) -> Result<PathBuf> {
    let raw_str = raw.to_string_lossy();
    if raw_str.trim().is_empty() {
        bail!("E2E path must not be empty");
    }
    if raw_str.contains('\0') {
        bail!("E2E path must not contain NUL bytes");
    }
    if raw.is_absolute() {
        Ok(raw.to_path_buf())
    } else {
        let abs = if base_dir.as_os_str().is_empty() || base_dir == Path::new(".") {
            std::env::current_dir().context("resolving current working directory")?
        } else if base_dir.is_absolute() {
            base_dir.to_path_buf()
        } else {
            std::env::current_dir()
                .context("resolving current working directory")?
                .join(base_dir)
        };
        Ok(abs.join(raw))
    }
}

/// Render a human-readable summary of [`E2eRunReport`].
pub fn render_e2e_report_human(report: &E2eRunReport) -> String {
    let mut out = format!("{}\n", report.summary);
    for f in &report.flows {
        let status = if f.ok { "PASS" } else { "FAIL" };
        out.push_str(&format!(
            "\n[{status}] {} ({}, startup={}ms, total={}ms)\n",
            f.name,
            f.path.display(),
            f.startup_overhead_ms,
            f.elapsed_ms
        ));
        for s in &f.steps {
            let sm = if s.ok { "ok" } else { "FAIL" };
            let desc = if s.ok {
                s.detail.as_str()
            } else {
                s.error.as_deref().unwrap_or("failed")
            };
            out.push_str(&format!(
                "  #{:<2} {:<10} [{:<4}] {:>5}ms  {}\n",
                s.step_index + 1,
                s.op,
                sm,
                s.elapsed_ms,
                desc
            ));
        }
        if let Some(ref err) = f.error
            && f.steps.is_empty()
        {
            out.push_str(&format!("  error: {err}\n"));
        }
    }
    out
}
