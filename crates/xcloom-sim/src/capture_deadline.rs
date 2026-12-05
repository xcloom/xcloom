//! Bounds on one `sim screenshot`: the target must be `Booted` before anything touches it, and the
//! whole capture runs under a deadline. A shut-down simulator otherwise leaves the capture waiting
//! on frames that never arrive.
//!
//! Files are written to temporary siblings and renamed into place only when the capture finished
//! in time, so a timed-out capture never leaves a new file behind and never reports an old one.

use super::{SimScreenshotReport, SimScreenshotRequest};
use crate::boot::{self, SimulatorDevice};
use anyhow::Result;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

/// Error code: the screenshot target is not running.
pub const SIMULATOR_NOT_BOOTED: &str = "simulator_not_booted";
/// Error code: the screenshot did not finish before its deadline.
pub const SCREENSHOT_TIMEOUT: &str = "screenshot_timeout";
/// Overrides the screenshot deadline in milliseconds (a request's `timeout_ms` wins).
pub const ENV_SCREENSHOT_TIMEOUT_MS: &str = "XCLOOM_SIM_SCREENSHOT_TIMEOUT_MS";

const BASE_DEADLINE: Duration = Duration::from_secs(45);
/// How often a running capture re-checks that its simulator is still `Booted`.
const STATE_POLL: Duration = Duration::from_secs(3);
const INSTALL_ALLOWANCE: Duration = Duration::from_secs(60);
/// Longest wait for one `simctl list` before the capture (the check that the target is booted).
const PRECHECK_LIST_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest wait for one `simctl list` while a capture runs; a probe that times out tells
/// nothing, and the capture deadline still ends the wait.
const PROBE_LIST_TIMEOUT: Duration = Duration::from_secs(10);

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

/// A screenshot failure with a stable code. It travels through the simulator daemon as text
/// (`"<code>: <message>"`), so [`SimScreenshotError::from_error`] also recognises that form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimScreenshotError {
    pub code: &'static str,
    pub udid: String,
    pub state: Option<String>,
    pub message: String,
}

impl fmt::Display for SimScreenshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for SimScreenshotError {}

impl SimScreenshotError {
    pub fn not_booted(dev: &SimulatorDevice) -> Self {
        Self {
            code: SIMULATOR_NOT_BOOTED,
            udid: dev.udid.clone(),
            state: Some(dev.state.clone()),
            message: format!(
                "simulator '{}' ({}) is {}, not Booted; boot it (`sim-boot {}` or `xcloom sim boot {}`) or lease one with `xcloom sim lease`",
                dev.name, dev.udid, dev.state, dev.udid, dev.udid
            ),
        }
    }

    fn timed_out(udid: &str, deadline: Duration) -> Self {
        Self {
            code: SCREENSHOT_TIMEOUT,
            udid: udid.to_string(),
            state: Some("Booted".to_string()),
            message: format!(
                "screenshot of simulator {udid} did not finish within {}s; no file was written. Raise the limit with {ENV_SCREENSHOT_TIMEOUT_MS} or `timeout_ms`",
                deadline.as_secs()
            ),
        }
    }

    /// The screenshot error inside `err`, either as the typed error or as the
    /// `"<code>: <message>"` text the daemon returns.
    pub fn from_error(err: &anyhow::Error) -> Option<Self> {
        if let Some(e) = err.downcast_ref::<Self>() {
            return Some(e.clone());
        }
        let text = format!("{err:#}");
        [SIMULATOR_NOT_BOOTED, SCREENSHOT_TIMEOUT]
            .into_iter()
            .find_map(|code| {
                let at = text.find(&format!("{code}: "))?;
                Some(Self {
                    code,
                    udid: String::new(),
                    state: None,
                    message: text[at + code.len() + 2..].to_string(),
                })
            })
    }
}

/// Deadline for the whole capture: `timeout_ms`, else `XCLOOM_SIM_SCREENSHOT_TIMEOUT_MS`, else
/// 45 s plus the settle budget per display, `min_wait_ms`, and 60 s when installing.
pub fn screenshot_deadline(req: &SimScreenshotRequest) -> Duration {
    let env = std::env::var(ENV_SCREENSHOT_TIMEOUT_MS).ok();
    screenshot_deadline_with(req, env.as_deref())
}

pub(crate) fn screenshot_deadline_with(req: &SimScreenshotRequest, env: Option<&str>) -> Duration {
    let explicit = req.timeout_ms.or_else(|| {
        env.and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|ms| *ms > 0)
    });
    if let Some(ms) = explicit {
        return Duration::from_millis(ms.max(1));
    }
    let settle = req
        .settle_ms
        .unwrap_or(crate::capture::LAUNCH_SCREENSHOT_SETTLE_MS);
    let displays = if req.duo_both { 3 } else { 2 };
    BASE_DEADLINE
        + Duration::from_millis(settle.saturating_mul(displays))
        + Duration::from_millis(req.min_wait_ms.unwrap_or(0))
        + if req.install.is_some() {
            INSTALL_ALLOWANCE
        } else {
            Duration::ZERO
        }
}

/// Resolve the screenshot target and require that it is `Booted`. An implicit target (empty or
/// `booted`) keeps its own errors (none booted, several booted); a named one that is not running
/// fails with [`SIMULATOR_NOT_BOOTED`].
pub fn require_booted_screenshot_target(udid_or_name: &str) -> Result<SimulatorDevice> {
    let q = udid_or_name.trim();
    if q.is_empty() || q.eq_ignore_ascii_case("booted") {
        return boot::resolve_target_device_bounded(q, true, PRECHECK_LIST_TIMEOUT);
    }
    ensure_booted(boot::resolve_target_device_bounded(
        q,
        false,
        PRECHECK_LIST_TIMEOUT,
    )?)
}

pub(crate) fn ensure_booted(dev: SimulatorDevice) -> Result<SimulatorDevice> {
    if !dev.state.eq_ignore_ascii_case("Booted") {
        return Err(SimScreenshotError::not_booted(&dev).into());
    }
    Ok(dev)
}

/// Run the one-shot screenshot flow described by [`SimScreenshotRequest`] on a `Booted`
/// simulator, under [`screenshot_deadline`].
pub fn capture_sim_screenshot(req: &SimScreenshotRequest) -> Result<SimScreenshotReport> {
    let device = require_booted_screenshot_target(&req.udid)?;
    capture_sim_screenshot_for_device(device, req)
}

/// [`capture_sim_screenshot`] for a target the caller already resolved and found `Booted`.
pub fn capture_sim_screenshot_for_device(
    device: SimulatorDevice,
    req: &SimScreenshotRequest,
) -> Result<SimScreenshotReport> {
    let udid = device.udid.clone();
    let probe_udid = udid.clone();
    run_bounded(
        req,
        &udid,
        screenshot_deadline(req),
        move |staged| super::capture_sim_screenshot_unbounded(staged, device),
        move || boot::resolve_target_device_bounded(&probe_udid, false, PROBE_LIST_TIMEOUT).ok(),
    )
}

fn stage_path(final_path: &Path) -> PathBuf {
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = final_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("shot.png");
    final_path.with_file_name(format!(
        ".{name}.xcloom-{}-{seq}.tmp.png",
        std::process::id()
    ))
}

/// Run `capture` on a worker thread with the output paths swapped for temporary siblings, wait at
/// most `deadline`, then move the files into place. While waiting, the target is probed every
/// [`STATE_POLL`]; a simulator that left `Booted` ends the capture with `simulator_not_booted`.
pub(crate) fn run_bounded<F, P>(
    req: &SimScreenshotRequest,
    udid: &str,
    deadline: Duration,
    capture: F,
    probe_device: P,
) -> Result<SimScreenshotReport>
where
    F: FnOnce(&SimScreenshotRequest) -> Result<SimScreenshotReport> + Send + 'static,
    P: FnMut() -> Option<SimulatorDevice>,
{
    run_bounded_polling(req, udid, deadline, STATE_POLL, capture, probe_device)
}

pub(crate) fn run_bounded_polling<F, P>(
    req: &SimScreenshotRequest,
    udid: &str,
    deadline: Duration,
    poll: Duration,
    capture: F,
    mut probe_device: P,
) -> Result<SimScreenshotReport>
where
    F: FnOnce(&SimScreenshotRequest) -> Result<SimScreenshotReport> + Send + 'static,
    P: FnMut() -> Option<SimulatorDevice>,
{
    let final_out = req.out.clone();
    let final_inner = req.duo_both.then(|| {
        req.inner_out
            .clone()
            .unwrap_or_else(|| super::derive_duo_inner_screenshot_path(&req.out))
    });
    let mut staged = req.clone();
    staged.out = stage_path(&final_out);
    staged.inner_out = final_inner.as_deref().map(stage_path);
    let temps: Vec<PathBuf> = std::iter::once(staged.out.clone())
        .chain(staged.inner_out.clone())
        .collect();

    let abandoned = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let worker_abandoned = Arc::clone(&abandoned);
    let worker_temps = temps.clone();
    std::thread::Builder::new()
        .name("xcloom-sim-screenshot".to_string())
        .spawn(move || {
            let res = capture(&staged);
            if worker_abandoned.load(Ordering::Acquire) {
                remove_all(&worker_temps);
            }
            let _ = tx.send(res);
        })
        .map_err(|e| anyhow::anyhow!("spawning screenshot worker: {e}"))?;

    let started = std::time::Instant::now();
    let outcome = loop {
        let left = deadline.saturating_sub(started.elapsed());
        match rx.recv_timeout(left.min(poll)) {
            Err(mpsc::RecvTimeoutError::Timeout) if left > poll => {
                if let Some(dev) = probe_device()
                    && !dev.state.eq_ignore_ascii_case("Booted")
                {
                    abandoned.store(true, Ordering::Release);
                    remove_all(&temps);
                    return Err(SimScreenshotError::not_booted(&dev).into());
                }
            }
            other => break other,
        }
    };
    match outcome {
        Ok(Ok(mut report)) => {
            std::fs::rename(&temps[0], &final_out).map_err(|e| {
                remove_all(&temps);
                anyhow::anyhow!("moving screenshot into {}: {e}", final_out.display())
            })?;
            report.path = std::path::absolute(&final_out).unwrap_or(final_out);
            if let (Some(tmp), Some(inner)) = (temps.get(1), final_inner) {
                std::fs::rename(tmp, &inner).map_err(|e| {
                    remove_all(&temps);
                    anyhow::anyhow!("moving inner screenshot into {}: {e}", inner.display())
                })?;
                report.inner_path = Some(std::path::absolute(&inner).unwrap_or(inner));
            }
            Ok(report)
        }
        Ok(Err(err)) => {
            remove_all(&temps);
            Err(err)
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            abandoned.store(true, Ordering::Release);
            remove_all(&temps);
            match probe_device() {
                Some(dev) if !dev.state.eq_ignore_ascii_case("Booted") => {
                    Err(SimScreenshotError::not_booted(&dev).into())
                }
                _ => Err(SimScreenshotError::timed_out(udid, deadline).into()),
            }
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            remove_all(&temps);
            Err(anyhow::anyhow!(
                "screenshot worker for {udid} stopped without a result"
            ))
        }
    }
}

fn remove_all(paths: &[PathBuf]) {
    for p in paths {
        let _ = std::fs::remove_file(p);
    }
}

#[cfg(test)]
#[path = "capture_deadline_tests.rs"]
mod tests;
