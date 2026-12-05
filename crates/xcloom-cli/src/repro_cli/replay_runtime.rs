//! `replay-sim` runtime: signal cancellation, the background replay server, bounded
//! `simctl launch`, and evidence log waiting.

use super::*;
#[cfg(target_os = "macos")]
use anyhow::{bail, Context, Result};
#[cfg(target_os = "macos")]
use serde_json::{json, Value};
#[cfg(target_os = "macos")]
use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::fs;
#[cfg(target_os = "macos")]
use std::io::Read;
#[cfg(target_os = "macos")]
use std::os::unix::process::CommandExt;
#[cfg(target_os = "macos")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::{ExitStatus, Stdio};
#[cfg(target_os = "macos")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
#[cfg(target_os = "macos")]
use std::sync::{Arc, Condvar, Mutex};
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};
#[cfg(target_os = "macos")]
use xcloom_repro::{NetworkExchange, ReplayServer};
#[cfg(target_os = "macos")]
use xcloom_sim::detect_dyld_load_error;

#[cfg(unix)]
extern "C" fn repro_handle_cancel_signal(_sig: libc::c_int) {
    REPRO_SIGNAL_CANCELLED.store(true, Ordering::SeqCst);
}

pub(super) struct SignalCancelGuard {
    #[cfg(unix)]
    prev_int: libc::sighandler_t,
    #[cfg(unix)]
    prev_term: libc::sighandler_t,
}

impl SignalCancelGuard {
    pub(super) fn install() -> Self {
        REPRO_SIGNAL_CANCELLED.store(false, Ordering::SeqCst);
        #[cfg(unix)]
        unsafe {
            let handler = repro_handle_cancel_signal as *const () as libc::sighandler_t;
            let prev_int = libc::signal(libc::SIGINT, handler);
            let prev_term = libc::signal(libc::SIGTERM, handler);
            Self {
                prev_int,
                prev_term,
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }
}

impl Drop for SignalCancelGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _prev_i = libc::signal(libc::SIGINT, self.prev_int);
            let _prev_t = libc::signal(libc::SIGTERM, self.prev_term);
        }
        REPRO_SIGNAL_CANCELLED.store(false, Ordering::SeqCst);
    }
}

#[cfg(target_os = "macos")]
pub(super) fn is_replay_cancelled(cancel: &AtomicBool) -> bool {
    cancel.load(Ordering::SeqCst) || REPRO_SIGNAL_CANCELLED.load(Ordering::SeqCst)
}

#[cfg(target_os = "macos")]
pub(super) fn terminate_sim_app_best_effort(udid: &str, bundle_id: &str) {
    let _term = xcloom_core::simctl_runner::SimctlCommand::terminate(udid, bundle_id).output();
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
pub(super) struct ReplayServerSummary {
    pub(super) port: u16,
    pub(super) app_hits: usize,
    pub(super) app_misses: usize,
    pub(super) shim_probe_hits: usize,
    pub(super) shim_probe_misses: usize,
    pub(super) requests_served: usize,
    pub(super) observed: Vec<Value>,
}

#[cfg(target_os = "macos")]
pub(super) struct BackgroundReplayServer {
    addr: std::net::SocketAddr,
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    handle: Option<std::thread::JoinHandle<Result<ReplayServerSummary>>>,
}

#[cfg(target_os = "macos")]
impl BackgroundReplayServer {
    pub(super) fn start(exchanges: Vec<NetworkExchange>) -> Result<Self> {
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<std::net::SocketAddr>>(1);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let handle = std::thread::Builder::new()
            .name("xcloom-repro-http-replay".to_string())
            .spawn(move || -> Result<ReplayServerSummary> {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .context("building local tokio runtime for repro HTTP replay server")?;
                rt.block_on(async move {
                    let server = match ReplayServer::start(exchanges).await {
                        Ok(s) => s,
                        Err(err) => {
                            let _sent = ready_tx.send(Err(anyhow::anyhow!("{err:#}")));
                            return Err(err);
                        }
                    };
                    let addr = server.local_addr();
                    let _sent = ready_tx.send(Ok(addr));
                    let _stopped = stop_rx.await;

                    let app_hits = server.app_hit_count();
                    let app_misses = server.app_miss_count();
                    let shim_probe_hits = server.shim_probe_hit_count();
                    let shim_probe_misses = server.shim_probe_miss_count();
                    let observed: Vec<Value> = server
                        .observed_requests()
                        .into_iter()
                        .map(|obs| {
                            json!({
                                "method": obs.method,
                                "path_and_query": obs.path_and_query,
                                "matched": obs.matched,
                                "is_shim_probe": obs.is_shim_probe,
                            })
                        })
                        .collect();
                    server.shutdown().await;
                    Ok(ReplayServerSummary {
                        port: addr.port(),
                        app_hits,
                        app_misses,
                        shim_probe_hits,
                        shim_probe_misses,
                        requests_served: app_hits + app_misses,
                        observed,
                    })
                })
            })
            .context("spawning local HTTP replay server thread")?;

        let addr = ready_rx
            .recv_timeout(Duration::from_secs(10))
            .context("timed out starting local HTTP replay server")??;

        Ok(Self {
            addr,
            stop_tx: Some(stop_tx),
            handle: Some(handle),
        })
    }

    pub(super) fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    pub(super) fn shutdown(mut self) -> Result<ReplayServerSummary> {
        if let Some(tx) = self.stop_tx.take() {
            let _sent = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            match handle.join() {
                Ok(res) => res,
                Err(_) => bail!("local HTTP replay server thread panicked"),
            }
        } else {
            Ok(ReplayServerSummary {
                port: self.addr.port(),
                app_hits: 0,
                app_misses: 0,
                shim_probe_hits: 0,
                shim_probe_misses: 0,
                requests_served: 0,
                observed: Vec::new(),
            })
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for BackgroundReplayServer {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _sent = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _joined = handle.join();
        }
    }
}

#[cfg(target_os = "macos")]
pub(super) fn remove_stale_sqlite_sidecars_confined(
    container_root: &Path,
    sqlite_rels: &[PathBuf],
) -> Result<()> {
    for rel in sqlite_rels {
        let dst_db = container_root.join(rel);
        for suffix in ["-wal", "-shm"] {
            let mut os = dst_db.as_os_str().to_os_string();
            os.push(suffix);
            let sidecar = PathBuf::from(os);
            match fs::symlink_metadata(&sidecar) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("stat {}", sidecar.display())),
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        bail!(
                            "refusing to remove symlink SQLite sidecar inside container: {}",
                            sidecar.display()
                        );
                    }
                    if meta.is_file() {
                        fs::remove_file(&sidecar).with_context(|| {
                            format!("removing stale SQLite sidecar {}", sidecar.display())
                        })?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn run_simctl_launch_bounded(
    udid: &str,
    bundle_id: &str,
    simctl_env: &BTreeMap<String, String>,
    launch_args: &[String],
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<(u32, String, String)> {
    let mut runner = xcloom_core::simctl_runner::SimctlCommand::launch(udid, bundle_id);
    runner.args(launch_args).envs(simctl_env);
    let mut cmd = runner.to_command();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Isolate simctl in its own process group so timeout/SIGINT/MCP cancel tears down
    // the entire process tree cleanly with zero orphans.
    unsafe {
        cmd.pre_exec(|| {
            let _rc = libc::setpgid(0, 0);
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning xcrun simctl launch {udid} {bundle_id}"))?;
    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _read = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _read = pipe.read_to_end(&mut buf);
        }
        buf
    });

    let wait_pair: Arc<(Mutex<Option<std::io::Result<ExitStatus>>>, Condvar)> =
        Arc::new((Mutex::new(None), Condvar::new()));
    let waiter_pair = Arc::clone(&wait_pair);
    let waiter_handle = std::thread::spawn(move || {
        let res = child.wait();
        let (lock, cvar) = &*waiter_pair;
        if let Ok(mut slot) = lock.lock() {
            *slot = Some(res);
            cvar.notify_all();
        }
    });

    let (lock, cvar) = &*wait_pair;
    let mut timed_out = false;
    let mut cancelled = false;
    let mut exit_result: Option<std::io::Result<ExitStatus>> = None;

    {
        let mut guard = lock
            .lock()
            .map_err(|_| anyhow::anyhow!("simctl launch waiter mutex poisoned"))?;
        while guard.is_none() {
            if is_replay_cancelled(cancel) {
                cancelled = true;
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                timed_out = true;
                break;
            }
            let step = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(50));
            let (new_guard, _) = cvar
                .wait_timeout(guard, step)
                .map_err(|_| anyhow::anyhow!("simctl launch condvar wait poisoned"))?;
            guard = new_guard;
        }
        if !timed_out && !cancelled {
            exit_result = guard.take();
        }
    }

    if timed_out || cancelled {
        let raw_pid = child_pid as libc::pid_t;
        if raw_pid > 0 {
            unsafe {
                let _pg = libc::kill(-raw_pid, libc::SIGTERM);
                let _p = libc::kill(raw_pid, libc::SIGTERM);
            }
        }
        let grace_deadline = Instant::now() + Duration::from_secs(1);
        let mut exited_in_grace = false;
        if let Ok(mut guard) = lock.lock() {
            while guard.is_none() && Instant::now() < grace_deadline {
                let rem = grace_deadline.saturating_duration_since(Instant::now());
                match cvar.wait_timeout(guard, rem) {
                    Ok((ng, _)) => guard = ng,
                    Err(poisoned) => {
                        guard = poisoned.into_inner().0;
                        break;
                    }
                }
            }
            exited_in_grace = guard.is_some();
        }
        if !exited_in_grace && raw_pid > 0 {
            unsafe {
                let _pg = libc::kill(-raw_pid, libc::SIGKILL);
                let _p = libc::kill(raw_pid, libc::SIGKILL);
            }
        }
        terminate_sim_app_best_effort(udid, bundle_id);
        let _joined_waiter = waiter_handle.join();
        let _joined_out = stdout_handle.join();
        let _joined_err = stderr_handle.join();
        if cancelled {
            bail!("repro replay-sim canceled while launching {bundle_id} on {udid}");
        }
        bail!("timed out waiting for `xcrun simctl launch {udid} {bundle_id}`");
    }

    let _joined_waiter = waiter_handle.join();
    let stdout = String::from_utf8_lossy(&stdout_handle.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_handle.join().unwrap_or_default()).into_owned();

    if let Some(dyld_err) = detect_dyld_load_error(&stdout, &stderr) {
        terminate_sim_app_best_effort(udid, bundle_id);
        bail!(
            "dyld_sim failed to load injected libXCLoomReproShim.dylib for {bundle_id} on {udid}: {dyld_err}"
        );
    }

    let status = match exit_result {
        Some(Ok(st)) => st,
        Some(Err(err)) => return Err(err).context("waiting for xcrun simctl launch"),
        None => bail!("xcrun simctl launch exited without status"),
    };
    if !status.success() {
        bail!(
            "xcrun simctl launch {udid} {bundle_id} failed ({status}): stdout={} stderr={}",
            stdout.trim(),
            stderr.trim()
        );
    }

    let pid = parse_simctl_launch_pid(&stdout, bundle_id)?;
    Ok((pid, stdout, stderr))
}

#[cfg(target_os = "macos")]
pub(super) fn replay_ui_breadcrumbs_live(
    udid: &str,
    bundle_id: &str,
    breadcrumbs: &[xcloom_repro::UiBreadcrumb],
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<Value> {
    use xcloom_sim::act::{execute as execute_sim_act, SimActRequest, SimActVerb};

    let mut steps = Vec::with_capacity(breadcrumbs.len());
    let mut replayed = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;
    let mut prev_ts: Option<i64> = None;

    for (idx, bc) in breadcrumbs.iter().enumerate() {
        if is_replay_cancelled(cancel) {
            bail!("repro replay-sim canceled during breadcrumb replay at index {idx}");
        }
        if Instant::now() >= deadline {
            steps.push(json!({
                "index": idx,
                "kind": bc.kind,
                "target": bc.target,
                "status": "skipped",
                "reason": "deadline_elapsed",
            }));
            skipped += 1;
            continue;
        }
        if let Some(prev) = prev_ts {
            let delta_ms = (bc.timestamp_unix_ms - prev).clamp(0, 500) as u64;
            if delta_ms > 0 {
                let rem = deadline.saturating_duration_since(Instant::now());
                let wait = Duration::from_millis(delta_ms).min(rem);
                if !wait.is_zero() {
                    let gate = Mutex::new(false);
                    let cvar = Condvar::new();
                    if let Ok(guard) = gate.lock() {
                        let _ = cvar.wait_timeout(guard, wait);
                    };
                }
            }
        }
        prev_ts = Some(bc.timestamp_unix_ms);

        let kind_norm = bc.kind.trim().to_ascii_lowercase();
        let target_opt = (!bc.target.trim().is_empty()).then(|| bc.target.trim().to_string());
        let act_req = match kind_norm.as_str() {
            "tap" | "press" | "click" => Some(SimActRequest {
                udid: udid.to_string(),
                action: SimActVerb::Tap,
                target: target_opt,
                bundle_id: Some(bundle_id.to_string()),
                ..Default::default()
            }),
            "type" | "input" | "fill" | "set_value" => Some(SimActRequest {
                udid: udid.to_string(),
                action: SimActVerb::Type,
                target: target_opt,
                text: bc
                    .metadata
                    .get("text")
                    .or_else(|| bc.metadata.get("value"))
                    .cloned(),
                bundle_id: Some(bundle_id.to_string()),
                ..Default::default()
            }),
            "swipe" | "scroll" => Some(SimActRequest {
                udid: udid.to_string(),
                action: SimActVerb::Swipe,
                target: target_opt,
                direction: bc
                    .metadata
                    .get("direction")
                    .or_else(|| bc.metadata.get("dir"))
                    .cloned()
                    .or_else(|| Some("up".to_string())),
                bundle_id: Some(bundle_id.to_string()),
                ..Default::default()
            }),
            _ => None,
        };

        let Some(req) = act_req else {
            steps.push(json!({
                "index": idx,
                "kind": bc.kind,
                "target": bc.target,
                "status": "skipped",
                "reason": "non_interactive_breadcrumb",
            }));
            skipped += 1;
            continue;
        };

        match execute_sim_act(&req) {
            Ok(rep) if rep.ok => {
                replayed += 1;
                steps.push(json!({
                    "index": idx,
                    "kind": bc.kind,
                    "target": bc.target,
                    "status": "replayed",
                }));
            }
            Ok(rep) => {
                failed += 1;
                let err_detail = if rep.detail.trim().is_empty() {
                    "sim act returned ok=false".to_string()
                } else {
                    rep.detail
                };
                steps.push(json!({
                    "index": idx,
                    "kind": bc.kind,
                    "target": bc.target,
                    "status": "failed",
                    "error": err_detail,
                }));
            }
            Err(err) => {
                failed += 1;
                steps.push(json!({
                    "index": idx,
                    "kind": bc.kind,
                    "target": bc.target,
                    "status": "failed",
                    "error": format!("{err:#}"),
                }));
            }
        }
    }

    Ok(json!({
        "enabled": true,
        "total": breadcrumbs.len(),
        "replayed": replayed,
        "skipped": skipped,
        "failed": failed,
        "steps": steps,
    }))
}

#[cfg(target_os = "macos")]
pub(super) fn wait_for_repro_evidence_log(
    log_path: &Path,
    expected_pid: u32,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<Value> {
    let gate = Mutex::new(false);
    let cvar = Condvar::new();

    loop {
        if let Ok(raw) = fs::read_to_string(log_path) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || !trimmed.ends_with('}') {
                    continue;
                }
                if let Ok(val) = serde_json::from_str::<Value>(trimmed)
                    && val.get("event").and_then(Value::as_str) == Some("repro_shim_init")
                {
                    return Ok(val);
                }
            }
        }
        if is_replay_cancelled(cancel) {
            bail!(
                "repro replay-sim canceled while awaiting runtime evidence at {} (launched_pid={expected_pid})",
                log_path.display()
            );
        }
        let now = Instant::now();
        if now >= deadline {
            bail!(
                "libXCLoomReproShim.dylib did not emit `repro_shim_init` JSONL evidence at {} before timeout (launched_pid={expected_pid}; dyld_sim may have failed to load the injected shim)",
                log_path.display()
            );
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(50));
        let guard = gate
            .lock()
            .map_err(|_| anyhow::anyhow!("evidence wait mutex poisoned"))?;
        let (_g, _) = cvar
            .wait_timeout(guard, step)
            .map_err(|_| anyhow::anyhow!("evidence wait condvar poisoned"))?;
    }
}
