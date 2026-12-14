//! Stdio JSON-RPC transport, concurrent `tools/call` execution, progress heartbeats,
//! cancellation, timeouts, and cooperative `record_clip` teardown.

use super::{
    classify_message, dispatch_tool_with_cancel, exe_stamp, finish_tool_result, mcp_tools_schema,
    parse_error, registry, rpc_error, rpc_result, tool_call_result, Incoming, McpProfile,
    TOOL_FAILED_CODE,
};
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};

/// Runtime limits for tool calls, read from the environment.
#[derive(Clone, Copy, Debug)]
pub(super) struct RuntimeConfig {
    /// `XCLOOM_MCP_TOOL_TIMEOUT_SECS` (seconds, fractions allowed; `0` disables).
    /// Default: 2 hours, enough for an archive plus TestFlight processing.
    pub(super) tool_timeout: Option<Duration>,
    /// `XCLOOM_MCP_PROGRESS_INTERVAL_MS`: heartbeat period for `notifications/progress`
    /// (default 5000 ms, minimum 10 ms).
    pub(super) progress_interval: Duration,
}

impl RuntimeConfig {
    fn from_env() -> Self {
        let timeout = std::env::var("XCLOOM_MCP_TOOL_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(7200.0);
        let interval_ms = std::env::var("XCLOOM_MCP_PROGRESS_INTERVAL_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(5000)
            .max(10);
        RuntimeConfig {
            tool_timeout: (timeout > 0.0).then(|| Duration::from_secs_f64(timeout)),
            progress_interval: Duration::from_millis(interval_ms),
        }
    }
}

/// In-flight `tools/call` requests by id, each with its cancel switch.
pub(super) type InFlight = Arc<Mutex<HashMap<String, watch::Sender<bool>>>>;

pub(super) fn id_key(id: &Value) -> String {
    id.to_string()
}

async fn wait_cancelled(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            // Sender dropped without cancelling: never resolves.
            std::future::pending::<()>().await;
        }
    }
}

pub(super) struct CallContext {
    pub(super) tx: mpsc::UnboundedSender<registry::WithRuns<Value>>,
    pub(super) inflight: InFlight,
    /// Tool runs whose blocking thread has not returned yet (including abandoned ones).
    pub(super) busy_workers: Arc<AtomicUsize>,
    pub(super) cfg: RuntimeConfig,
}

impl CallContext {
    fn send(&self, msg: Value) {
        let _ = self.tx.send((msg, Vec::new()));
    }

    fn progress(&self, token: &Value, tick: usize, message: String) {
        self.send(json!({
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": {"progressToken": token, "progress": tick, "message": message}
        }));
    }

    fn heartbeat(
        self: &Arc<Self>,
        token: Value,
        label: String,
        started: tokio::time::Instant,
        ticks: Arc<AtomicUsize>,
    ) -> tokio::task::JoinHandle<()> {
        let ctx = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(ctx.cfg.progress_interval);
            loop {
                ticker.tick().await;
                let n = ticks.fetch_add(1, Ordering::Relaxed);
                ctx.progress(
                    &token,
                    n,
                    format!(
                        "{label} running for {:.1}s",
                        started.elapsed().as_secs_f64()
                    ),
                );
            }
        })
    }

    fn take_inflight(&self, key: &str) -> Option<watch::Sender<bool>> {
        self.inflight.lock().ok().and_then(|mut m| m.remove(key))
    }

    fn emit_canvas_warning(&self, warn: &str) {
        eprintln!("xcloom_canvas: warning: {warn}");
        self.send(json!({
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {
                "level": "warning",
                "logger": "xcloom_canvas",
                "data": warn,
            }
        }));
    }
}

pub(super) struct ToolCallRequest {
    pub(super) id: Value,
    pub(super) name: String,
    pub(super) args: Value,
    pub(super) progress_token: Option<Value>,
}

async fn wait_tool_timeout(limit: Option<Duration>) {
    match limit {
        Some(d) => {
            let _ = tokio::time::timeout(d, std::future::pending::<()>()).await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Runs one `tools/call` off the reader loop:
/// - the tool runs on a blocking-pool thread (many tools do synchronous work), so the
///   reader keeps answering `ping`, `tools/list`, and cancellations;
/// - `notifications/progress` heartbeats are sent while it runs if a progress token was given;
/// - cancellation drops the tool's future at its next await point and suppresses the
///   response; synchronous work that cannot be interrupted finishes in the background;
/// - after the timeout the client gets an `isError` result and the call is cancelled.
async fn run_tool_call(
    ctx: Arc<CallContext>,
    req: ToolCallRequest,
    cancel_rx: watch::Receiver<bool>,
) {
    let is_record_clip = registry::find_tool(&req.name)
        .and_then(|spec| spec.record_clip_action)
        .is_some_and(|act| req.args["action"].as_str() == Some(act));
    if is_record_clip {
        run_canvas_record_clip_tool_call(ctx, req, cancel_rx).await;
        return;
    }
    let ToolCallRequest {
        id,
        name,
        args,
        progress_token,
    } = req;
    let key = id_key(&id);
    let progress_label = {
        let mut details = Vec::new();
        for key in ["action", "scheme"] {
            if let Some(value) = args[key].as_str().filter(|v| !v.is_empty()) {
                details.push(format!("{key}={value}"));
            }
        }
        if args["local"].as_bool() == Some(true) {
            details.push("local".to_string());
        }
        if details.is_empty() {
            name.clone()
        } else {
            format!("{name} ({})", details.join(", "))
        }
    };
    let call_started = tokio::time::Instant::now();
    let progress_ticks = Arc::new(AtomicUsize::new(0));
    let heartbeat = progress_token.clone().map(|token| {
        ctx.heartbeat(
            token,
            progress_label.clone(),
            call_started,
            progress_ticks.clone(),
        )
    });

    let (done_tx, done_rx) = oneshot::channel::<Result<registry::WithRuns<String>>>();
    let handle = tokio::runtime::Handle::current();
    let worker_cancel = cancel_rx.clone();
    let worker_name = name.clone();
    let worker_args = args.clone();
    let worker_cancel_ctx = crate::matrix_cli::ParallelCancelContext::new();
    let busy = ctx.busy_workers.clone();
    busy.fetch_add(1, Ordering::SeqCst);
    tokio::task::spawn_blocking(move || {
        let out = handle.block_on(async move {
            let res = {
                tokio::select! {
                    r = Box::pin(dispatch_tool_with_cancel(&worker_name, worker_args, worker_cancel_ctx.clone())) => Some(r),
                    _ = wait_cancelled(worker_cancel) => {
                        worker_cancel_ctx.cancel();
                        None
                    }
                }
            };
            if res.is_none() {
                worker_cancel_ctx.wait_workers_idle().await;
            }
            res
        });
        busy.fetch_sub(1, Ordering::SeqCst);
        if let Some(r) = out {
            let _ = done_tx.send(r);
        }
    });

    let outcome: Option<Result<registry::WithRuns<String>>> = tokio::select! {
        r = done_rx => Some(r.unwrap_or_else(|_| Err(anyhow::anyhow!("{name} stopped without a result")))),
        _ = wait_cancelled(cancel_rx) => None,
        _ = wait_tool_timeout(ctx.cfg.tool_timeout) => {
            let secs = ctx.cfg.tool_timeout.map(|d| d.as_secs_f64()).unwrap_or(0.0);
            Some(Err(anyhow::anyhow!(
                "{name} timed out after {secs}s (raise XCLOOM_MCP_TOOL_TIMEOUT_SECS, or 0 for no limit)"
            )))
        }
    };

    if let Some(hb) = heartbeat {
        hb.abort();
        let _ = hb.await;
    }
    // Whoever removes the entry owns the request: a cancellation removes it first and
    // the response is dropped; otherwise remove it, stop the worker, and answer.
    let Some(cancel_tx) = ctx.take_inflight(&key) else {
        return;
    };
    let _ = cancel_tx.send(true);
    if let Some(res) = outcome {
        if let Some(token) = progress_token {
            let n = progress_ticks.load(Ordering::Relaxed);
            ctx.progress(
                &token,
                n,
                format!(
                    "{progress_label} completed in {:.1}s",
                    call_started.elapsed().as_secs_f64()
                ),
            );
        }
        let (res, runs) = match res {
            Ok((text, runs)) => (Ok(text), runs),
            Err(err) => (Err(err), Vec::new()),
        };
        let err_code = res
            .as_ref()
            .err()
            .map(|err| crate::output::error_code(err).to_owned());
        let result_val = finish_tool_result(&name, &args, res);
        let is_error = result_val["isError"].as_bool().unwrap_or(false);
        crate::telemetry::spawn_mcp_tool_telemetry(
            &name,
            call_started.elapsed(),
            is_error,
            is_error.then_some(err_code.as_deref().unwrap_or(TOOL_FAILED_CODE)),
        );
        let _ = ctx.tx.send((rpc_result(id, result_val), runs));
    }
}

fn lock_warning_from_record_err(err: &anyhow::Error) -> Option<String> {
    let msg = format!("{err:#}");
    if msg.contains("recording lock") || msg.contains("recover with:") {
        Some(msg)
    } else {
        None
    }
}

/// Dedicated MCP runner for `xcloom_canvas` `action: "record_clip"` that waits boundedly for
/// cooperative `SIGINT`-first teardown on `notifications/cancelled` or timeout and surfaces any
/// simulator recording-lock warning + recovery command instead of silently dropping it.
async fn run_canvas_record_clip_tool_call(
    ctx: Arc<CallContext>,
    req: ToolCallRequest,
    cancel_rx: watch::Receiver<bool>,
) {
    run_canvas_record_clip_tool_call_with_runner(
        ctx,
        req,
        cancel_rx,
        Duration::from_secs(10),
        |worker_args, cancel| crate::canvas_cli::run_mcp_canvas_with_cancel(&worker_args, &cancel),
    )
    .await;
}

pub(super) async fn run_canvas_record_clip_tool_call_with_runner<F>(
    ctx: Arc<CallContext>,
    req: ToolCallRequest,
    cancel_rx: watch::Receiver<bool>,
    teardown_grace: Duration,
    runner: F,
) where
    F: FnOnce(Value, xcloom_canvas::MotionRecordCancel) -> Result<String> + Send + 'static,
{
    let ToolCallRequest {
        id,
        name,
        args,
        progress_token,
    } = req;
    let key = id_key(&id);
    let heartbeat = progress_token.map(|token| {
        ctx.heartbeat(
            token,
            name.clone(),
            tokio::time::Instant::now(),
            Arc::new(AtomicUsize::new(0)),
        )
    });

    let record_cancel = xcloom_canvas::MotionRecordCancel::new();
    let worker_cancel = record_cancel.clone();
    let worker_args = args.clone();
    let busy = ctx.busy_workers.clone();
    busy.fetch_add(1, Ordering::SeqCst);
    let mut worker_handle = tokio::task::spawn_blocking(move || {
        let res = runner(worker_args, worker_cancel);
        busy.fetch_sub(1, Ordering::SeqCst);
        res
    });

    enum RecordCallEvent {
        Done(Result<String>),
        Cancelled,
        TimedOut,
    }

    let event = tokio::select! {
        res = &mut worker_handle => {
            let out = match res {
                Ok(r) => r,
                Err(e) => Err(anyhow::anyhow!("{name} worker panicked: {e}")),
            };
            RecordCallEvent::Done(out)
        }
        _ = wait_cancelled(cancel_rx) => RecordCallEvent::Cancelled,
        _ = wait_tool_timeout(ctx.cfg.tool_timeout) => RecordCallEvent::TimedOut,
    };

    if let Some(hb) = heartbeat {
        hb.abort();
        let _ = hb.await;
    }

    match event {
        RecordCallEvent::Done(res) => {
            let Some(cancel_tx) = ctx.take_inflight(&key) else {
                return;
            };
            let _ = cancel_tx.send(true);
            ctx.send(rpc_result(id, finish_tool_result(&name, &args, res)));
        }
        RecordCallEvent::Cancelled => {
            record_cancel.cancel();
            let warning_msg = match tokio::time::timeout(teardown_grace, &mut worker_handle).await {
                Ok(Ok(Err(err))) => lock_warning_from_record_err(&err),
                Ok(Ok(Ok(_))) => None,
                Ok(Err(join_err)) => Some(format!(
                    "{name} record_clip worker panicked during cancellation ({join_err}); {}",
                    xcloom_canvas::format_lock_recovery_hint(args["udid"].as_str())
                )),
                Err(_) => Some(format!(
                    "{name} record_clip teardown did not finish within {:.1}s after cancellation; {}",
                    teardown_grace.as_secs_f64(),
                    xcloom_canvas::format_lock_recovery_hint(args["udid"].as_str())
                )),
            };
            if let Some(warn) = warning_msg {
                ctx.emit_canvas_warning(&warn);
            }
            if let Some(cancel_tx) = ctx.take_inflight(&key) {
                let _ = cancel_tx.send(true);
            }
        }
        RecordCallEvent::TimedOut => {
            let secs = ctx.cfg.tool_timeout.map(|d| d.as_secs_f64()).unwrap_or(0.0);
            record_cancel.cancel();
            let still_ours = ctx.take_inflight(&key);
            let worker_outcome = tokio::time::timeout(teardown_grace, &mut worker_handle).await;
            let Some(cancel_tx) = still_ours else {
                // Concurrent cancellation already took ownership of `id`; still emit any lock warning.
                let warn_opt = match worker_outcome {
                    Ok(Ok(Err(err))) => lock_warning_from_record_err(&err),
                    Ok(Ok(Ok(_))) => None,
                    _ => Some(xcloom_canvas::format_lock_recovery_hint(
                        args["udid"].as_str(),
                    )),
                };
                if let Some(warn) = warn_opt {
                    ctx.emit_canvas_warning(&warn);
                }
                return;
            };
            let _ = cancel_tx.send(true);
            let detail = match worker_outcome {
                Ok(Ok(Err(err))) => {
                    if let Some(warn) = lock_warning_from_record_err(&err) {
                        eprintln!("xcloom_canvas: warning: {warn}");
                        format!(": {warn}")
                    } else {
                        format!(": {err:#}")
                    }
                }
                Ok(Ok(Ok(_))) => String::new(),
                Ok(Err(join_err)) => {
                    let hint = xcloom_canvas::format_lock_recovery_hint(args["udid"].as_str());
                    eprintln!(
                        "xcloom_canvas: warning: worker panicked after timeout ({join_err}); {hint}"
                    );
                    format!(": worker panicked ({join_err}); {hint}")
                }
                Err(_) => {
                    let hint = xcloom_canvas::format_lock_recovery_hint(args["udid"].as_str());
                    eprintln!(
                        "xcloom_canvas: warning: teardown did not finish after timeout; {hint}"
                    );
                    format!(
                        ": teardown did not finish within {:.1}s; {hint}",
                        teardown_grace.as_secs_f64()
                    )
                }
            };
            let err_msg = format!(
                "{name} timed out after {secs}s{detail} (raise XCLOOM_MCP_TOOL_TIMEOUT_SECS, or 0 for no limit)"
            );
            ctx.send(rpc_result(
                id,
                tool_call_result(&name, &args, Err(anyhow::anyhow!(err_msg))),
            ));
        }
    }
}

pub(super) async fn write_responses(
    mut stdout: impl tokio::io::AsyncWrite + Unpin,
    mut rx: mpsc::UnboundedReceiver<registry::WithRuns<Value>>,
) {
    use tokio::io::AsyncWriteExt;
    // A slow reader can leave the response queued across many other test runs.
    while let Some((msg, runs)) = rx.recv().await {
        let Ok(mut line) = serde_json::to_vec(&msg) else {
            continue;
        };
        line.push(b'\n');
        if stdout.write_all(&line).await.is_err() || stdout.flush().await.is_err() {
            break;
        }
        drop(runs);
    }
}

/// Stdio MCP server: one JSON-RPC message per line in, one per line out.
///
/// Requests are read continuously; `tools/call` runs concurrently (see
/// [`run_tool_call`]) and a single writer task serialises all output. On end of input
/// the server waits for running calls to finish and then exits.
pub async fn run_mcp_stdio(profile: McpProfile) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, BufReader};

    exe_stamp::record_startup();

    let tools = mcp_tools_schema();
    let (tx, rx) = mpsc::unbounded_channel();
    let writer = tokio::spawn(write_responses(tokio::io::stdout(), rx));
    let ctx = Arc::new(CallContext {
        tx,
        inflight: Arc::new(Mutex::new(HashMap::new())),
        busy_workers: Arc::new(AtomicUsize::new(0)),
        cfg: RuntimeConfig::from_env(),
    });
    let mut calls = tokio::task::JoinSet::new();
    let mut lines = BufReader::new(tokio::io::stdin()).lines();

    while let Some(line) = lines.next_line().await? {
        while calls.try_join_next().is_some() {}
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg = match serde_json::from_str::<Value>(trimmed) {
            Ok(v) => v,
            Err(e) => {
                ctx.send(parse_error(&e));
                continue;
            }
        };
        match classify_message(&msg, &tools, profile) {
            Incoming::Respond(v) => {
                ctx.send(v);
            }
            Incoming::Ignore => {}
            Incoming::Cancel(rid) => {
                if let Some(cancel_tx) = ctx.take_inflight(&id_key(&rid)) {
                    let _ = cancel_tx.send(true);
                }
            }
            Incoming::Call {
                id,
                name,
                args,
                progress_token,
            } => {
                let key = id_key(&id);
                let (cancel_tx, cancel_rx) = watch::channel(false);
                let duplicate = match ctx.inflight.lock() {
                    Ok(mut m) => match m.entry(key) {
                        std::collections::hash_map::Entry::Occupied(_) => true,
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert(cancel_tx);
                            false
                        }
                    },
                    Err(_) => true,
                };
                if duplicate {
                    ctx.send(rpc_error(
                        id,
                        -32600,
                        "Invalid Request: a request with this id is still running",
                    ));
                    continue;
                }
                let req = ToolCallRequest {
                    id,
                    name,
                    args,
                    progress_token,
                };
                calls.spawn(run_tool_call(ctx.clone(), req, cancel_rx));
            }
        }
    }

    while calls.join_next().await.is_some() {}
    // End of input: stop the OTA servers, tunnels and live preview sessions this server started,
    // so no cloudflared, room or `active-tunnel.json` outlives it and the runtime has nothing
    // left to wait for. Services that do not stop in time count as abandoned.
    let unstopped =
        crate::ota_cli::stop_all_mcp_services_on_exit(crate::ota_cli::MCP_EXIT_STOP_BUDGET).await;
    let abandoned = ctx.busy_workers.load(Ordering::SeqCst) + unstopped;
    drop(ctx);
    let _ = writer.await;
    crate::telemetry::flush_pending_mcp_telemetry().await;
    if abandoned > 0 {
        // A cancelled or timed-out tool is still blocked in synchronous code; the runtime
        // would wait for it on shutdown, so exit now that every response is written.
        std::process::exit(0);
    }
    Ok(())
}
