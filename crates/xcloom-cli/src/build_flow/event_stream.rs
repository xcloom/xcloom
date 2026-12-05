//! Build event streaming from the control plane: SSE parsing, reconnects with cursor resume,
//! output policy, and cancelling the remote build when the CLI is interrupted.

use super::format_stream_status_line;

use crate::client_phases::QueueObserver;
use anyhow::{bail, Context, Result};
use futures_util::StreamExt;
use reqwest::Client;
use serde_json::{json, Value};
use std::time::Duration;

/// Ask the control plane to cancel a build; returns the server's reply.
pub(crate) async fn cancel_remote_build(
    http: &Client,
    base_url: &str,
    token: &str,
    build_id: &str,
    reason: &str,
) -> Result<Value> {
    let body = json!({ "reason": reason });
    let (st, text) = crate::cloud_http::send_with_retry(
        "POST /v1/builds/{id}/cancel",
        crate::cloud_http::Replay::Safe,
        crate::cloud_http::RetryPolicy::default(),
        || {
            http.post(format!("{base_url}/v1/builds/{build_id}/cancel"))
                .bearer_auth(token)
                .json(&body)
                .timeout(Duration::from_secs(15))
        },
    )
    .await?;
    if !st.is_success() {
        let detail = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v.get("detail").cloned())
            .unwrap_or_else(|| Value::String(text.chars().take(200).collect()));
        bail!("cancel failed (HTTP {st}): {detail}");
    }
    crate::cloud_http::json_body("POST /v1/builds/{id}/cancel", &text)
}

/// Stream a remote build; if `interrupt` resolves first (Ctrl-C), cancel the remote build so
/// it does not keep a slot busy, and return an error.
pub(crate) async fn stream_build_or_cancel_on<F>(
    http: &Client,
    base_url: &str,
    token: &str,
    build_id: &str,
    quiet: bool,
    queue: &mut QueueObserver,
    interrupt: F,
) -> Result<Value>
where
    F: std::future::Future<Output = ()>,
{
    tokio::select! {
        res = stream_build_observed(http, base_url, token, build_id, quiet, queue) => res,
        _ = interrupt => {
            eprintln!("xcloom: interrupted, canceling remote build {build_id}...");
            match cancel_remote_build(http, base_url, token, build_id, "interrupted by CLI (Ctrl-C)").await {
                Ok(_) => bail!("canceled remote build {build_id} (Ctrl-C)"),
                Err(e) => bail!("interrupted; failed to cancel remote build {build_id}: {e}"),
            }
        }
    }
}

fn is_terminal_build_status(status: &str) -> bool {
    matches!(status, "succeeded" | "failed" | "canceled" | "timed_out")
}

/// A complete Server-Sent Events (SSE) frame parsed from `/v1/builds/:id/stream`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SseFrame {
    pub(crate) id: Option<String>,
    pub(crate) event: String,
    pub(crate) data: String,
}

/// Incremental, chunk-safe SSE frame parser supporting `id:`, `event:`, `data:` (single or
/// multi-line), comments (`:...`), and both `\n` and `\r\n` line endings.
/// Frames are dispatched on blank lines so `id:` is captured whether emitted before or after
/// `data:`, and truncated frames on mid-stream disconnect never advance `Last-Event-ID`.
#[derive(Debug, Default)]
pub(crate) struct SseParser {
    raw_buf: Vec<u8>,
    event_type: String,
    frame_id: Option<String>,
    data_lines: Vec<String>,
}

impl SseParser {
    pub(crate) fn push_chunk(&mut self, chunk: &[u8]) -> Vec<SseFrame> {
        self.raw_buf.extend_from_slice(chunk);
        let mut frames = Vec::new();
        let mut start = 0usize;
        while let Some(rel_nl) = self.raw_buf[start..].iter().position(|&b| b == b'\n') {
            let nl = start + rel_nl;
            let end = if nl > start && self.raw_buf[nl - 1] == b'\r' {
                nl - 1
            } else {
                nl
            };
            let line = String::from_utf8_lossy(&self.raw_buf[start..end]).into_owned();
            self.process_line(&line, &mut frames);
            start = nl + 1;
        }
        if start > 0 {
            self.raw_buf.drain(..start);
        }
        frames
    }

    /// Flush any pending complete frame when the HTTP body reaches a clean EOF without a trailing
    /// blank line. Do not call on abrupt transport errors so partial frames do not advance `id`.
    pub(crate) fn finish(&mut self) -> Vec<SseFrame> {
        let mut frames = Vec::new();
        if !self.raw_buf.is_empty() {
            let end = if self.raw_buf.last() == Some(&b'\r') {
                self.raw_buf.len() - 1
            } else {
                self.raw_buf.len()
            };
            let line = String::from_utf8_lossy(&self.raw_buf[..end]).into_owned();
            self.raw_buf.clear();
            self.process_line(&line, &mut frames);
        }
        if let Some(frame) = self.take_pending_frame() {
            frames.push(frame);
        }
        frames
    }

    fn process_line(&mut self, line: &str, out: &mut Vec<SseFrame>) {
        if line.is_empty() {
            if let Some(frame) = self.take_pending_frame() {
                out.push(frame);
            } else {
                self.event_type.clear();
            }
            return;
        }
        if line.starts_with(':') {
            return;
        }
        if let Some(ev) = line.strip_prefix("event:") {
            self.event_type = ev.trim().to_string();
        } else if let Some(id) = line.strip_prefix("id:") {
            let cleaned = id.trim();
            if !cleaned.is_empty() && !cleaned.contains('\0') {
                self.frame_id = Some(cleaned.to_string());
            }
        } else if let Some(d) = line.strip_prefix("data:") {
            let val = d.strip_prefix(' ').unwrap_or(d);
            self.data_lines.push(val.to_string());
        }
    }

    fn take_pending_frame(&mut self) -> Option<SseFrame> {
        if self.data_lines.is_empty() && self.frame_id.is_none() {
            return None;
        }
        let id = self.frame_id.take();
        let event = std::mem::take(&mut self.event_type);
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        Some(SseFrame { id, event, data })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StreamOutput {
    Quiet,
    Stdout,
    Stderr,
}

impl StreamOutput {
    pub(crate) fn from_quiet_and_env(quiet: bool) -> Self {
        if !quiet {
            return Self::Stdout;
        }
        let stderr_on = std::env::var("XCLOOM_PROGRESS_STDERR")
            .ok()
            .map(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(false);
        if stderr_on {
            Self::Stderr
        } else {
            Self::Quiet
        }
    }

    pub(crate) fn emit_line(self, line: &str) {
        match self {
            Self::Quiet => {}
            Self::Stdout => println!("{line}"),
            Self::Stderr => eprintln!("{line}"),
        }
    }
}

/// State carried across SSE reconnects and fallback polls of one build stream.
struct SseCursor<'a> {
    out: StreamOutput,
    last_status_line: Option<String>,
    last_event_id: Option<String>,
    queue: &'a mut QueueObserver,
}

impl SseCursor<'_> {
    fn emit_status(&mut self, payload: &Value) {
        if let Some(status_line) = format_stream_status_line(payload)
            && self.last_status_line.as_deref() != Some(status_line.as_str())
        {
            crate::remote_progress::emit_status(self.out, &status_line);
            self.last_status_line = Some(status_line);
        }
    }

    fn dispatch(&mut self, frame: SseFrame) -> Option<Value> {
        if let Some(id) = frame.id
            && !id.is_empty()
        {
            self.last_event_id = Some(id);
        }
        let data = frame.data.trim();
        if data.is_empty() {
            return None;
        }
        let payload = serde_json::from_str::<Value>(data).ok()?;
        if frame.event == "log" {
            if let Some(l) = payload["line"].as_str() {
                self.out.emit_line(l);
            }
        } else if frame.event == "status" {
            self.queue.observe(payload["status"].as_str().unwrap_or(""));
            self.emit_status(&payload);
        } else if frame.event == "done" {
            self.queue.observe(payload["status"].as_str().unwrap_or(""));
            return Some(payload);
        }
        None
    }
}

async fn consume_sse_once(
    http: &Client,
    base_url: &str,
    token: &str,
    build_id: &str,
    cursor: &mut SseCursor<'_>,
) -> Result<Option<Value>> {
    let mut req = http
        .get(format!("{base_url}/v1/builds/{build_id}/stream"))
        .bearer_auth(token)
        .header("Accept", "text/event-stream")
        // The server enforces build timeouts; keep the stream open well past the longest one.
        .timeout(Duration::from_secs(24 * 3600));
    if let Some(ref eid) = cursor.last_event_id
        && !eid.trim().is_empty()
    {
        req = req.header("Last-Event-ID", eid.as_str());
    }
    let resp = req.send().await?;
    let st = resp.status();
    if !st.is_success() {
        let body = resp.text().await.unwrap_or_default();
        if st.is_client_error() && st.as_u16() != 408 && st.as_u16() != 429 {
            bail!("SSE stream failed (HTTP {st}): {}", body.trim());
        }
        bail!("transient SSE stream error (HTTP {st}): {}", body.trim());
    }

    let mut byte_stream = resp.bytes_stream();
    let mut parser = SseParser::default();

    while let Some(chunk_res) = byte_stream.next().await {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(_) => return Ok(None),
        };
        for frame in parser.push_chunk(&chunk) {
            if let Some(done) = cursor.dispatch(frame) {
                return Ok(Some(done));
            }
        }
    }
    for frame in parser.finish() {
        if let Some(done) = cursor.dispatch(frame) {
            return Ok(Some(done));
        }
    }

    Ok(None)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn stream_build_with_policy(
    http: &Client,
    base_url: &str,
    token: &str,
    build_id: &str,
    quiet: bool,
    initial_backoff: Duration,
    max_backoff: Duration,
    max_consecutive_errors: usize,
    max_non_terminal_polls: Option<usize>,
    queue: &mut QueueObserver,
) -> Result<Value> {
    let mut cursor = SseCursor {
        out: StreamOutput::from_quiet_and_env(quiet),
        last_status_line: None,
        last_event_id: None,
        queue,
    };
    let mut sse_started = std::time::Instant::now();
    match consume_sse_once(http, base_url, token, build_id, &mut cursor).await {
        Ok(Some(done)) => return Ok(done),
        Ok(None) => {}
        Err(err) => {
            if err.to_string().starts_with("SSE stream failed (HTTP ") {
                return Err(err);
            }
        }
    }

    let mut backoff = initial_backoff.max(Duration::from_millis(5));
    let mut consecutive_errors = 0usize;
    let mut non_terminal_polls = 0usize;
    let mut sse_reconnects = 0usize;
    let mut last_sse_lasted = sse_started.elapsed();
    let mut last_seen_status = String::from("unknown");

    loop {
        let poll_res = http
            .get(format!("{base_url}/v1/builds/{build_id}"))
            .bearer_auth(token)
            .timeout(Duration::from_secs(30))
            .send()
            .await;

        match poll_res {
            Ok(resp) => {
                let st = resp.status();
                let text = resp.text().await.unwrap_or_default();
                if st.is_success() {
                    let v: Value = serde_json::from_str(&text).with_context(|| {
                        format!("parsing GET /v1/builds/{build_id} response after SSE disconnect")
                    })?;
                    consecutive_errors = 0;
                    let bstat = v["status"].as_str().unwrap_or("");
                    cursor.queue.observe(bstat);
                    if is_terminal_build_status(bstat) {
                        return Ok(v);
                    }
                    if !matches!(bstat, "queued" | "running") {
                        bail!(
                            "build {build_id} returned unexpected non-terminal status '{bstat}' after SSE stream closed"
                        );
                    }
                    last_seen_status = bstat.to_string();
                    cursor.emit_status(&v);
                    non_terminal_polls += 1;
                    if max_non_terminal_polls.is_some_and(|cap| non_terminal_polls >= cap) {
                        bail!(
                            "build {build_id} did not reach a terminal state after SSE stream closed (last status: '{last_seen_status}')"
                        );
                    }
                } else if st.is_client_error() && st.as_u16() != 408 && st.as_u16() != 429 {
                    bail!(
                        "polling build {build_id} after SSE disconnect failed (HTTP {st}): {}",
                        text.trim()
                    );
                } else {
                    consecutive_errors += 1;
                    if consecutive_errors >= max_consecutive_errors.max(1) {
                        bail!(
                            "lost connection to build server while waiting for {build_id} (last status: '{last_seen_status}', HTTP {st}): {}",
                            text.trim()
                        );
                    }
                }
            }
            Err(err) => {
                consecutive_errors += 1;
                if consecutive_errors >= max_consecutive_errors.max(1) {
                    bail!(
                        "lost connection to build server while waiting for {build_id} (last status: '{last_seen_status}'): {err}"
                    );
                }
            }
        }

        let can_reconnect = consecutive_errors == 0 && sse_reconnects < 8;
        if !(can_reconnect && sse_reconnect_skips_backoff(sse_reconnects, last_sse_lasted)) {
            tokio::time::sleep(backoff).await;
            backoff = backoff.saturating_mul(2).min(max_backoff.max(backoff));
        }

        if can_reconnect {
            sse_reconnects += 1;
            sse_started = std::time::Instant::now();
            let res = consume_sse_once(http, base_url, token, build_id, &mut cursor).await;
            last_sse_lasted = sse_started.elapsed();
            match res {
                Ok(Some(done)) => return Ok(done),
                Err(err) if err.to_string().starts_with("SSE stream failed (HTTP ") => {
                    return Err(err);
                }
                _ => {}
            }
        }
    }
}

/// Whether an SSE reconnect after a healthy non-terminal poll may skip the backoff sleep: always
/// on the first reconnect, later only when the previous stream stayed open for at least 250 ms.
/// A server that is restarting and drops every stream at once is not hammered with reconnects.
pub(crate) fn sse_reconnect_skips_backoff(
    reconnects_so_far: usize,
    last_stream_lasted: Duration,
) -> bool {
    reconnects_so_far == 0 || last_stream_lasted >= Duration::from_millis(250)
}

pub(crate) async fn stream_build(
    http: &Client,
    base_url: &str,
    token: &str,
    build_id: &str,
    quiet: bool,
) -> Result<Value> {
    let mut queue = QueueObserver::default();
    stream_build_observed(http, base_url, token, build_id, quiet, &mut queue).await
}

/// [`stream_build`] that also records when the build leaves `queued` (see [`QueueObserver`]).
pub(crate) async fn stream_build_observed(
    http: &Client,
    base_url: &str,
    token: &str,
    build_id: &str,
    quiet: bool,
    queue: &mut QueueObserver,
) -> Result<Value> {
    stream_build_with_policy(
        http,
        base_url,
        token,
        build_id,
        quiet,
        Duration::from_millis(500),
        Duration::from_secs(2),
        5,
        None,
        queue,
    )
    .await
}
