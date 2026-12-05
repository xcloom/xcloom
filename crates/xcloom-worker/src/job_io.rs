use crate::*;
use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use reqwest::Client;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use xcloom_core::batch_codec::decode_blob_batch;

static BLOB_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Maximum in-memory log bytes retained by `run_logged_cancellable` (full log always streams to disk).
pub(crate) const MAX_COLLECTED_LOG_BYTES: usize = 4 * 1024 * 1024;

/// Upper bound on a single log POST JSON payload sent by [`LogForwarder`] (256 KiB).
pub(crate) const MAX_LOG_POST_BATCH_BYTES: usize = 256 * 1024;

/// Maximum number of source blob digests requested in one `POST /v1/blobs/fetch-batch`.
const MAX_WORKER_FETCH_BATCH_FILES: usize = 128;

/// Maximum cumulative manifest bytes requested in one `POST /v1/blobs/fetch-batch` (32 MiB),
/// staying safely below the server's 64 MiB response cap and edge proxy timeouts.
const MAX_WORKER_FETCH_BATCH_BYTES: u64 = 32 * 1024 * 1024;

/// Partition `(digest, size_bytes)` pairs into fetch-batch chunks bounded by both `max_files`
/// and `max_bytes`.
fn chunk_small_blobs(
    items: &[(String, u64)],
    max_files: usize,
    max_bytes: u64,
) -> Vec<Vec<String>> {
    let max_files = max_files.max(1);
    let mut chunks: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut cur_bytes = 0u64;
    for (digest, sz) in items {
        if !cur.is_empty() && (cur.len() >= max_files || cur_bytes.saturating_add(*sz) > max_bytes)
        {
            chunks.push(std::mem::take(&mut cur));
            cur_bytes = 0;
        }
        cur.push(digest.clone());
        cur_bytes = cur_bytes.saturating_add(*sz);
        if cur.len() >= max_files || cur_bytes >= max_bytes {
            chunks.push(std::mem::take(&mut cur));
            cur_bytes = 0;
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

/// Bounded retry budget for transient HTTP errors on worker lease heartbeats and log pings.
const HEARTBEAT_MAX_RETRIES: usize = 2;
const HEARTBEAT_RETRY_BACKOFF: Duration = Duration::from_millis(250);
/// Base cooldown after a failed heartbeat retry cycle (`1s -> 2s -> 4s -> 8s -> 10s`), keeping
/// `dirty` and `clear_progress_pending` set without hammering an unreachable control plane.
const HEARTBEAT_FAILURE_BACKOFF: Duration = Duration::from_secs(1);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);

/// Validate that a manifest/blob SHA-256 digest is exactly 64 ASCII lowercase hex characters.
pub(crate) fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn unique_blob_tmp_path(bp: &Path) -> PathBuf {
    let seq = BLOB_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = bp.file_name().and_then(|s| s.to_str()).unwrap_or("blob");
    bp.with_file_name(format!(".{fname}.tmp.{}.{seq}", std::process::id()))
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordedPhase {
    pub key: String,
    pub label: String,
    pub seconds: f64,
    pub status: String,
    pub metered: bool,
}

pub(crate) fn round_phase_seconds(secs: f64) -> f64 {
    if !secs.is_finite() || secs <= 0.0 {
        return 0.0;
    }
    (secs * 1000.0).round() / 1000.0
}

impl RecordedPhase {
    pub(crate) fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("key".into(), json!(self.key));
        obj.insert("label".into(), json!(self.label));
        obj.insert("seconds".into(), json!(round_phase_seconds(self.seconds)));
        obj.insert("status".into(), json!(self.status));
        if self.metered {
            obj.insert("metered".into(), json!(true));
        }
        Value::Object(obj)
    }
}

#[derive(Debug, Default)]
pub struct LivePhaseState {
    pub current_phase: Option<String>,
    pub current_label: Option<String>,
    pub current_started: Option<Instant>,
    pub current_metered: bool,
    pub completed: Vec<RecordedPhase>,
    pub dirty: bool,
}

/// Minimum interval between progress-only heartbeat POSTs (`>= 2.5s`) so live compile
/// counters never flood the control plane while phase transitions still fire immediately.
pub const PROGRESS_HEARTBEAT_MIN_INTERVAL: Duration = Duration::from_millis(2500);

pub fn should_send_progress_heartbeat(
    last_sent: Option<&xcloom_direct::DirectProgressSnapshot>,
    current: Option<&xcloom_direct::DirectProgressSnapshot>,
    last_sent_at: Option<Instant>,
    now: Instant,
    min_interval: Duration,
) -> bool {
    let Some(cur) = current.filter(|s| !s.is_empty()) else {
        return false;
    };
    if last_sent == Some(cur) {
        return false;
    }
    match last_sent_at {
        None => true,
        Some(prev) => now.saturating_duration_since(prev) >= min_interval,
    }
}

/// Heartbeat payload without the Linux-cross capability flag (test seam for remote runners).
#[doc(hidden)]
pub fn build_heartbeat_payload_with_progress(
    worker_id: &str,
    state: &LivePhaseState,
    vm_boot_kind: Option<&str>,
    progress: Option<&xcloom_direct::DirectProgressSnapshot>,
) -> Value {
    build_heartbeat_payload_with_progress_ex(worker_id, state, vm_boot_kind, progress, false)
}

pub fn build_heartbeat_payload_with_progress_ex(
    worker_id: &str,
    state: &LivePhaseState,
    vm_boot_kind: Option<&str>,
    progress: Option<&xcloom_direct::DirectProgressSnapshot>,
    clear_progress: bool,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("worker_id".into(), json!(worker_id));
    if let Some(ref phase) = state.current_phase
        && !phase.is_empty()
    {
        obj.insert("phase".into(), json!(phase));
    }
    if !state.completed.is_empty() {
        let phases_json: Vec<Value> = state.completed.iter().map(RecordedPhase::to_json).collect();
        obj.insert("phases".into(), Value::Array(phases_json));
    }
    if let Some(kind) = vm_boot_kind.map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("vm_boot_kind".into(), json!(kind));
    }
    if clear_progress {
        obj.insert("progress".into(), Value::Null);
    } else if let Some(snap) = progress.filter(|s| !s.is_empty()) {
        let mut p = serde_json::Map::new();
        p.insert("targets_done".into(), json!(snap.targets_done));
        p.insert("targets_total".into(), json!(snap.targets_total));
        p.insert("cache_hits".into(), json!(snap.cache_hits));
        p.insert("cache_misses".into(), json!(snap.cache_misses));
        if let Some(ref active) = snap.active_target {
            p.insert("active_target".into(), json!(active));
        }
        obj.insert("progress".into(), Value::Object(p));
    }
    Value::Object(obj)
}

fn is_transient_control_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

/// Split a buffered log chunk into one or more JSON payloads (`{"worker_id": ..., "chunk": ...}`),
/// guaranteeing each individual HTTP POST body stays at or below `max_payload_bytes` while
/// preserving UTF-8 character boundaries and preferring newline splits.
pub(crate) fn build_capped_log_post_bodies(
    worker_id: &str,
    chunk: &str,
    max_payload_bytes: usize,
) -> Vec<Vec<u8>> {
    let empty_body = serde_json::to_vec(&json!({ "worker_id": worker_id, "chunk": "" }))
        .unwrap_or_else(|_| b"{}".to_vec());
    if chunk.is_empty() {
        return vec![empty_body];
    }
    let min_envelope = empty_body.len();
    let effective_max = max_payload_bytes.max(min_envelope + 16);
    let mut out = Vec::new();
    let mut rem = chunk;
    while !rem.is_empty() {
        let mut take = rem.len().min(effective_max.saturating_sub(min_envelope));
        while take > 0 && !rem.is_char_boundary(take) {
            take -= 1;
        }
        if take == 0 {
            take = rem.chars().next().map(char::len_utf8).unwrap_or(rem.len());
        }
        if take < rem.len()
            && let Some(nl) = rem[..take].rfind('\n')
            && nl > 0
        {
            take = nl + 1;
        }
        loop {
            let body = serde_json::to_vec(&json!({
                "worker_id": worker_id,
                "chunk": &rem[..take],
            }))
            .unwrap_or_default();
            if body.len() <= effective_max
                || take <= rem.chars().next().map(char::len_utf8).unwrap_or(1)
            {
                out.push(body);
                rem = &rem[take..];
                break;
            }
            let mut next_take = (take / 2).max(1);
            while next_take > 0 && !rem.is_char_boundary(next_take) {
                next_take -= 1;
            }
            if next_take == 0 {
                next_take = rem.chars().next().map(char::len_utf8).unwrap_or(1);
            }
            take = next_take;
        }
    }
    out
}

pub(crate) async fn post_worker_control_with_retry(
    http: &Client,
    url: &str,
    worker_token: &str,
    body: Vec<u8>,
    max_retries: usize,
    retry_backoff: Duration,
) -> Option<reqwest::Response> {
    for attempt in 0..=max_retries {
        match http
            .post(url)
            .bearer_auth(worker_token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.clone())
            .timeout(Duration::from_secs(8))
            .send()
            .await
        {
            Ok(resp) => {
                if !is_transient_control_status(resp.status().as_u16()) || attempt == max_retries {
                    return Some(resp);
                }
            }
            Err(_) if attempt == max_retries => return None,
            Err(_) => {}
        }
        tokio::time::sleep(retry_backoff).await;
    }
    None
}

async fn apply_worker_control_response(resp: reqwest::Response, canceled: &AtomicBool) {
    if log_response_requests_stop(resp.status().as_u16()) {
        // Lease lost / build reassigned or gone: stop working on it.
        canceled.store(true, Ordering::Relaxed);
    } else if let Ok(val) = resp.json::<Value>().await
        && val.get("cancel").and_then(|v| v.as_bool()) == Some(true)
    {
        canceled.store(true, Ordering::Relaxed);
    }
}

pub struct LogForwarder {
    pub buf: Arc<Mutex<String>>,
    pub canceled: Arc<AtomicBool>,
    pub(crate) stop: Arc<AtomicBool>,
    pub(crate) phases: Arc<Mutex<LivePhaseState>>,
    pub(crate) vm_boot_kind: Arc<Mutex<Option<String>>>,
    pub(crate) direct_progress: Arc<Mutex<Option<Arc<xcloom_direct::DirectProgressCounters>>>>,
    pub(crate) clear_progress_pending: Arc<AtomicBool>,
    pub(crate) wake: Arc<tokio::sync::Notify>,
    pub(crate) handle: Option<tokio::task::JoinHandle<()>>,
}

#[derive(Debug, Clone, Copy)]
pub struct LogForwarderTiming {
    pub poll_interval: Duration,
    pub retry_backoff: Duration,
    pub failure_backoff: Duration,
}

impl LogForwarderTiming {
    pub const DEFAULT: Self = Self {
        poll_interval: Duration::from_millis(400),
        retry_backoff: HEARTBEAT_RETRY_BACKOFF,
        failure_backoff: HEARTBEAT_FAILURE_BACKOFF,
    };
}

impl LogForwarder {
    pub fn start(
        http: Client,
        server_url: String,
        worker_token: String,
        build_id: String,
        worker_id: String,
    ) -> Self {
        Self::start_inner(
            http,
            server_url,
            worker_token,
            build_id,
            worker_id,
            LogForwarderTiming::DEFAULT,
        )
    }

    /// [`LogForwarder::start`] with explicit poll and backoff timing (test seam for remote
    /// runners).
    #[doc(hidden)]
    pub fn start_with_timing(
        http: Client,
        server_url: String,
        worker_token: String,
        build_id: String,
        worker_id: String,
        timing: LogForwarderTiming,
    ) -> Self {
        Self::start_inner(http, server_url, worker_token, build_id, worker_id, timing)
    }

    fn start_inner(
        http: Client,
        server_url: String,
        worker_token: String,
        build_id: String,
        worker_id: String,
        timing: LogForwarderTiming,
    ) -> Self {
        let LogForwarderTiming {
            poll_interval,
            retry_backoff,
            failure_backoff,
        } = timing;
        let buf = Arc::new(Mutex::new(String::new()));
        let canceled = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let phases = Arc::new(Mutex::new(LivePhaseState::default()));
        let vm_boot_kind: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let direct_progress: Arc<Mutex<Option<Arc<xcloom_direct::DirectProgressCounters>>>> =
            Arc::new(Mutex::new(None));
        let clear_progress_pending = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(tokio::sync::Notify::new());

        let b2 = buf.clone();
        let c2 = canceled.clone();
        let s2 = stop.clone();
        let p2 = phases.clone();
        let v2 = vm_boot_kind.clone();
        let dp2 = direct_progress.clone();
        let cp2 = clear_progress_pending.clone();
        let w2 = wake.clone();
        let log_url = format!("{server_url}/v1/workers/jobs/{build_id}/log");
        let hb_url = format!("{server_url}/v1/workers/jobs/{build_id}/heartbeat");

        let handle = tokio::spawn(async move {
            let mut last_log_ping = Instant::now();
            let mut last_hb = Instant::now();
            let mut last_progress_hb: Option<Instant> = None;
            let mut last_sent_progress: Option<xcloom_direct::DirectProgressSnapshot> = None;
            let mut hb_consecutive_failures: u32 = 0;
            let mut hb_retry_not_before: Option<Instant> = None;
            loop {
                let in_hb_backoff = hb_retry_not_before.is_some_and(|until| Instant::now() < until);
                let immediate = s2.load(Ordering::Relaxed)
                    || (!in_hb_backoff
                        && (cp2.load(Ordering::Relaxed)
                            || p2.lock().unwrap_or_else(|e| e.into_inner()).dirty));
                if !immediate {
                    tokio::select! {
                        _ = tokio::time::sleep(poll_interval) => {}
                        _ = w2.notified() => {}
                    }
                }
                let should_stop = s2.load(Ordering::Relaxed);
                let chunk = {
                    let mut g = b2.lock().unwrap_or_else(|e| e.into_inner());
                    let s = g.clone();
                    g.clear();
                    s
                };
                // Every log post (at least every 10s) renews this build's lease and worker touch.
                if !chunk.is_empty()
                    || (!should_stop && last_log_ping.elapsed() >= HEARTBEAT_INTERVAL)
                {
                    for body in
                        build_capped_log_post_bodies(&worker_id, &chunk, MAX_LOG_POST_BATCH_BYTES)
                    {
                        if let Some(resp) = post_worker_control_with_retry(
                            &http,
                            &log_url,
                            &worker_token,
                            body,
                            HEARTBEAT_MAX_RETRIES,
                            retry_backoff,
                        )
                        .await
                        {
                            apply_worker_control_response(resp, &c2).await;
                        }
                    }
                    last_log_ping = Instant::now();
                }

                // Send a job heartbeat promptly on phase transitions or progress clears, throttled
                // (>= 2.5s) on changed Direct Engine progress counters, and periodically every 10s.
                // Keep `clear_progress_pending` set until the heartbeat POST succeeds so transient
                // failures retry `"progress": null` instead of leaving stale Direct counters live,
                // while backing off on failed deliveries instead of hammering the control plane.
                let clear_now = cp2.load(Ordering::Acquire);
                let cur_progress = if clear_now {
                    None
                } else {
                    dp2.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .map(|c| c.snapshot())
                        .filter(|s| !s.is_empty())
                };
                let cur_vm_kind = v2.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let now_inst = Instant::now();
                let hb_allowed =
                    should_stop || hb_retry_not_before.is_none_or(|until| now_inst >= until);
                let progress_due = !should_stop
                    && !clear_now
                    && should_send_progress_heartbeat(
                        last_sent_progress.as_ref(),
                        cur_progress.as_ref(),
                        last_progress_hb,
                        now_inst,
                        PROGRESS_HEARTBEAT_MIN_INTERVAL,
                    );
                let (hb_payload, had_dirty_phase) = {
                    let mut g = p2.lock().unwrap_or_else(|e| e.into_inner());
                    let dirty = g.dirty;
                    let due = hb_allowed
                        && (dirty
                            || clear_now
                            || progress_due
                            || (!should_stop && last_hb.elapsed() >= HEARTBEAT_INTERVAL));
                    if due {
                        g.dirty = false;
                        (
                            Some(build_heartbeat_payload_with_progress_ex(
                                &worker_id,
                                &g,
                                cur_vm_kind.as_deref(),
                                cur_progress.as_ref(),
                                clear_now,
                            )),
                            dirty,
                        )
                    } else {
                        (None, false)
                    }
                };
                if let Some(payload) = hb_payload {
                    let mut delivered = false;
                    if let Ok(body) = serde_json::to_vec(&payload)
                        && let Some(resp) = post_worker_control_with_retry(
                            &http,
                            &hb_url,
                            &worker_token,
                            body,
                            HEARTBEAT_MAX_RETRIES,
                            retry_backoff,
                        )
                        .await
                    {
                        delivered = resp.status().is_success();
                        apply_worker_control_response(resp, &c2).await;
                    }
                    let sent_at = Instant::now();
                    last_hb = sent_at;
                    if delivered {
                        hb_consecutive_failures = 0;
                        hb_retry_not_before = None;
                        if clear_now {
                            cp2.store(false, Ordering::Release);
                            last_sent_progress = None;
                            last_progress_hb = None;
                        } else if cur_progress.is_some() {
                            last_sent_progress = cur_progress;
                            last_progress_hb = Some(sent_at);
                        }
                    } else {
                        hb_consecutive_failures = hb_consecutive_failures.saturating_add(1);
                        let shift = hb_consecutive_failures.saturating_sub(1).min(4);
                        let backoff = (failure_backoff * (1u32 << shift)).min(HEARTBEAT_INTERVAL);
                        hb_retry_not_before = Some(sent_at + backoff);
                        if had_dirty_phase {
                            // Restore dirty flag so phase transition retries after backoff.
                            p2.lock().unwrap_or_else(|e| e.into_inner()).dirty = true;
                        }
                    }
                }

                if should_stop {
                    break;
                }
            }
        });

        Self {
            buf,
            canceled,
            stop,
            phases,
            vm_boot_kind,
            direct_progress,
            clear_progress_pending,
            wake,
            handle: Some(handle),
        }
    }

    /// A forwarder that only buffers (no network task); used by tests of the command runner.
    #[doc(hidden)]
    pub fn detached() -> Self {
        Self {
            buf: Arc::new(Mutex::new(String::new())),
            canceled: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(true)),
            phases: Arc::new(Mutex::new(LivePhaseState::default())),
            vm_boot_kind: Arc::new(Mutex::new(None)),
            direct_progress: Arc::new(Mutex::new(None)),
            clear_progress_pending: Arc::new(AtomicBool::new(false)),
            wake: Arc::new(tokio::sync::Notify::new()),
            handle: None,
        }
    }

    pub fn set_vm_boot_kind(&self, kind: Option<String>) {
        let changed = {
            let mut g = self.vm_boot_kind.lock().unwrap_or_else(|e| e.into_inner());
            if *g != kind {
                *g = kind;
                true
            } else {
                false
            }
        };
        if changed {
            self.phases.lock().unwrap_or_else(|e| e.into_inner()).dirty = true;
            self.wake.notify_one();
        }
    }

    pub fn set_direct_progress(&self, counters: Arc<xcloom_direct::DirectProgressCounters>) {
        *self
            .direct_progress
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(counters);
    }

    /// Detach Direct Engine progress counters and immediately emit a heartbeat clearing any stale
    /// compile counters on the server (used on self-heal retries and `xcodebuild` fallbacks).
    pub fn clear_direct_progress(&self) {
        *self
            .direct_progress
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.clear_progress_pending.store(true, Ordering::Release);
        self.phases.lock().unwrap_or_else(|e| e.into_inner()).dirty = true;
        self.wake.notify_one();
    }

    pub fn enter_phase(&self, key: &str, label: &str) {
        self.enter_phase_with_metered(key, label, key == "compile");
    }

    pub fn enter_phase_with_metered(&self, key: &str, label: &str, metered: bool) {
        let should_notify = {
            let mut g = self.phases.lock().unwrap_or_else(|e| e.into_inner());
            if g.current_phase.as_deref() == Some(key) {
                g.current_label = Some(label.to_string());
                g.current_metered = metered;
                false
            } else {
                if let Some(prev_key) = g.current_phase.take() {
                    let prev_label = g.current_label.take().unwrap_or_else(|| prev_key.clone());
                    let prev_started = g.current_started.take();
                    let prev_metered = g.current_metered;
                    g.current_metered = false;
                    if !g.completed.iter().any(|p| p.key == prev_key) {
                        let secs = prev_started
                            .map(|t| round_phase_seconds(t.elapsed().as_secs_f64()))
                            .unwrap_or(0.0);
                        g.completed.push(RecordedPhase {
                            key: prev_key,
                            label: prev_label,
                            seconds: secs,
                            status: "done".to_string(),
                            metered: prev_metered,
                        });
                    }
                }
                g.current_phase = Some(key.to_string());
                g.current_label = Some(label.to_string());
                g.current_started = Some(Instant::now());
                g.current_metered = metered;
                g.dirty = true;
                true
            }
        };
        if should_notify {
            self.wake.notify_one();
        }
    }

    pub fn finish_current_phase(&self, status: &str) {
        let should_notify = {
            let mut g = self.phases.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(key) = g.current_phase.take() {
                let label = g.current_label.take().unwrap_or_else(|| key.clone());
                let started = g.current_started.take();
                let metered = g.current_metered;
                g.current_metered = false;
                if !g.completed.iter().any(|p| p.key == key) {
                    let secs = started
                        .map(|t| round_phase_seconds(t.elapsed().as_secs_f64()))
                        .unwrap_or(0.0);
                    g.completed.push(RecordedPhase {
                        key,
                        label,
                        seconds: secs,
                        status: status.to_string(),
                        metered,
                    });
                }
                g.dirty = true;
                true
            } else {
                false
            }
        };
        if should_notify {
            self.wake.notify_one();
        }
    }

    pub fn record_phase(&self, key: &str, label: &str, seconds: f64, status: &str, metered: bool) {
        {
            let mut g = self.phases.lock().unwrap_or_else(|e| e.into_inner());
            let entry = RecordedPhase {
                key: key.to_string(),
                label: label.to_string(),
                seconds: round_phase_seconds(seconds),
                status: status.to_string(),
                metered,
            };
            if let Some(existing) = g.completed.iter_mut().find(|p| p.key == key) {
                *existing = entry;
            } else {
                g.completed.push(entry);
            }
            if g.current_phase.as_deref() == Some(key) {
                g.current_phase = None;
                g.current_label = None;
                g.current_started = None;
                g.current_metered = false;
            }
            g.dirty = true;
        }
        self.wake.notify_one();
    }

    pub fn snapshot_phases_json(&self) -> Vec<Value> {
        let g = self.phases.lock().unwrap_or_else(|e| e.into_inner());
        g.completed.iter().map(RecordedPhase::to_json).collect()
    }

    pub fn write(&self, s: impl AsRef<str>) {
        self.buf
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_str(s.as_ref());
    }

    pub async fn close(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.wake.notify_one();
        if let Some(h) = self.handle.take() {
            let _ = h.await;
        }
    }
}

pub async fn sync_source_from_manifest(
    http: &Client,
    server_url: &str,
    worker_token: &str,
    build_id: &str,
    blob_cache_dir: &Path,
    dst_dir: &Path,
) -> Result<SyncTreeReport> {
    sync_source_from_manifest_logged(
        http,
        server_url,
        worker_token,
        build_id,
        blob_cache_dir,
        dst_dir,
        None,
    )
    .await
}

pub(crate) async fn sync_source_from_manifest_logged(
    http: &Client,
    server_url: &str,
    worker_token: &str,
    build_id: &str,
    blob_cache_dir: &Path,
    dst_dir: &Path,
    fwd: Option<&LogForwarder>,
) -> Result<SyncTreeReport> {
    sync_source_from_manifest_logged_with_lease(
        http,
        server_url,
        worker_token,
        build_id,
        blob_cache_dir,
        dst_dir,
        fwd,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn sync_source_from_manifest_logged_with_lease(
    http: &Client,
    server_url: &str,
    worker_token: &str,
    build_id: &str,
    blob_cache_dir: &Path,
    dst_dir: &Path,
    fwd: Option<&LogForwarder>,
    lease_token: Option<&str>,
    worker_id: Option<&str>,
) -> Result<SyncTreeReport> {
    let out = sync_source_from_manifest_reconciled(ManifestSyncRequest {
        http,
        server_url,
        worker_token,
        build_id,
        blob_cache_dir,
        dst_dir,
        fwd,
        lease_token,
        worker_id,
        reconcile: None,
    })
    .await?;
    Ok(out.tree)
}

/// One manifest source sync. `reconcile` is set when the sync writes into a reused worktree.
pub struct ManifestSyncRequest<'a> {
    pub http: &'a Client,
    pub server_url: &'a str,
    pub worker_token: &'a str,
    pub build_id: &'a str,
    pub blob_cache_dir: &'a Path,
    pub dst_dir: &'a Path,
    pub fwd: Option<&'a LogForwarder>,
    pub lease_token: Option<&'a str>,
    pub worker_id: Option<&'a str>,
    pub reconcile: Option<crate::workspace_reconcile::WorkspaceReconciler>,
}

pub struct ManifestSyncOutcome {
    pub tree: SyncTreeReport,
    pub reconcile: Option<crate::workspace_reconcile::WorkspaceReconcileReport>,
}

/// Fetch the build's manifest and missing blobs, then sync `dst_dir`. With `reconcile`, strays
/// and changed files are removed before blobs are fetched and every written file is verified
/// after the sync (see [`crate::workspace_reconcile`]).
pub async fn sync_source_from_manifest_reconciled(
    req: ManifestSyncRequest<'_>,
) -> Result<ManifestSyncOutcome> {
    let ManifestSyncRequest {
        http,
        server_url,
        worker_token,
        build_id,
        blob_cache_dir,
        dst_dir,
        fwd,
        lease_token,
        worker_id,
        reconcile,
    } = req;
    let clean_lease = lease_token.map(str::trim).filter(|s| !s.is_empty());
    let clean_worker = worker_id.map(str::trim).filter(|s| !s.is_empty());
    let mut mf_req = http
        .get(format!("{server_url}/v1/workers/jobs/{build_id}/manifest"))
        .bearer_auth(worker_token);
    if let Some(lease) = clean_lease {
        mf_req = mf_req.header("x-xcloom-lease", lease);
    }
    if let Some(wid) = clean_worker {
        mf_req = mf_req.header("x-xcloom-worker-id", wid);
    }
    let mf_resp = mf_req.send().await?;
    if !mf_resp.status().is_success() {
        bail!("fetching manifest failed: {}", mf_resp.status());
    }
    let manifest: Vec<Value> = mf_resp.json().await?;
    fs::create_dir_all(blob_cache_dir)?;
    fs::create_dir_all(dst_dir)?;
    let specs = manifest_specs_from_json(&manifest);
    let pending = match reconcile {
        Some(r) => Some(r.before_sync(&specs, blob_cache_dir)?),
        None => None,
    };

    let mut missing_small: Vec<(String, u64)> = Vec::new();
    let mut missing_large: Vec<String> = Vec::new();
    let mut seen = HashSet::new();

    for entry in &manifest {
        let digest = entry["sha256"]
            .as_str()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !is_valid_sha256_hex(&digest) {
            bail!("invalid manifest sha256 digest (expected 64 lowercase hex chars): '{digest}'");
        }
        let sz = entry["size"].as_u64().unwrap_or(0);
        if !seen.insert(digest.clone()) {
            continue;
        }
        let bp = blob_cache_dir.join(&digest[..2]).join(&digest);
        if !bp.is_file() {
            if sz <= 8 * 1024 * 1024 {
                missing_small.push((digest, sz));
            } else {
                missing_large.push(digest);
            }
        }
    }

    let total_missing = missing_small.len() + missing_large.len();
    if total_missing > 0 {
        if let Some(f) = fwd {
            f.write(format!(
                "xcloom: fetching {total_missing} new source blob(s) ({} total)...\n",
                manifest.len()
            ));
        }

        // 1. Fetch small/medium blobs in compressed VXB1 Zstd batches capped at BOTH
        //    <= 128 files AND <= 32 MiB cumulative manifest bytes so large batches never trip
        //    the server's 64 MiB fetch-batch cap or edge proxy timeouts.
        for chunk in chunk_small_blobs(
            &missing_small,
            MAX_WORKER_FETCH_BATCH_FILES,
            MAX_WORKER_FETCH_BATCH_BYTES,
        ) {
            let mut batch_req = http
                .post(format!("{server_url}/v1/blobs/fetch-batch"))
                .bearer_auth(worker_token)
                .json(&json!({ "hashes": chunk, "build_id": build_id }))
                .timeout(Duration::from_secs(120));
            if let Some(lease) = clean_lease {
                batch_req = batch_req.header("x-xcloom-lease", lease);
            }
            if let Some(wid) = clean_worker {
                batch_req = batch_req.header("x-xcloom-worker-id", wid);
            }
            let batch_resp = batch_req.send().await;

            let mut batch_ok = false;
            if let Ok(r) = batch_resp
                && r.status().is_success()
                && let Ok(bytes) = r.bytes().await
                && let Ok(decoded) = decode_blob_batch(&bytes)
            {
                let requested: HashSet<&str> = chunk.iter().map(String::as_str).collect();
                let mut received: HashSet<String> = HashSet::with_capacity(decoded.len());
                let mut all_valid = true;
                for (digest, data) in decoded {
                    let d_norm = digest.trim().to_ascii_lowercase();
                    if !is_valid_sha256_hex(&d_norm) || !requested.contains(d_norm.as_str()) {
                        all_valid = false;
                        break;
                    }
                    let bp = blob_cache_dir.join(&d_norm[..2]).join(&d_norm);
                    if let Some(p) = bp.parent() {
                        fs::create_dir_all(p)?;
                    }
                    let tmp = unique_blob_tmp_path(&bp);
                    fs::write(&tmp, &data)?;
                    if let Err(err) = fs::rename(&tmp, &bp) {
                        let _ = fs::remove_file(&tmp);
                        return Err(err.into());
                    }
                    received.insert(d_norm);
                }
                batch_ok = all_valid
                    && received.len() >= chunk.len()
                    && chunk.iter().all(|req| received.contains(req));
            }

            if !batch_ok {
                // Fallback to per-blob GET against older control planes or 413/partial batches.
                for digest in &chunk {
                    let bp = blob_cache_dir.join(&digest[..2]).join(digest);
                    if bp.is_file() {
                        continue;
                    }
                    fetch_single_blob(
                        http,
                        server_url,
                        worker_token,
                        build_id,
                        clean_lease,
                        clean_worker,
                        blob_cache_dir,
                        digest,
                    )
                    .await?;
                }
            }
        }

        // 2. Fetch large (> 8 MB) blobs individually via streaming HTTP.
        for digest in &missing_large {
            fetch_single_blob(
                http,
                server_url,
                worker_token,
                build_id,
                clean_lease,
                clean_worker,
                blob_cache_dir,
                digest,
            )
            .await?;
        }
    } else if let Some(f) = fwd {
        f.write(format!(
            "xcloom: manifest source 100% warm ({} file(s), 0 downloads)\n",
            manifest.len()
        ));
    }

    let tree = sync_tree_from_blob_cache_specs(&specs, blob_cache_dir, dst_dir)?;
    let reconcile = pending.map(|p| p.after_sync(&specs)).transpose()?;
    Ok(ManifestSyncOutcome { tree, reconcile })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_single_blob(
    http: &Client,
    server_url: &str,
    worker_token: &str,
    build_id: &str,
    lease_token: Option<&str>,
    worker_id: Option<&str>,
    blob_cache_dir: &Path,
    digest: &str,
) -> Result<()> {
    if !is_valid_sha256_hex(digest) {
        bail!("invalid blob sha256 digest (expected 64 lowercase hex chars): '{digest}'");
    }
    let mut req = http
        .get(format!("{server_url}/v1/blobs/{digest}"))
        .bearer_auth(worker_token)
        .timeout(Duration::from_secs(300));
    let clean_bid = build_id.trim();
    if !clean_bid.is_empty() {
        req = req.query(&[("build_id", clean_bid)]);
    }
    if let Some(lease) = lease_token.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header("x-xcloom-lease", lease);
    }
    if let Some(wid) = worker_id.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header("x-xcloom-worker-id", wid);
    }
    let r = req.send().await?;
    if !r.status().is_success() {
        bail!("GET /v1/blobs/{digest} failed: {}", r.status());
    }
    let bytes = r.bytes().await?;
    let actual = hex::encode(Sha256::digest(&bytes));
    if actual != digest {
        bail!("blob checksum mismatch for {digest}: got {actual}");
    }
    let bp = blob_cache_dir.join(&digest[..2]).join(digest);
    if let Some(p) = bp.parent() {
        fs::create_dir_all(p)?;
    }
    let tmp = unique_blob_tmp_path(&bp);
    fs::write(&tmp, &bytes)?;
    if let Err(err) = fs::rename(&tmp, &bp) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

/// Extract a source tarball into `dst_dir` without following links already there. With
/// `strict_strays`, every entry the tarball does not contain is removed before the copy (with
/// the zones of [`crate::workspace_reconcile::remove_strays`]) and the removal is reported;
/// without it, stale files are pruned after the copy as before.
///
/// The stage is read through a `cap-std` handle: a link in the tarball is followed only while
/// it stays inside the stage (an absolute or `..`-escaping target fails the sync), and the
/// files land through [`crate::gen_cache::write_confined_file`], which never writes through a
/// link in `dst_dir`.
pub fn sync_source_from_tarball(
    tgz_bytes: &[u8],
    dst_dir: &Path,
    strict_strays: bool,
) -> Result<Option<crate::workspace_reconcile::WorkspaceReconcileReport>> {
    let tmp_stage = dst_dir.with_extension("stage-tar");
    let _ = fs::remove_dir_all(&tmp_stage);
    fs::create_dir_all(&tmp_stage)?;
    let res = (|| {
        unpack_source_tarball(tgz_bytes, &tmp_stage)?;
        let stage = crate::gen_cache::open_dir_nofollow(&tmp_stage)?;
        // List first, so strays and links a previous build left are gone before anything is
        // written; then copy.
        let mut staged = Vec::new();
        list_staged_files(&stage, &stage, "", &mut staged)?;
        let keep_rel: HashSet<String> = staged.iter().map(|f| f.rel.clone()).collect();
        fs::create_dir_all(dst_dir)?;
        let report = if strict_strays {
            Some(crate::workspace_reconcile::remove_strays(
                dst_dir, &keep_rel,
            )?)
        } else {
            None
        };
        let mut tree = crate::gen_cache::ConfinedTree::open(dst_dir)?;
        for f in &staged {
            let bytes = stage
                .read(&f.rel)
                .with_context(|| format!("reading {} from the source tarball", f.rel))?;
            crate::gen_cache::write_confined_file(&mut tree, &f.rel, &bytes, f.mode)?;
        }
        if !strict_strays {
            prune_stale_files(dst_dir, &keep_rel);
        }
        Ok(report)
    })();
    let _ = fs::remove_dir_all(&tmp_stage);
    res
}

/// Unpack regular files, directories and links of `tgz_bytes` into the empty `stage`. The
/// `tar` crate refuses entries (and hard-link sources) that resolve outside the stage; link
/// targets are checked when the stage is read.
fn unpack_source_tarball(tgz_bytes: &[u8], stage: &Path) -> Result<()> {
    let stage_real = fs::canonicalize(stage)?;
    // PAX and GNU long-name records are read whole by `tar`; the guard refuses large ones.
    let mut archive = tar::Archive::new(xcloom_core::tar_guard::TarHeaderGuard::new(
        GzDecoder::new(tgz_bytes),
    ));
    archive.set_preserve_permissions(false);
    archive.set_unpack_xattrs(false);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let rel_str = entry.path()?.to_string_lossy().replace('\\', "/");
        let clean_rel = rel_str.trim_start_matches("./");
        if clean_rel.is_empty() {
            continue;
        }
        if !is_safe_rel_path(clean_rel) {
            bail!("refusing unsafe path in source tarball: {rel_str}");
        }
        let etype = entry.header().entry_type();
        let supported =
            etype.is_file() || etype.is_dir() || etype.is_symlink() || etype.is_hard_link();
        if supported && !entry.unpack_in(&stage_real)? {
            bail!("tarball entry escaped staging root: {clean_rel}");
        }
    }
    Ok(())
}

/// A file of the unpacked stage: its relative path and, for a regular file (not a link), its
/// permission bits.
struct StagedFile {
    rel: String,
    mode: Option<u32>,
}

/// List every file under `dir` (relative to `stage`). A link is resolved inside the stage
/// only: one whose target leaves it fails the listing, one to a directory is skipped.
fn list_staged_files(
    stage: &cap_std::fs::Dir,
    dir: &cap_std::fs::Dir,
    prefix: &str,
    out: &mut Vec<StagedFile>,
) -> Result<()> {
    use cap_fs_ext::DirExt;
    use cap_std::fs::PermissionsExt;
    for entry in dir.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        let rel = if prefix.is_empty() {
            name.to_string_lossy().into_owned()
        } else {
            format!("{prefix}/{}", name.to_string_lossy())
        };
        let meta = entry.metadata()?;
        if meta.is_symlink() {
            let target = stage
                .metadata(&rel)
                .with_context(|| format!("refusing symlink escaping source stage: {rel}"))?;
            if target.is_file() {
                out.push(StagedFile { rel, mode: None });
            }
        } else if meta.is_dir() {
            let sub = dir.open_dir_nofollow(&name)?;
            list_staged_files(stage, &sub, &rel, out)?;
        } else if meta.is_file() {
            let mode = meta.permissions().mode();
            out.push(StagedFile {
                rel,
                mode: Some(mode),
            });
        }
    }
    Ok(())
}

pub fn build_cache_settings(
    src_dir: &Path,
    dd_dir: &Path,
    fallback_cas: &Path,
    cas_env: &[(String, String)],
    xcode_major: u32,
) -> Vec<String> {
    let src_real = fs::canonicalize(src_dir).unwrap_or_else(|_| src_dir.to_path_buf());
    let _ = fs::create_dir_all(dd_dir);
    let dd_real = fs::canonicalize(dd_dir).unwrap_or_else(|_| dd_dir.to_path_buf());
    let mut out = vec!["SDK_STAT_CACHE_ENABLE=YES".to_string()];

    // Unknown / CommandLineTools (`xcode_major == 0`) or Xcode < 16 predates Swift/Clang CAS & prefix mapping; skip cleanly.
    if xcode_major < 16 {
        return out;
    }

    let maps = format!(
        "{}=/^derived-data {}=/^repo $(PROJECT_TEMP_DIR)=/^derived $(BUILT_PRODUCTS_DIR)=/^built",
        dd_real.display(),
        src_real.display()
    );
    out.extend([
        "COMPILATION_CACHE_ENABLE_CACHING=YES".to_string(),
        "SWIFT_ENABLE_PREFIX_MAPPING=YES".to_string(),
        "SWIFT_ENABLE_PROJECT_PREFIX_MAPPING=YES".to_string(),
        "CLANG_ENABLE_PREFIX_MAPPING=YES".to_string(),
        "CLANG_ENABLE_PROJECT_PREFIX_MAPPING=YES".to_string(),
        "CLANG_MODULES_BUILD_SESSION_FILE=".to_string(),
        format!("SWIFT_OTHER_PREFIX_MAPPINGS={maps}"),
        format!("CLANG_OTHER_PREFIX_MAPPINGS={maps}"),
    ]);
    if !cas_env.is_empty() {
        for (k, v) in cas_env {
            out.push(format!("{k}={v}"));
        }
    } else {
        out.push(format!(
            "COMPILATION_CACHE_CAS_PATH={}",
            fallback_cas.display()
        ));
    }
    out
}

pub(crate) const MINIMAL_SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Apply a complete post-`env_clear()` environment to a spawned build or tool subprocess,
/// preserving a deterministic minimal system `PATH` when `PATH` is omitted from `env_map`.
pub fn apply_clean_build_env(command: &mut Command, env_map: &HashMap<String, String>) {
    command.env_clear();
    if !env_map.contains_key("PATH") {
        command.env("PATH", MINIMAL_SYSTEM_PATH);
    }
    command.envs(env_map);
}

pub(crate) struct BoundedLogCollector {
    max_bytes: usize,
    head_cap: usize,
    tail_cap: usize,
    head: String,
    tail: VecDeque<String>,
    tail_bytes: usize,
    truncating: bool,
    truncated_bytes: usize,
}

impl BoundedLogCollector {
    pub(crate) fn new(max_bytes: usize) -> Self {
        let head_cap = max_bytes / 4;
        let tail_cap = max_bytes.saturating_sub(head_cap);
        Self {
            max_bytes,
            head_cap,
            tail_cap,
            head: String::new(),
            tail: VecDeque::new(),
            tail_bytes: 0,
            truncating: false,
            truncated_bytes: 0,
        }
    }

    pub(crate) fn push_str(&mut self, chunk: &str) {
        if !self.truncating {
            if self.head.len().saturating_add(chunk.len()) <= self.max_bytes {
                self.head.push_str(chunk);
                return;
            }
            let mut split_at = self.head_cap.min(self.head.len());
            while split_at > 0 && !self.head.is_char_boundary(split_at) {
                split_at -= 1;
            }
            if let Some(nl) = self.head[..split_at].rfind('\n') {
                split_at = nl + 1;
            }
            let overflow = self.head.split_off(split_at);
            self.truncating = true;
            if !overflow.is_empty() {
                self.push_tail(&overflow);
            }
        }
        self.push_tail(chunk);
    }

    fn push_tail(&mut self, chunk: &str) {
        if self.tail_cap == 0 {
            self.truncated_bytes = self.truncated_bytes.saturating_add(chunk.len());
            return;
        }
        if chunk.len() > self.tail_cap {
            self.truncated_bytes = self.truncated_bytes.saturating_add(self.tail_bytes);
            self.tail.clear();
            self.tail_bytes = 0;
            let mut start = chunk.len() - self.tail_cap;
            while start < chunk.len() && !chunk.is_char_boundary(start) {
                start += 1;
            }
            self.truncated_bytes = self.truncated_bytes.saturating_add(start);
            let slice = &chunk[start..];
            self.tail_bytes = slice.len();
            self.tail.push_back(slice.to_string());
            return;
        }
        while self.tail_bytes.saturating_add(chunk.len()) > self.tail_cap {
            if let Some(old) = self.tail.pop_front() {
                self.tail_bytes = self.tail_bytes.saturating_sub(old.len());
                self.truncated_bytes = self.truncated_bytes.saturating_add(old.len());
            } else {
                break;
            }
        }
        self.tail_bytes = self.tail_bytes.saturating_add(chunk.len());
        self.tail.push_back(chunk.to_string());
    }

    pub(crate) fn into_string(self) -> String {
        if !self.truncating {
            return self.head;
        }
        let marker = format!(
            "\n... [xcloom: omitted {} byte(s) of middle build log; full log is on disk] ...\n",
            self.truncated_bytes
        );
        let mut out = String::with_capacity(self.head.len() + marker.len() + self.tail_bytes);
        out.push_str(&self.head);
        out.push_str(&marker);
        for part in self.tail {
            out.push_str(&part);
        }
        out
    }
}

/// Terminate a subprocess and its entire process group (`-pgid`): send `SIGTERM`, wait up to
/// `grace` while polling `try_wait()` and group liveness, then `SIGKILL` the entire process group
/// so nested compiler/build trees (`swift-frontend`, `clang`, `SWBBuildService`) never linger.
pub fn terminate_process_group(child: &mut std::process::Child, grace: Duration) {
    #[cfg(unix)]
    {
        let pgid = child.id() as libc::pid_t;
        if pgid > 0 {
            unsafe {
                let _ = libc::killpg(pgid, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + grace;
        let mut leader_exited = false;
        while Instant::now() < deadline {
            if !leader_exited && matches!(child.try_wait(), Ok(Some(_))) {
                leader_exited = true;
            }
            let group_empty = if pgid > 0 {
                let rc = unsafe { libc::killpg(pgid, 0) };
                rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            } else {
                true
            };
            if leader_exited && group_empty {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if pgid > 0 {
            unsafe {
                let _ = libc::killpg(pgid, libc::SIGKILL);
            }
        }
        if !leader_exited {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = grace;
        let _ = child.kill();
        let _ = child.wait();
    }
}

pub fn run_logged_cancellable(
    cmd_args: &[String],
    cwd: &Path,
    env_map: &HashMap<String, String>,
    log_path: &Path,
    fwd: &LogForwarder,
    polite_nice: i32,
) -> Result<(i32, String)> {
    let mut full: Vec<String> = Vec::new();
    if polite_nice > 0 {
        full.push("nice".into());
        full.push("-n".into());
        full.push(polite_nice.to_string());
    }
    full.extend_from_slice(cmd_args);

    // `env_map` is the complete environment for the build. Without `env_clear` the child would
    // inherit everything the worker holds and the untrusted-build scrub would have no effect.
    let mut command = Command::new(&full[0]);
    command
        .args(&full[1..])
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_clean_build_env(&mut command, env_map);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    let mut child = command
        .spawn()
        .with_context(|| format!("spawning {}", full[0]))?;

    // Merge stderr into stdout via a reader thread
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let tx2 = tx.clone();

    // Lossy line readers: a stray non-UTF-8 byte must never stop draining the pipe (that would
    // SIGPIPE xcodebuild and misreport the build as an ordinary failure).
    std::thread::spawn(move || forward_lines_lossy(stdout, &tx));
    std::thread::spawn(move || forward_lines_lossy(stderr, &tx2));

    let mut collected = BoundedLogCollector::new(MAX_COLLECTED_LOG_BYTES);
    // Append, so the incremental build, the package-resolution retry and the fallback archive
    // of one job all stay in the full log instead of overwriting each other.
    let mut lf = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    use std::io::Write;
    let _ = writeln!(lf, "==== xcloom: {} ====", cmd_args.join(" "));

    loop {
        if fwd.canceled.load(Ordering::Relaxed) {
            fwd.write("xcloom: cancel requested by control plane (canceled, superseded, timed out or lease lost), terminating process group...\n");
            terminate_process_group(&mut child, Duration::from_millis(500));
            return Ok((130, collected.into_string()));
        }

        match rx.recv_timeout(Duration::from_millis(120)) {
            Ok(line) => {
                let with_nl = format!("{line}\n");
                let _ = lf.write_all(with_nl.as_bytes());
                collected.push_str(&with_nl);
                if line.starts_with("** ")
                    || line.starts_with("testflight:")
                    || line.starts_with("xcloom:")
                    || line.starts_with("Cache ")
                    || line.contains("error:")
                    || line.starts_with("Archive ")
                {
                    fwd.write(&with_nl);
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if let Some(status) = child.try_wait()? {
                    while let Ok(rem) = rx.try_recv() {
                        let with_nl = format!("{rem}\n");
                        let _ = lf.write_all(with_nl.as_bytes());
                        collected.push_str(&with_nl);
                    }
                    return Ok((status.code().unwrap_or(1), collected.into_string()));
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                let status = child.wait()?;
                return Ok((status.code().unwrap_or(1), collected.into_string()));
            }
        }
    }
}

/// Read `\n`-terminated lines from `r`, decoding each one lossily, until EOF or read error.
pub(crate) fn forward_lines_lossy<R: std::io::Read>(r: R, tx: &std::sync::mpsc::Sender<String>) {
    let mut reader = BufReader::new(r);
    let mut buf = Vec::with_capacity(512);
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {
                while matches!(buf.last(), Some(b'\n' | b'\r')) {
                    buf.pop();
                }
                if tx.send(String::from_utf8_lossy(&buf).into_owned()).is_err() {
                    // Receiver gone: keep draining so the child never blocks or gets SIGPIPE.
                    let _ = std::io::copy(&mut reader, &mut std::io::sink());
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

/// Status codes on a worker job call meaning "this build is no longer yours: stop".
pub(crate) fn log_response_requests_stop(status: u16) -> bool {
    matches!(status, 403 | 404 | 409 | 410)
}

/// POST the finish report, retrying transient failures (network errors, 5xx, 408/429) with
/// exponential backoff. Returns the final HTTP status, or the last error message.
pub async fn post_finish_with_retry(
    http: &Client,
    url: &str,
    token: &str,
    body: &Value,
    attempts: u32,
    base_delay: Duration,
) -> std::result::Result<u16, String> {
    let mut last_err = String::from("no attempt made");
    for attempt in 0..attempts.max(1) {
        if attempt > 0 {
            let factor = 1u32 << (attempt - 1).min(5);
            tokio::time::sleep(base_delay.saturating_mul(factor)).await;
        }
        match http
            .post(url)
            .bearer_auth(token)
            .json(body)
            .timeout(Duration::from_secs(20))
            .send()
            .await
        {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if resp.status().is_success() {
                    return Ok(code);
                }
                if !(resp.status().is_server_error() || code == 408 || code == 429) {
                    // Permanent: lease lost, build reassigned or already final.
                    return Err(format!("finish rejected with HTTP {code}"));
                }
                last_err = format!("HTTP {code}");
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!(
        "finish failed after {} attempt(s): {last_err}",
        attempts.max(1)
    ))
}

/// Per-job HTTP client: every request carries this build's lease and worker id so the control
/// plane can verify it comes from the claiming worker process.
pub fn job_scoped_client(lease_id: &str, worker_id: &str) -> Result<Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    if !lease_id.is_empty() {
        headers.insert(
            "x-xcloom-lease",
            reqwest::header::HeaderValue::from_str(lease_id)?,
        );
    }
    if !worker_id.is_empty()
        && let Ok(v) = reqwest::header::HeaderValue::from_str(worker_id)
    {
        headers.insert("x-xcloom-worker-id", v);
    }
    Ok(xcloom_core::http_client::builder()
        .tcp_nodelay(true)
        .pool_max_idle_per_host(16)
        .timeout(Duration::from_secs(60))
        .default_headers(headers)
        .build()?)
}

#[cfg(test)]
#[path = "job_io_tar_tests.rs"]
mod tar_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tenant_scoped_source_blob_fetch_sends_build_id_lease_and_worker_headers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let blob_bytes = b"struct ContentView {}\n".to_vec();
        let digest = hex::encode(Sha256::digest(&blob_bytes));
        let mf_json = serde_json::to_vec(&json!([
            { "path": "App/ContentView.swift", "sha256": digest, "size": blob_bytes.len(), "mode": 0o644 }
        ]))
        .unwrap();

        type CapturedHttpRequest = (String, String, HashMap<String, String>, String);
        let captured: Arc<Mutex<Vec<CapturedHttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cap_srv = Arc::clone(&captured);
        let mf_srv = mf_json.clone();
        let blob_srv = blob_bytes.clone();

        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let cap_c = Arc::clone(&cap_srv);
                let mf_b = mf_srv.clone();
                let bl_b = blob_srv.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        raw.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let hdr_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                    let mut lines = hdr_str.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let mut hdrs = HashMap::new();
                    let mut clen = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vt = v.trim().to_string();
                            if kl == "content-length" {
                                clen = vt.parse::<usize>().unwrap_or(0);
                            }
                            hdrs.insert(kl, vt);
                        }
                    }
                    let mut body = raw[header_end..].to_vec();
                    while body.len() < clen {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        body.extend_from_slice(&chunk[..n]);
                    }
                    body.truncate(clen);
                    let body_str = String::from_utf8_lossy(&body).into_owned();
                    cap_c
                        .lock()
                        .unwrap()
                        .push((method.clone(), path.clone(), hdrs, body_str));

                    if path.contains("/manifest") {
                        let h = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            mf_b.len()
                        );
                        let _ = sock.write_all(h.as_bytes()).await;
                        let _ = sock.write_all(&mf_b).await;
                    } else if path == "/v1/blobs/fetch-batch" {
                        // Return 404 to force fallback to GET /v1/blobs/:digest?build_id=...
                        // so both endpoints are verified in one test.
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if path.starts_with("/v1/blobs/") {
                        let h = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bl_b.len()
                        );
                        let _ = sock.write_all(h.as_bytes()).await;
                        let _ = sock.write_all(&bl_b).await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let td = tempfile::tempdir().unwrap();
        let blob_cache = td.path().join("blobs");
        let dst = td.path().join("src");
        let http = crate::shared_test_http_client();
        let base = format!("http://{addr}");

        let rep = sync_source_from_manifest_logged_with_lease(
            &http,
            &base,
            "wtok",
            "bld_99",
            &blob_cache,
            &dst,
            None,
            Some("lease_abc"),
            Some("worker_m4"),
        )
        .await
        .unwrap();
        assert_eq!(rep.files_written, 1);
        assert_eq!(
            fs::read(dst.join("App/ContentView.swift")).unwrap(),
            blob_bytes
        );

        let reqs = captured.lock().unwrap().clone();
        let batch_req = reqs
            .iter()
            .find(|(m, p, _, _)| m == "POST" && p == "/v1/blobs/fetch-batch")
            .expect("expected POST /v1/blobs/fetch-batch");
        let batch_json: Value = serde_json::from_str(&batch_req.3).unwrap();
        assert_eq!(batch_json["build_id"], json!("bld_99"));
        assert_eq!(batch_json["hashes"], json!([digest]));
        assert_eq!(
            batch_req.2.get("x-xcloom-lease").map(String::as_str),
            Some("lease_abc")
        );
        assert_eq!(
            batch_req.2.get("x-xcloom-worker-id").map(String::as_str),
            Some("worker_m4")
        );

        let single_req = reqs
            .iter()
            .find(|(m, p, _, _)| m == "GET" && p.starts_with(&format!("/v1/blobs/{digest}")))
            .expect("expected GET /v1/blobs/:digest fallback");
        assert_eq!(single_req.1, format!("/v1/blobs/{digest}?build_id=bld_99"));
        assert_eq!(
            single_req.2.get("x-xcloom-lease").map(String::as_str),
            Some("lease_abc")
        );
        assert_eq!(
            single_req.2.get("x-xcloom-worker-id").map(String::as_str),
            Some("worker_m4")
        );

        srv.abort();
    }

    #[tokio::test]
    async fn log_forwarder_heartbeats_report_phase_and_completed_phases_on_transitions() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let captured: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let hb_seen = Arc::new(tokio::sync::Notify::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cap_srv = Arc::clone(&captured);
        let notify_srv = Arc::clone(&hb_seen);

        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let cap_c = Arc::clone(&cap_srv);
                let notify_c = Arc::clone(&notify_srv);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        raw.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let hdr_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                    let mut lines = hdr_str.lines();
                    let first = lines.next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
                    let mut clen = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            clen = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                    let mut body = raw[header_end..].to_vec();
                    while body.len() < clen {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        body.extend_from_slice(&chunk[..n]);
                    }
                    body.truncate(clen);
                    if let Ok(val) = serde_json::from_slice::<Value>(&body) {
                        cap_c.lock().unwrap().push((path.clone(), val));
                    }
                    let resp = r#"{"ok":"1","cancel":false}"#;
                    let http_resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp.len(),
                        resp
                    );
                    let _ = sock.write_all(http_resp.as_bytes()).await;
                    if path.ends_with("/heartbeat") {
                        notify_c.notify_waiters();
                    }
                });
            }
        });

        let wait_hb_count = |cap: &Arc<Mutex<Vec<(String, Value)>>>,
                             notify: &Arc<tokio::sync::Notify>,
                             want: usize| {
            let cap = Arc::clone(cap);
            let notify = Arc::clone(notify);
            async move {
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    let notified = notify.notified();
                    let count = cap
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|(p, _)| p == "/v1/workers/jobs/bld_hb_1/heartbeat")
                        .count();
                    if count >= want {
                        return;
                    }
                    let rem = deadline.saturating_duration_since(Instant::now());
                    assert!(!rem.is_zero(), "timed out waiting for heartbeat #{want}");
                    let _ = tokio::time::timeout(rem, notified).await;
                }
            }
        };

        let http = crate::shared_test_http_client();
        let mut fwd = LogForwarder::start(
            http,
            format!("http://{addr}"),
            "wtok".into(),
            "bld_hb_1".into(),
            "mac-worker-1".into(),
        );

        // 1. Entering source_sync promptly emits heartbeat with `phase` and omits empty `phases`.
        fwd.enter_phase("source_sync", "Source sync");
        wait_hb_count(&captured, &hb_seen, 1).await;
        {
            let hbs: Vec<Value> = captured
                .lock()
                .unwrap()
                .iter()
                .filter(|(p, _)| p == "/v1/workers/jobs/bld_hb_1/heartbeat")
                .map(|(_, v)| v.clone())
                .collect();
            assert_eq!(hbs[0]["worker_id"], json!("mac-worker-1"));
            assert_eq!(hbs[0]["phase"], json!("source_sync"));
            assert!(
                hbs[0].get("phases").is_none(),
                "empty phases must be omitted from heartbeat payload: {}",
                hbs[0]
            );
        }

        // 2. Entering compile closes source_sync as done and emits updated `phase` + `phases`.
        fwd.enter_phase("compile", "Compile & link");
        wait_hb_count(&captured, &hb_seen, 2).await;
        {
            let hbs: Vec<Value> = captured
                .lock()
                .unwrap()
                .iter()
                .filter(|(p, _)| p == "/v1/workers/jobs/bld_hb_1/heartbeat")
                .map(|(_, v)| v.clone())
                .collect();
            let last = hbs.last().unwrap();
            assert_eq!(last["phase"], json!("compile"));
            let phases = last["phases"].as_array().expect("expected phases array");
            assert_eq!(phases.len(), 1);
            assert_eq!(phases[0]["key"], json!("source_sync"));
            assert_eq!(phases[0]["label"], json!("Source sync"));
            assert_eq!(phases[0]["status"], json!("done"));
            assert!(
                phases[0].get("metered").is_none(),
                "non-metered phase must omit `metered`: {}",
                phases[0]
            );
        }

        // 3. Explicit compile record replaces/closes active compile with metered=true and 3-decimal rounding.
        fwd.record_phase("compile", "Compile & link", 1.23456, "done", true);
        wait_hb_count(&captured, &hb_seen, 3).await;
        {
            let hbs: Vec<Value> = captured
                .lock()
                .unwrap()
                .iter()
                .filter(|(p, _)| p == "/v1/workers/jobs/bld_hb_1/heartbeat")
                .map(|(_, v)| v.clone())
                .collect();
            let last = hbs.last().unwrap();
            assert!(
                last.get("phase").is_none(),
                "cleared active phase must omit `phase`: {last}"
            );
            let phases = last["phases"].as_array().unwrap();
            assert_eq!(phases.len(), 2);
            assert_eq!(phases[1]["key"], json!("compile"));
            assert_eq!(phases[1]["seconds"], json!(1.235));
            assert_eq!(phases[1]["status"], json!("done"));
            assert_eq!(phases[1]["metered"], json!(true));
        }

        fwd.close().await;
        srv.abort();
    }

    #[test]
    fn live_phase_state_records_failed_active_phase_and_omits_unmetered_flag() {
        let fwd = LogForwarder::detached();
        fwd.enter_phase("source_sync", "Source sync");
        fwd.record_phase("source_sync", "Source sync", 0.4126, "done", false);
        fwd.enter_phase("compile", "Compile & link");
        fwd.finish_current_phase("failed");

        let snap = fwd.snapshot_phases_json();
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0]["key"], json!("source_sync"));
        assert_eq!(snap[0]["seconds"], json!(0.413));
        assert_eq!(snap[0]["status"], json!("done"));
        assert!(snap[0].get("metered").is_none());

        assert_eq!(snap[1]["key"], json!("compile"));
        assert_eq!(snap[1]["label"], json!("Compile & link"));
        assert_eq!(snap[1]["status"], json!("failed"));
        assert_eq!(snap[1]["metered"], json!(true));
    }

    #[tokio::test]
    async fn manifest_rejects_invalid_sha256_and_partial_batch_falls_back_to_single_fetch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use xcloom_core::batch_codec::encode_blob_batch;

        let b1 = b"let a = 1\n".to_vec();
        let b2 = b"let b = 2\n".to_vec();
        let d1 = hex::encode(Sha256::digest(&b1));
        let d2 = hex::encode(Sha256::digest(&b2));
        let partial_batch = encode_blob_batch(&[(d1.clone(), b1.clone())], 1).unwrap();

        let bad_mf = serde_json::to_vec(&json!([
            { "path": "App/Evil.swift", "sha256": "../../etc/passwd", "size": 10, "mode": 0o644 }
        ]))
        .unwrap();
        let good_mf = serde_json::to_vec(&json!([
            { "path": "App/A.swift", "sha256": d1, "size": b1.len(), "mode": 0o644 },
            { "path": "App/B.swift", "sha256": d2, "size": b2.len(), "mode": 0o644 }
        ]))
        .unwrap();

        let single_fetches: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sf_srv = Arc::clone(&single_fetches);
        let d2_srv = d2.clone();
        let b2_srv = b2.clone();

        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let sf = Arc::clone(&sf_srv);
                let bad_m = bad_mf.clone();
                let good_m = good_mf.clone();
                let pbatch = partial_batch.clone();
                let d2c = d2_srv.clone();
                let b2c = b2_srv.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        raw.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let hdr = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                    let path = hdr
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    let (status, ctype, body): (&str, &str, Vec<u8>) =
                        if path.contains("/bld_bad/manifest") {
                            ("200 OK", "application/json", bad_m)
                        } else if path.contains("/bld_partial/manifest") {
                            ("200 OK", "application/json", good_m)
                        } else if path == "/v1/blobs/fetch-batch" {
                            // Return ONLY 1 of 2 requested blobs -> worker must detect partial batch and fetch d2!
                            ("200 OK", "application/octet-stream", pbatch)
                        } else if path.starts_with(&format!("/v1/blobs/{d2c}")) {
                            sf.lock().unwrap().push(path);
                            ("200 OK", "application/octet-stream", b2c)
                        } else {
                            ("404 Not Found", "text/plain", Vec::new())
                        };
                    let resp_hdr = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp_hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });

        let td = tempfile::tempdir().unwrap();
        let http = crate::shared_test_http_client();
        let base = format!("http://{addr}");

        // 1. Invalid manifest digest MUST fail immediately.
        let bad_err = sync_source_from_manifest(
            &http,
            &base,
            "wtok",
            "bld_bad",
            &td.path().join("blobs_bad"),
            &td.path().join("dst_bad"),
        )
        .await
        .expect_err("invalid sha256 digest in manifest must be rejected");
        assert!(format!("{bad_err:#}").contains("invalid manifest sha256"));

        // 2. Partial batch response MUST fall back to fetching missing digest individually.
        let dst = td.path().join("dst_partial");
        let rep = sync_source_from_manifest(
            &http,
            &base,
            "wtok",
            "bld_partial",
            &td.path().join("blobs_partial"),
            &dst,
        )
        .await
        .expect("partial batch should fall back cleanly to single fetch");
        assert_eq!(rep.files_written, 2);
        assert_eq!(fs::read(dst.join("App/A.swift")).unwrap(), b1);
        assert_eq!(fs::read(dst.join("App/B.swift")).unwrap(), b2);
        assert_eq!(single_fetches.lock().unwrap().len(), 1);

        srv.abort();
    }

    #[tokio::test]
    async fn chunk_small_blobs_caps_count_and_bytes_and_recovers_from_413() {
        // 1. Byte cap: 5 blobs of 8 MiB each (40 MiB total) must split into 2 chunks (<= 32 MiB).
        let five_big: Vec<(String, u64)> = (0..5)
            .map(|i| (format!("{i:064x}"), 8 * 1024 * 1024))
            .collect();
        let byte_chunks = chunk_small_blobs(
            &five_big,
            MAX_WORKER_FETCH_BATCH_FILES,
            MAX_WORKER_FETCH_BATCH_BYTES,
        );
        assert_eq!(byte_chunks.len(), 2);
        assert_eq!(byte_chunks[0].len(), 4);
        assert_eq!(byte_chunks[1].len(), 1);

        // 2. Count cap: 260 tiny blobs must split into 128 + 128 + 4.
        let many_small: Vec<(String, u64)> = (0..260).map(|i| (format!("{i:064x}"), 128)).collect();
        let count_chunks = chunk_small_blobs(
            &many_small,
            MAX_WORKER_FETCH_BATCH_FILES,
            MAX_WORKER_FETCH_BATCH_BYTES,
        );
        assert_eq!(count_chunks.len(), 3);
        assert_eq!(count_chunks[0].len(), 128);
        assert_eq!(count_chunks[1].len(), 128);
        assert_eq!(count_chunks[2].len(), 4);

        // 3. End-to-end 413 fallback: when POST /v1/blobs/fetch-batch returns 413 Payload Too
        //    Large, worker falls back to individual GET /v1/blobs/:sha256 for every missing blob.
        let b1 = b"alpha-413-fallback".to_vec();
        let b2 = b"beta-413-fallback".to_vec();
        let h1 = hex::encode(Sha256::digest(&b1));
        let h2 = hex::encode(Sha256::digest(&b2));
        let manifest_json = serde_json::to_vec(&json!([
            { "path": "App/One.swift", "sha256": h1, "size": b1.len(), "mode": 0o644 },
            { "path": "App/Two.swift", "sha256": h2, "size": b2.len(), "mode": 0o644 },
        ]))
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let single_fetches: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sf_clone = single_fetches.clone();
        let h1_c = h1.clone();
        let h2_c = h2.clone();
        let b1_c = b1.clone();
        let b2_c = b2.clone();

        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let sf = sf_clone.clone();
                let mf = manifest_json.clone();
                let h1 = h1_c.clone();
                let h2 = h2_c.clone();
                let b1 = b1_c.clone();
                let b2 = b2_c.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("");
                    let (status, ct, body): (&str, &str, Vec<u8>) = if path.ends_with("/manifest") {
                        ("200 OK", "application/json", mf)
                    } else if path == "/v1/blobs/fetch-batch" {
                        (
                            "413 Payload Too Large",
                            "application/json",
                            br#"{"error":"batch response size exceeds limit"}"#.to_vec(),
                        )
                    } else if let Some(rest) = path.strip_prefix("/v1/blobs/") {
                        let sha = rest.split('?').next().unwrap_or("");
                        sf.lock().unwrap().push(sha.to_string());
                        if sha == h1 {
                            ("200 OK", "application/octet-stream", b1)
                        } else if sha == h2 {
                            ("200 OK", "application/octet-stream", b2)
                        } else {
                            ("404 Not Found", "application/json", b"{}".to_vec())
                        }
                    } else {
                        ("404 Not Found", "application/json", b"{}".to_vec())
                    };
                    let hdr = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });

        let td = tempfile::tempdir().unwrap();
        let http = crate::shared_test_http_client();
        let dst = td.path().join("dst_413");
        let rep = sync_source_from_manifest(
            &http,
            &base,
            "wtok",
            "bld_413",
            &td.path().join("blobs_413"),
            &dst,
        )
        .await
        .expect("worker must recover cleanly from 413 fetch-batch via single GET fallback");
        assert_eq!(rep.files_written, 2);
        assert_eq!(fs::read(dst.join("App/One.swift")).unwrap(), b1);
        assert_eq!(fs::read(dst.join("App/Two.swift")).unwrap(), b2);
        assert_eq!(single_fetches.lock().unwrap().len(), 2);

        srv.abort();
    }

    #[test]
    fn bounded_log_collector_caps_memory_preserving_head_and_tail() {
        let mut small = BoundedLogCollector::new(1024);
        small.push_str("line 1\n");
        small.push_str("line 2\n");
        assert_eq!(small.into_string(), "line 1\nline 2\n");

        let mut big = BoundedLogCollector::new(512);
        big.push_str("HEAD_SENTINEL\n");
        for i in 0..200 {
            big.push_str(&format!("middle noisy log line #{i:04}\n"));
        }
        big.push_str("TAIL_SENTINEL\n");
        let out = big.into_string();
        assert!(out.contains("HEAD_SENTINEL"), "head lost: {out}");
        assert!(out.contains("TAIL_SENTINEL"), "tail lost: {out}");
        assert!(out.contains("omitted"), "expected truncation marker: {out}");
        assert!(
            out.len() <= 768,
            "collector output must stay bounded, got {} bytes",
            out.len()
        );
    }

    #[cfg(unix)]
    #[test]
    fn terminate_process_group_sigkills_stubborn_grandchild() {
        use std::os::unix::process::CommandExt;

        let td = tempfile::tempdir().unwrap();
        let pid_file = td.path().join("grandchild.pid");
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            &format!(
                "trap '' TERM; (/bin/sh -c 'trap \"\" TERM; sleep 30' & echo $! > '{}'; wait)",
                pid_file.display()
            ),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);

        let mut child = cmd.spawn().expect("spawn stubborn process group");
        let deadline = Instant::now() + Duration::from_secs(3);
        let grandchild_pid: libc::pid_t = loop {
            if let Ok(txt) = fs::read_to_string(&pid_file)
                && let Ok(p) = txt.trim().parse::<libc::pid_t>()
                && p > 0
            {
                break p;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for grandchild pid"
            );
            std::thread::sleep(Duration::from_millis(15));
        };

        terminate_process_group(&mut child, Duration::from_millis(100));

        // Verify grandchild is actually terminated after SIGKILL to `-pgid`.
        let kill_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let alive = unsafe { libc::kill(grandchild_pid, 0) } == 0;
            if !alive {
                break;
            }
            if Instant::now() >= kill_deadline {
                unsafe {
                    let _ = libc::kill(grandchild_pid, libc::SIGKILL);
                }
                panic!("grandchild pid {grandchild_pid} survived terminate_process_group");
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }
}
