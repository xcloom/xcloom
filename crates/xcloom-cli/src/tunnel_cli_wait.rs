//! Blocking waits on a tunnel room: `xcloom tunnel status --wait` / `--wait-seq` and
//! `xcloom tunnel wait --for paired|ack|pin|trace|crash|feedback|any`.
//!
//! Both go through [`wait_until`]: check, then sleep with backoff (cut short by a file-change
//! wake-up), until the condition holds, the timeout passes (`XCLOOM-TUNNEL-WAIT-TIMEOUT`), or the
//! shutdown signal arrives (`interrupted`).
//!
//! `paired` and `ack` read the room status from the relay the way `tunnel status` does
//! (`host-poll?after_seq=0&wait_ms=0`, which removes nothing and decrypts nothing). `pin`,
//! `trace` and `crash` never talk to the relay: `xcloom preview --live` owns the encrypted device channel and
//! indexes every artifact it persists in `<artifacts_dir>/events.jsonl`; the wait only reads that
//! file, so it cannot steal a payload or move the session's replay cursor.

use crate::output::CliError;
use crate::preview_live::artifacts::events::{
    artifact_event_baseline, match_next_artifact_event, read_artifact_events, ArtifactEventKind,
    ArtifactEventLine, ARTIFACT_EVENTS_FILE,
};
use crate::tunnel_cli::{TunnelStatePaths, TunnelStatusOptions};
use anyhow::Result;
use clap::{Args, ValueEnum};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Default maximum wait duration (`--timeout 300`, `0` waits forever).
pub(crate) const DEFAULT_STATUS_WAIT_TIMEOUT_SECS: u64 = 300;

/// How often a wait checks its condition: first after `initial`, then doubling up to `max`. A
/// change in a watched artifacts directory cuts the sleep short. The CLI and MCP always use the
/// default (250 ms, then up to 1 s); tests that drive a local relay pass shorter intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusWaitPolling {
    pub initial: Duration,
    pub max: Duration,
    /// Optional sub-second deadline override for tests (`None` uses `timeout_secs`).
    pub timeout_override: Option<Duration>,
}

impl Default for StatusWaitPolling {
    fn default() -> Self {
        Self {
            initial: Duration::from_millis(250),
            max: Duration::from_millis(1_000),
            timeout_override: None,
        }
    }
}

/// Returns `true` when `status` satisfies `--wait` (`paired == true`) and optional `--wait-seq N`
/// (`room.device_cursor_seq >= N`).
pub(crate) fn status_satisfies_wait(status: &Value, wait_seq: Option<u64>) -> bool {
    if status["paired"].as_bool() != Some(true) {
        return false;
    }
    match wait_seq {
        None => true,
        Some(target_seq) => status["room"]["device_cursor_seq"]
            .as_u64()
            .is_some_and(|cur| cur >= target_seq),
    }
}

fn describe_wait_condition(wait_seq: Option<u64>) -> String {
    match wait_seq {
        Some(seq) => format!("device pairing and room.device_cursor_seq >= {seq}"),
        None => "device pairing (paired == true)".to_string(),
    }
}

/// What a wait is for, in its error messages.
pub(crate) struct WaitLabels<'a> {
    /// `tunnel status --wait` or `tunnel wait`.
    pub(crate) command: &'a str,
    pub(crate) condition: String,
}

async fn next_wake(wake: &mut Option<tokio::sync::mpsc::UnboundedReceiver<()>>) {
    match wake {
        Some(rx) => {
            if rx.recv().await.is_none() {
                *wake = None;
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// A relay request of `tunnel status` that failed. `status` is the HTTP status, or `None` when
/// no answer came back (connection refused or reset, timeout); then the request error is the
/// `source`, so `{:#}` prints its whole chain ("tcp connect error: Connection refused ...") as the
/// earlier `with_context` did, and `xcloom explain` still recognizes it. The message is the one
/// `tunnel status` has always printed.
#[derive(Debug)]
pub(crate) struct RelayRequestFailed {
    pub(crate) status: Option<u16>,
    message: String,
    source: Option<reqwest::Error>,
}

impl std::fmt::Display for RelayRequestFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RelayRequestFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl RelayRequestFailed {
    /// The relay answered with HTTP `status`.
    pub(crate) fn err(status: Option<u16>, message: String) -> anyhow::Error {
        anyhow::Error::new(Self {
            status,
            message,
            source: None,
        })
    }

    /// The request got no answer; `message` says what was asked.
    pub(crate) fn no_answer(message: String, source: reqwest::Error) -> anyhow::Error {
        anyhow::Error::new(Self {
            status: None,
            message,
            source: Some(source),
        })
    }

    /// Worth asking again: no answer, a 5xx, 408 or 429. Any other 4xx (401 token, 403, 404 or
    /// 410 room gone) will not change by waiting.
    pub(crate) fn is_transient(status: Option<u16>) -> bool {
        match status {
            None => true,
            Some(s) => s >= 500 || s == 408 || s == 429,
        }
    }
}

/// One look at the condition a wait is for.
pub(crate) trait WaitCheck {
    /// `Some(event)` once the condition holds.
    async fn check(&mut self) -> Result<Option<Value>>;
}

/// Run `check` until it returns `Some`, the timeout passes, or `shutdown` resolves. Between
/// checks it sleeps with exponential backoff (`poll`); a message on `wake` ends the sleep early.
pub(crate) async fn wait_until<C, S>(
    timeout_secs: u64,
    poll: StatusWaitPolling,
    labels: WaitLabels<'_>,
    check: &mut C,
    mut wake: Option<tokio::sync::mpsc::UnboundedReceiver<()>>,
    shutdown: S,
) -> Result<Value>
where
    C: WaitCheck,
    S: Future<Output = ()>,
{
    let timeout = poll
        .timeout_override
        .or_else(|| (timeout_secs > 0).then(|| Duration::from_secs(timeout_secs)));
    let deadline = timeout.map(|d| Instant::now() + d);
    let mut backoff = poll.initial;
    let interrupted = || {
        CliError::err(
            "interrupted",
            format!("xcloom {} canceled by shutdown signal", labels.command),
        )
    };
    tokio::pin!(shutdown);

    loop {
        let found = tokio::select! {
            _ = &mut shutdown => return Err(interrupted()),
            res = check.check() => res?,
        };
        if let Some(val) = found {
            return Ok(val);
        }

        let sleep_dur = match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    return Err(CliError::err(
                        "timeout",
                        format!(
                            "XCLOOM-TUNNEL-WAIT-TIMEOUT: timed out after {timeout_secs}s waiting for {}",
                            labels.condition
                        ),
                    ));
                }
                backoff.min(dl.saturating_duration_since(now))
            }
            None => backoff,
        };

        tokio::select! {
            _ = &mut shutdown => return Err(interrupted()),
            _ = tokio::time::sleep(sleep_dur) => {
                backoff = (backoff.saturating_mul(2)).min(poll.max);
            }
            _ = next_wake(&mut wake) => {
                // Something changed on disk: look again at once, and soon after.
                backoff = poll.initial;
            }
        }
    }
}

/// Repeatedly invoke `poll_once` with exponential backoff (`opts.poll`) until
/// [`status_satisfies_wait`] becomes true, `opts.timeout_secs` elapses (when `> 0`), or
/// `shutdown` resolves.
pub(crate) async fn wait_for_tunnel_status_with_shutdown<F, Fut, S>(
    opts: &TunnelStatusOptions,
    poll_once: F,
    shutdown: S,
) -> Result<Value>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Value>>,
    S: Future<Output = ()>,
{
    struct StatusCheck<F> {
        poll_once: F,
        wait_seq: Option<u64>,
    }
    impl<F, Fut> WaitCheck for StatusCheck<F>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<Value>>,
    {
        async fn check(&mut self) -> Result<Option<Value>> {
            let val = (self.poll_once)().await?;
            Ok(status_satisfies_wait(&val, self.wait_seq).then_some(val))
        }
    }
    wait_until(
        opts.timeout_secs,
        opts.poll,
        WaitLabels {
            command: "tunnel status --wait",
            condition: describe_wait_condition(opts.wait_seq),
        },
        &mut StatusCheck {
            poll_once,
            wait_seq: opts.wait_seq,
        },
        None,
        shutdown,
    )
    .await
}

// ---------------------------------------------------------------------------
// `xcloom tunnel wait`
// ---------------------------------------------------------------------------

/// The command `xcloom preview --live` prints so an agent can block until the device pairs.
pub(crate) fn wait_hint_command(room_id: &str) -> String {
    format!("xcloom tunnel wait --room-id {room_id} --for paired --json")
}

/// `room_id` and the `tunnel wait` command, printed under the `preview --live` banner.
pub(crate) fn render_live_room_lines(room_id: &str) -> String {
    if room_id.trim().is_empty() {
        return String::new();
    }
    format!(
        "room_id   : {room_id}\nwait      : {}\nfeedback  : xcloom tunnel wait --room-id {room_id} --for feedback --json\n",
        wait_hint_command(room_id)
    )
}

/// An event `xcloom tunnel wait --for` can wait for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitFor {
    /// A device paired with the room
    Paired,
    /// The device's cursor reached `--wait-seq` (it fetched that push)
    Ack,
    /// The device sent a Circle & Pin note
    Pin,
    /// The device sent a Capture 15s Trace
    Trace,
    /// The .dev app reported that an earlier process of it crashed
    Crash,
    /// `pin` or `trace`
    Feedback,
    /// `paired`, `pin`, `trace` or `crash`
    Any,
}

fn parse_wait_for(raw: &str) -> std::result::Result<WaitFor, String> {
    <WaitFor as ValueEnum>::from_str(raw.trim(), true).map_err(|_| {
        format!(
            "unknown wait event '{raw}' (expected paired, ack, pin, trace, crash, feedback or any)"
        )
    })
}

/// MCP `for`: one string (comma-separated) or an array of strings, parsed like the CLI flag.
fn deserialize_wait_for<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<WaitFor>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        One(String),
        Many(Vec<String>),
    }
    let items = match Option::<Raw>::deserialize(d)? {
        None => Vec::new(),
        Some(Raw::One(s)) => s.split(',').map(str::to_string).collect(),
        Some(Raw::Many(v)) => v,
    };
    items
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| parse_wait_for(s).map_err(serde::de::Error::custom))
        .collect()
}

/// What one `tunnel wait` waits for, after defaults and aliases are applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct WaitTargets {
    pub(crate) paired: bool,
    /// `ack`: the device cursor seq to reach.
    pub(crate) ack_seq: Option<u64>,
    pub(crate) pin: bool,
    pub(crate) trace: bool,
    pub(crate) crash: bool,
}

impl WaitTargets {
    pub(crate) fn wants_artifacts(&self) -> bool {
        !self.artifact_kinds().is_empty()
    }

    /// The `events.jsonl` kinds this wait answers with.
    pub(crate) fn artifact_kinds(&self) -> Vec<ArtifactEventKind> {
        [
            (self.pin, ArtifactEventKind::Pin),
            (self.trace, ArtifactEventKind::Trace),
            (self.crash, ArtifactEventKind::Crash),
        ]
        .into_iter()
        .filter_map(|(on, kind)| on.then_some(kind))
        .collect()
    }

    pub(crate) fn wants_status(&self) -> bool {
        self.paired || self.ack_seq.is_some()
    }

    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.paired {
            parts.push("device pairing".to_string());
        }
        if let Some(n) = self.ack_seq {
            parts.push(format!("device cursor seq >= {n}"));
        }
        if self.pin {
            parts.push("a Circle & Pin note".to_string());
        }
        if self.trace {
            parts.push("a 15 s trace".to_string());
        }
        if self.crash {
            parts.push("a crash report".to_string());
        }
        parts.join(" or ")
    }
}

/// Resolve `--for`, `--wait-seq` and `--since-seq`. No `--for` means `paired`, or `ack` when
/// `--wait-seq` is given. Combinations that cannot mean anything are usage errors.
pub(crate) fn resolve_wait_targets(
    for_events: &[WaitFor],
    wait_seq: Option<u64>,
    since_seq: Option<u64>,
) -> std::result::Result<WaitTargets, String> {
    let defaulted = [if wait_seq.is_some() {
        WaitFor::Ack
    } else {
        WaitFor::Paired
    }];
    let events = if for_events.is_empty() {
        &defaulted[..]
    } else {
        for_events
    };
    let mut t = WaitTargets::default();
    let mut ack = false;
    for e in events {
        match e {
            WaitFor::Paired => t.paired = true,
            WaitFor::Ack => ack = true,
            WaitFor::Pin => t.pin = true,
            WaitFor::Trace => t.trace = true,
            WaitFor::Crash => t.crash = true,
            WaitFor::Feedback => (t.pin, t.trace) = (true, true),
            WaitFor::Any => (t.paired, t.pin, t.trace, t.crash) = (true, true, true, true),
        }
    }
    match (ack, wait_seq) {
        (true, Some(n)) => t.ack_seq = Some(n),
        (true, None) => return Err("`--for ack` needs `--wait-seq N`".to_string()),
        (false, Some(_)) => {
            return Err("`--wait-seq` only applies to `--for ack`".to_string());
        }
        (false, None) => {}
    }
    if since_seq.is_some() && !t.wants_artifacts() {
        return Err(
            "`--since-seq` only applies to `--for pin`, `trace`, `crash`, `feedback` or `any`"
                .to_string(),
        );
    }
    Ok(t)
}

/// `xcloom tunnel wait` flags.
#[derive(Args, Clone, Debug)]
pub struct TunnelWaitArgs {
    #[command(flatten)]
    room: crate::args::RelayRoom,
    /// Events to wait for, comma-separated or repeated [default: paired, or ack with --wait-seq]
    #[arg(long = "for", value_name = "EVENTS", value_enum, value_delimiter = ',')]
    for_events: Vec<WaitFor>,
    /// For `ack`: wait until the device cursor seq reaches N
    #[arg(long = "wait-seq", value_name = "N")]
    wait_seq: Option<u64>,
    /// For pin/trace/crash: only events after this seq [default: the last event already saved]
    #[arg(long = "since-seq", value_name = "N")]
    since_seq: Option<u64>,
    /// Directory `xcloom preview --live` saves device artifacts in [default: from the room state]
    #[arg(long = "artifacts-dir", value_name = "PATH")]
    artifacts_dir: Option<PathBuf>,
    /// Maximum seconds to wait (0 waits indefinitely)
    #[arg(long, value_name = "SECS", default_value_t = DEFAULT_STATUS_WAIT_TIMEOUT_SECS)]
    timeout: u64,
    /// Print the event as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

fn default_wait_timeout_secs() -> u64 {
    DEFAULT_STATUS_WAIT_TIMEOUT_SECS
}

/// Options for `xcloom tunnel wait` and MCP `xcloom_tunnel` `action: "wait"`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct TunnelWaitOptions {
    pub relay_url: Option<String>,
    pub room_id: Option<String>,
    pub room_token: Option<String>,
    #[serde(
        rename = "for",
        alias = "for_events",
        deserialize_with = "deserialize_wait_for"
    )]
    pub for_events: Vec<WaitFor>,
    pub wait_seq: Option<u64>,
    pub since_seq: Option<u64>,
    pub artifacts_dir: Option<PathBuf>,
    #[serde(default = "default_wait_timeout_secs", alias = "timeout")]
    pub timeout_secs: u64,
    /// Not a CLI flag or MCP field: always the default outside tests.
    #[serde(skip)]
    pub poll: StatusWaitPolling,
}

impl Default for TunnelWaitOptions {
    fn default() -> Self {
        Self {
            relay_url: None,
            room_id: None,
            room_token: None,
            for_events: Vec::new(),
            wait_seq: None,
            since_seq: None,
            artifacts_dir: None,
            timeout_secs: DEFAULT_STATUS_WAIT_TIMEOUT_SECS,
            poll: StatusWaitPolling::default(),
        }
    }
}

impl From<TunnelWaitArgs> for TunnelWaitOptions {
    fn from(a: TunnelWaitArgs) -> Self {
        Self {
            relay_url: a.room.relay_url,
            room_id: a.room.room_id,
            room_token: a.room.room_token,
            for_events: a.for_events,
            wait_seq: a.wait_seq,
            since_seq: a.since_seq,
            artifacts_dir: a.artifacts_dir,
            timeout_secs: a.timeout,
            poll: StatusWaitPolling::default(),
        }
    }
}

/// Where the artifacts directory of a wait came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArtifactsDirSource {
    Flag,
    RoomState,
    /// `./.xcloom/preview-artifacts`, used only when it exists.
    WorkingDir,
}

/// Pick the artifacts directory: `--artifacts-dir`, then the one `preview --live` recorded in the
/// room state, then `./.xcloom/preview-artifacts` if it exists. A path from the flag or the room
/// state may not exist yet (the wait watches for it).
pub(crate) fn resolve_artifacts_dir(
    flag: Option<&Path>,
    room_state: Option<&Path>,
    cwd_candidate: &Path,
    cwd_candidate_exists: bool,
) -> std::result::Result<(PathBuf, ArtifactsDirSource), String> {
    if let Some(p) = flag {
        return Ok((p.to_path_buf(), ArtifactsDirSource::Flag));
    }
    if let Some(p) = room_state {
        return Ok((p.to_path_buf(), ArtifactsDirSource::RoomState));
    }
    if cwd_candidate_exists {
        return Ok((cwd_candidate.to_path_buf(), ArtifactsDirSource::WorkingDir));
    }
    Err(format!(
        "no artifacts directory to watch: the room state names none (start `xcloom preview --live` first) and {} does not exist; pass --artifacts-dir <PATH>",
        cwd_candidate.display()
    ))
}

/// The JSON a wait returns for an artifact event.
pub(crate) fn artifact_event_json(
    line: &ArtifactEventLine,
    room_id: Option<&str>,
    artifacts_dir: &Path,
    elapsed_ms: u64,
) -> Value {
    let mut v = serde_json::to_value(line).unwrap_or(Value::Null);
    if let Some(obj) = v.as_object_mut() {
        let event = obj.get("kind").cloned().unwrap_or(Value::Null);
        obj.insert("ok".into(), json!(true));
        obj.insert("event".into(), event);
        obj.insert("room_id".into(), json!(room_id));
        obj.insert("elapsed_ms".into(), json!(elapsed_ms));
        obj.insert("artifacts_dir".into(), json!(artifacts_dir));
        obj.insert(
            "events_file".into(),
            json!(artifacts_dir.join(ARTIFACT_EVENTS_FILE)),
        );
    }
    v
}

/// The JSON a wait returns for `paired` or `ack`: the `tunnel status --json` object under `status`.
pub(crate) fn status_event_json(
    status: &Value,
    ack_seq: Option<u64>,
    room_id: Option<&str>,
    elapsed_ms: u64,
) -> Value {
    let room_id = status["room"]["room_id"].as_str().or(room_id);
    let mut v = json!({
        "ok": true,
        "event": if ack_seq.is_some() { "ack" } else { "paired" },
        "room_id": room_id,
        "elapsed_ms": elapsed_ms,
        "status": status,
    });
    if let Some(n) = ack_seq {
        v["wait_seq"] = json!(n);
        v["device_cursor_seq"] = status["room"]["device_cursor_seq"].clone();
    }
    v
}

/// Watches the artifacts directory (or, until it exists, its nearest existing parent) and sends
/// a wake-up on every change. Without it the wait still sees new events, at the poll interval.
struct ArtifactsDirWatcher {
    target: PathBuf,
    watched: Option<PathBuf>,
    watcher: Option<notify::RecommendedWatcher>,
    tx: tokio::sync::mpsc::UnboundedSender<()>,
}

impl ArtifactsDirWatcher {
    fn new(target: PathBuf) -> (Self, tokio::sync::mpsc::UnboundedReceiver<()>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut w = Self {
            target,
            watched: None,
            watcher: None,
            tx,
        };
        w.arm();
        (w, rx)
    }

    /// Watch the target, or its nearest existing ancestor while it does not exist yet.
    fn arm(&mut self) {
        use notify::Watcher;
        let Some(want) = self
            .target
            .ancestors()
            .find(|p| p.is_dir())
            .map(Path::to_path_buf)
        else {
            return;
        };
        if self.watched.as_ref() == Some(&want) {
            return;
        }
        if self.watcher.is_none() {
            let tx = self.tx.clone();
            self.watcher = notify::recommended_watcher(move |_res| {
                let _ = tx.send(());
            })
            .ok();
        }
        let Some(watcher) = self.watcher.as_mut() else {
            return;
        };
        if let Some(old) = self.watched.take() {
            let _ = watcher.unwatch(&old);
        }
        if watcher
            .watch(&want, notify::RecursiveMode::NonRecursive)
            .is_ok()
        {
            self.watched = Some(want);
        }
    }
}

/// A `tunnel wait` with its targets, room, artifacts directory and baseline fixed. Events
/// persisted after [`prepare_tunnel_wait`] returns are new to it; earlier ones are not.
pub(crate) struct PreparedWait {
    check: TunnelWaitCheck,
    wake: Option<tokio::sync::mpsc::UnboundedReceiver<()>>,
    timeout_secs: u64,
    poll: StatusWaitPolling,
}

/// Resolve the options of one `tunnel wait` and take its baseline. Usage errors and a missing
/// artifacts directory source fail here, before anything is polled.
pub(crate) fn prepare_tunnel_wait(
    opts: &TunnelWaitOptions,
    paths: &TunnelStatePaths,
) -> Result<PreparedWait> {
    let targets = resolve_wait_targets(&opts.for_events, opts.wait_seq, opts.since_seq)
        .map_err(|m| CliError::err("usage_error", format!("xcloom tunnel wait: {m}")))?;
    // The room token goes to this URL: refuse plain http:// to another host before anything is
    // printed or polled, whichever events the wait is for.
    let flag_relay = super::opt_trim(opts.relay_url.as_deref());
    if let Some(raw) = flag_relay.as_deref() {
        check_relay_url("--relay-url", raw)?;
    }
    let started = Instant::now();
    let room_id = super::opt_trim(opts.room_id.as_deref())
        .or_else(|| super::env_trim("XCLOOM_ROOM_ID", "VELOX_ROOM_ID"));
    let saved = crate::tunnel_cli::load_saved_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        room_id.as_deref(),
    )
    .filter(|s| room_id.as_deref().is_none_or(|r| r == s.room_id));
    let room_id = room_id.or_else(|| saved.as_ref().map(|s| s.room_id.clone()));
    if targets.wants_status() {
        // Checked before the "waiting for" line: the relay would refuse on the first check anyway.
        let token = super::opt_trim(opts.room_token.as_deref())
            .or_else(|| super::env_trim("XCLOOM_ROOM_TOKEN", "VELOX_ROOM_TOKEN"))
            .or_else(|| saved.as_ref().map(|s| s.room_token.clone()));
        let relay = match flag_relay {
            Some(r) => Some(r),
            None => match super::env_trim("XCLOOM_TUNNEL_URL", "VELOX_TUNNEL_URL") {
                Some(v) => {
                    check_relay_url("XCLOOM_TUNNEL_URL", &v)?;
                    Some(v)
                }
                None => match saved.as_ref() {
                    // A room state file is checked like the flag: a bad URL there fails before
                    // the wait starts, not on its first status check.
                    Some(s) => {
                        check_relay_url("room state relay_url", &s.relay_url)?;
                        check_relay_url("room state host relay", s.host_relay())?;
                        Some(s.relay_url.clone())
                    }
                    None => None,
                },
            },
        };
        if room_id.is_none() || token.is_none() || relay.is_none() {
            return Err(CliError::err(
                "invalid_arguments",
                format!(
                    "xcloom tunnel wait: no tunnel room to wait on for {}: pass --room-id with --room-token and --relay-url, or start one with `xcloom preview --live` or `xcloom tunnel start`",
                    targets.describe()
                ),
            ));
        }
    }

    let artifacts = if targets.wants_artifacts() {
        let cwd_candidate = std::env::current_dir()
            .unwrap_or_default()
            .join(".xcloom")
            .join("preview-artifacts");
        let (dir, _source) = resolve_artifacts_dir(
            opts.artifacts_dir.as_deref(),
            saved.as_ref().and_then(|s| s.artifacts_dir.as_deref()),
            &cwd_candidate,
            cwd_candidate.is_dir(),
        )
        .map_err(|m| CliError::err("invalid_arguments", format!("xcloom tunnel wait: {m}")))?;
        let baseline = match opts.since_seq {
            Some(n) => n,
            None => artifact_event_baseline(&read_artifact_events(&dir)?),
        };
        Some((dir, baseline))
    } else {
        None
    };

    let status_opts = TunnelStatusOptions {
        relay_url: opts.relay_url.clone(),
        room_id: room_id.clone(),
        room_token: opts.room_token.clone(),
        wait: true,
        timeout_secs: opts.timeout_secs,
        wait_seq: targets.ack_seq,
        poll: opts.poll,
    };
    let (watcher, wake) = match &artifacts {
        Some((dir, _)) => {
            let (w, rx) = ArtifactsDirWatcher::new(dir.clone());
            (Some(w), Some(rx))
        }
        None => (None, None),
    };
    Ok(PreparedWait {
        check: TunnelWaitCheck {
            targets,
            artifacts,
            watcher,
            status_opts,
            paths: paths.clone(),
            room_id,
            started,
            relay_down: None,
            report_relay: true,
        },
        wake,
        timeout_secs: opts.timeout_secs,
        poll: opts.poll,
    })
}

/// `raw` as a relay URL `tunnel status` would send the room token to (`https://`, or `http://`
/// to a loopback host), else an `invalid_arguments` error naming where it came from.
fn check_relay_url(source: &str, raw: &str) -> Result<()> {
    xcloom_core::edge_tunnel::normalize_relay_base_url(raw)
        .map(|_| ())
        .map_err(|e| {
            CliError::err(
                "invalid_arguments",
                format!("xcloom tunnel wait: {source}: {e:#}"),
            )
        })
}

impl PreparedWait {
    /// `waiting for ... in room rm_... (events after seq N in <dir>)`, for stderr.
    pub(crate) fn describe(&self) -> String {
        let c = &self.check;
        let mut line = format!(
            "xcloom tunnel wait: waiting for {} in room {}",
            c.targets.describe(),
            c.room_id.as_deref().unwrap_or("(none)")
        );
        if let Some((dir, since)) = &c.artifacts {
            line.push_str(&format!(" (events after seq {since} in {})", dir.display()));
        }
        line
    }

    /// Print nothing on stderr while waiting (`--json`): no relay outage or recovery lines.
    pub(crate) fn quiet(mut self) -> Self {
        self.check.report_relay = false;
        self
    }

    /// Block until an event arrives, the timeout passes, or `shutdown` resolves.
    pub(crate) async fn run<S>(mut self, shutdown: S) -> Result<Value>
    where
        S: Future<Output = ()>,
    {
        let condition = self.check.targets.describe();
        let since = self.check.artifacts.as_ref().map(|(_, n)| *n);
        let res = wait_until(
            self.timeout_secs,
            self.poll,
            WaitLabels {
                command: "tunnel wait",
                condition,
            },
            &mut self.check,
            self.wake.take(),
            shutdown,
        )
        .await;
        match (res, since) {
            (Err(e), Some(n)) => Err(with_resume_hint(e, n)),
            (res, _) => res,
        }
    }
}

/// `e` with how to wait again without missing a feedback event: `--since-seq` of the baseline
/// (nothing after it was returned). Keeps the error code, so `XCLOOM-TUNNEL-WAIT-TIMEOUT` stays
/// at the start of the message.
fn with_resume_hint(e: anyhow::Error, since: u64) -> anyhow::Error {
    let hint = format!("; to wait again without missing an event, pass --since-seq {since}");
    match e.downcast_ref::<CliError>() {
        Some(c) => CliError::with_facts(c.code, format!("{}{hint}", c.message), c.facts.clone()),
        None => anyhow::anyhow!("{e:#}{hint}"),
    }
}

/// Block until the room reaches one of the `--for` events. Returns the event JSON.
pub(crate) async fn execute_tunnel_wait<S>(
    opts: &TunnelWaitOptions,
    paths: &TunnelStatePaths,
    shutdown: S,
) -> Result<Value>
where
    S: Future<Output = ()>,
{
    prepare_tunnel_wait(opts, paths)?.run(shutdown).await
}

/// The condition of one `tunnel wait`: the next artifact event after the baseline (read from
/// `events.jsonl` only), else the room status from the relay.
struct TunnelWaitCheck {
    targets: WaitTargets,
    artifacts: Option<(PathBuf, u64)>,
    watcher: Option<ArtifactsDirWatcher>,
    status_opts: TunnelStatusOptions,
    paths: TunnelStatePaths,
    room_id: Option<String>,
    started: Instant,
    /// The relay failure being retried, so it is reported once rather than on every check.
    relay_down: Option<String>,
    /// Print relay outages and recoveries on stderr (off with `--json`).
    report_relay: bool,
}

impl WaitCheck for TunnelWaitCheck {
    async fn check(&mut self) -> Result<Option<Value>> {
        let elapsed_ms = self.started.elapsed().as_millis() as u64;
        if let Some((dir, since)) = &self.artifacts {
            if let Some(w) = self.watcher.as_mut() {
                w.arm();
            }
            let events = read_artifact_events(dir)?;
            if let Some(line) =
                match_next_artifact_event(&events, &self.targets.artifact_kinds(), *since)
            {
                return Ok(Some(artifact_event_json(
                    line,
                    self.room_id.as_deref(),
                    dir,
                    elapsed_ms,
                )));
            }
        }
        if self.targets.wants_status() {
            let status = match crate::tunnel_cli::execute_tunnel_status_once(
                &self.status_opts,
                &self.paths,
                true,
            )
            .await
            {
                Ok(status) => {
                    if self.relay_down.take().is_some() && self.report_relay {
                        eprintln!("xcloom tunnel wait: relay answers again");
                    }
                    status
                }
                Err(e)
                    if e.downcast_ref::<RelayRequestFailed>()
                        .is_some_and(|f| RelayRequestFailed::is_transient(f.status)) =>
                {
                    // A relay hiccup ends neither the pairing wait nor the feedback wait beside it.
                    let msg = format!("{e:#}");
                    if self.relay_down.as_deref() != Some(msg.as_str()) {
                        if self.report_relay {
                            eprintln!(
                                "xcloom tunnel wait: relay unreachable, still waiting: {msg}"
                            );
                        }
                        self.relay_down = Some(msg);
                    }
                    return Ok(None);
                }
                Err(e) => return Err(e),
            };
            if status_satisfies_wait(&status, self.targets.ack_seq) {
                return Ok(Some(status_event_json(
                    &status,
                    self.targets.ack_seq,
                    self.room_id.as_deref(),
                    self.started.elapsed().as_millis() as u64,
                )));
            }
        }
        Ok(None)
    }
}

/// One line for a person at the terminal.
pub(crate) fn render_wait_event_line(v: &Value) -> String {
    let secs = v["elapsed_ms"].as_u64().unwrap_or(0) as f64 / 1000.0;
    let room = v["room_id"].as_str().unwrap_or("?");
    match v["event"].as_str().unwrap_or("") {
        "paired" | "ack" => {
            let dev = v["status"]["device_fingerprint"].as_str().unwrap_or("?");
            let approval = if v["status"]["device_approved"].as_bool() == Some(true) {
                "approved"
            } else {
                "not approved yet"
            };
            let what = match v["wait_seq"].as_u64() {
                Some(n) => format!("device reached seq {n}"),
                None => "device paired".to_string(),
            };
            format!("xcloom tunnel wait: {what} in room {room} (device {dev}, {approval}) after {secs:.1} s")
        }
        kind => {
            let mut line = format!(
                "xcloom tunnel wait: {kind} #{} after {secs:.1} s: {}\n  file : {}",
                v["seq"],
                v["summary"].as_str().unwrap_or(""),
                v["artifact_path"].as_str().unwrap_or("")
            );
            if let Some(p) = v["voice_path"].as_str() {
                line.push_str(&format!("\n  voice: {p}"));
            }
            if let Some(p) = v["txt_path"].as_str() {
                line.push_str(&format!("\n  text : {p}"));
            }
            let next = if kind == "crash" { "crash" } else { "feedback" };
            line.push_str(&format!(
                "\n  next : xcloom tunnel wait --room-id {room} --for {next} --since-seq {}",
                v["seq"]
            ));
            line
        }
    }
}

pub(crate) async fn run_tunnel_wait_cli(
    args: TunnelWaitArgs,
    paths: &TunnelStatePaths,
    out: crate::output::Output,
) -> Result<()> {
    let as_json = out.json_with(args.json);
    let opts = TunnelWaitOptions::from(args);
    let mut prepared = prepare_tunnel_wait(&opts, paths)?;
    if as_json {
        // stdout carries the one result object; stderr stays empty unless the command fails.
        prepared = prepared.quiet();
    } else {
        // Printed once the baseline is taken: events persisted after this line are new.
        eprintln!("{}", prepared.describe());
    }
    let val = prepared
        .run(crate::tunnel_cli::wait_for_shutdown_signal())
        .await?;
    if as_json {
        crate::emit_json_line(serde_json::to_string(&val)?);
    } else {
        println!("{}", render_wait_event_line(&val));
    }
    Ok(())
}

#[cfg(test)]
#[path = "tunnel_cli_wait_tests.rs"]
mod tests;
