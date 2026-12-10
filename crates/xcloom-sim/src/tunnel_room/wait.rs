//! Blocking waits on a tunnel room: `xcloom tunnel status --wait` / `--wait-seq` and
//! `xcloom tunnel wait --for paired|ack|pin|trace|crash|feedback|any`.
//!
//! Both go through [`wait_until`]: check, then sleep with backoff (cut short by a file-change
//! wake-up via [`ArtifactsStatProbe`]), until the condition holds, the timeout passes
//! (`XCLOOM-TUNNEL-WAIT-TIMEOUT`), or the shutdown signal arrives (`interrupted`).
//!
//! `paired` and `ack` read the room status from the relay (`host-poll?after_seq=0&wait_ms=0`,
//! which removes nothing and decrypts nothing). `pin`, `trace` and `crash` never talk to the
//! relay: `xcloom preview --live` owns the encrypted device channel and indexes every artifact in
//! `<artifacts_dir>/events.jsonl`; the wait only reads that file.

use super::artifact_events::{
    artifact_event_baseline, match_next_artifact_event, read_artifact_events, ArtifactEventKind,
    ArtifactEventLine, ARTIFACT_EVENTS_FILE,
};
use super::execute_tunnel_status_once;
use super::state::{
    env_trim, load_saved_tunnel_room_from_paths, opt_trim, TunnelStatePaths, TunnelStatusOptions,
};
use anyhow::Result;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Default maximum wait duration (`--timeout 300`, `0` waits forever).
pub const DEFAULT_STATUS_WAIT_TIMEOUT_SECS: u64 = 300;

/// Machine-readable error category returned by tunnel wait validation and execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelWaitErrorKind {
    UsageError,
    InvalidArguments,
    Timeout,
    Interrupted,
}

impl TunnelWaitErrorKind {
    pub const fn code(self) -> &'static str {
        match self {
            Self::UsageError => "usage_error",
            Self::InvalidArguments => "invalid_arguments",
            Self::Timeout => "timeout",
            Self::Interrupted => "interrupted",
        }
    }
}

/// Structured error produced by [`wait_until`] and [`prepare_tunnel_wait`] so CLI adapters map
/// directly to `CliError` without parsing prose strings.
#[derive(Debug, Clone)]
pub struct TunnelWaitError {
    pub kind: TunnelWaitErrorKind,
    pub message: String,
}

impl TunnelWaitError {
    pub fn err(kind: TunnelWaitErrorKind, message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self {
            kind,
            message: message.into(),
        })
    }
}

impl std::fmt::Display for TunnelWaitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TunnelWaitError {}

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

async fn next_artifacts_change(probe: &mut Option<ArtifactsStatProbe>) {
    match probe {
        Some(p) => p.wait_for_change().await,
        None => std::future::pending::<()>().await,
    }
}

/// A relay request of `tunnel status` that failed. `status` is the HTTP status, or `None` when
/// no answer came back (connection refused or reset, timeout); then the request error is the
/// `source`, so `{:#}` prints its whole chain ("tcp connect error: Connection refused ...") and
/// `xcloom explain` still recognizes it.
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
/// checks it sleeps with exponential backoff (`poll`); an on-disk change observed by
/// `artifacts_probe` on Tokio's timer ends the sleep early. The deadline and probe ticks share
/// Tokio's clock, so a paused test clock drives all of them deterministically.
pub(crate) async fn wait_until<C, S>(
    timeout_secs: u64,
    poll: StatusWaitPolling,
    labels: WaitLabels<'_>,
    check: &mut C,
    mut artifacts_probe: Option<ArtifactsStatProbe>,
    shutdown: S,
) -> Result<Value>
where
    C: WaitCheck,
    S: Future<Output = ()>,
{
    let timeout = poll
        .timeout_override
        .or_else(|| (timeout_secs > 0).then(|| Duration::from_secs(timeout_secs)));
    let deadline = timeout.map(|d| tokio::time::Instant::now() + d);
    let mut backoff = poll.initial;
    let interrupted = || {
        TunnelWaitError::err(
            TunnelWaitErrorKind::Interrupted,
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
                let now = tokio::time::Instant::now();
                if now >= dl {
                    return Err(TunnelWaitError::err(
                        TunnelWaitErrorKind::Timeout,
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
            _ = next_artifacts_change(&mut artifacts_probe) => {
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

/// An event `xcloom tunnel wait --for` can wait for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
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

impl WaitFor {
    /// `(cli_name, help_text, variant)`: single source of truth for CLI `PossibleValuesParser`,
    /// `--help`, and MCP parsing.
    pub const ALL: &'static [(&'static str, &'static str, Self)] = &[
        ("paired", "A device paired with the room", Self::Paired),
        (
            "ack",
            "The device's cursor reached `--wait-seq` (it fetched that push)",
            Self::Ack,
        ),
        ("pin", "The device sent a Circle & Pin note", Self::Pin),
        ("trace", "The device sent a Capture 15s Trace", Self::Trace),
        (
            "crash",
            "The .dev app reported that an earlier process of it crashed",
            Self::Crash,
        ),
        ("feedback", "`pin` or `trace`", Self::Feedback),
        ("any", "`paired`, `pin`, `trace` or `crash`", Self::Any),
    ];

    pub fn parse(raw: &str) -> std::result::Result<Self, String> {
        let lower = raw.trim().to_ascii_lowercase();
        Self::ALL
            .iter()
            .find(|(name, _, _)| *name == lower)
            .map(|(_, _, variant)| *variant)
            .ok_or_else(|| {
                format!(
                    "unknown wait event '{raw}' (expected paired, ack, pin, trace, crash, feedback or any)"
                )
            })
    }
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
        .map(|s| WaitFor::parse(s).map_err(serde::de::Error::custom))
        .collect()
}

/// What one `tunnel wait` waits for, after defaults and aliases are applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WaitTargets {
    pub paired: bool,
    /// `ack`: the device cursor seq to reach.
    pub ack_seq: Option<u64>,
    pub pin: bool,
    pub trace: bool,
    pub crash: bool,
}

impl WaitTargets {
    pub fn wants_artifacts(&self) -> bool {
        !self.artifact_kinds().is_empty()
    }

    /// The `events.jsonl` kinds this wait answers with.
    pub fn artifact_kinds(&self) -> Vec<ArtifactEventKind> {
        [
            (self.pin, ArtifactEventKind::Pin),
            (self.trace, ArtifactEventKind::Trace),
            (self.crash, ArtifactEventKind::Crash),
        ]
        .into_iter()
        .filter_map(|(on, kind)| on.then_some(kind))
        .collect()
    }

    pub fn wants_status(&self) -> bool {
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
pub fn resolve_wait_targets(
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

fn default_wait_timeout_secs() -> u64 {
    DEFAULT_STATUS_WAIT_TIMEOUT_SECS
}

/// Options for `xcloom tunnel wait` and MCP `xcloom_tunnel` `action: "wait"`.
#[derive(Clone, PartialEq, Eq, Deserialize)]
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

impl fmt::Debug for TunnelWaitOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelWaitOptions")
            .field("relay_url", &self.relay_url)
            .field("room_id", &self.room_id)
            .field(
                "room_token",
                &self.room_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("for_events", &self.for_events)
            .field("wait_seq", &self.wait_seq)
            .field("since_seq", &self.since_seq)
            .field("artifacts_dir", &self.artifacts_dir)
            .field("timeout_secs", &self.timeout_secs)
            .field("poll", &self.poll)
            .finish()
    }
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

/// Where the artifacts directory of a wait came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArtifactsDirSource {
    Flag,
    RoomState,
    /// The working directory's project artifacts directory
    /// (`<cache_root>/preview-artifacts/repos/<repo_id>`), used only when it exists.
    WorkingDir,
}

/// Pick the artifacts directory: `--artifacts-dir`, then the one `preview --live` recorded in the
/// room state, then the working directory's project artifacts directory if it exists. A path from
/// the flag or the room state may not exist yet (the wait watches for it).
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EventsFileStamp {
    len: u64,
    #[cfg(unix)]
    mtime_sec: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    modified: Option<std::time::SystemTime>,
}

impl EventsFileStamp {
    fn from_meta(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: meta.len(),
                mtime_sec: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArtifactsWatchState {
    Missing { dir_exists: bool },
    Present(EventsFileStamp),
}

fn probe_artifacts_watch_state(target: &Path, events_file: &Path) -> ArtifactsWatchState {
    if let Ok(meta) = std::fs::metadata(events_file)
        && meta.is_file()
    {
        return ArtifactsWatchState::Present(EventsFileStamp::from_meta(&meta));
    }
    ArtifactsWatchState::Missing {
        dir_exists: target.is_dir(),
    }
}

/// Tracks `stat(2)` metadata of `<artifacts_dir>/events.jsonl` (and `<artifacts_dir>` creation
/// before the file exists) directly inside [`wait_until`]'s Tokio async loop. Avoids both macOS
/// `FSEventStream` (`fseventsd` IPC) teardown stalls and a second OS watcher thread, ignores
/// broken symlinks or unreadable siblings, catches same-second appends via file size, and cancels
/// instantaneously on drop.
pub(crate) struct ArtifactsStatProbe {
    target: PathBuf,
    events_file: PathBuf,
    interval: Duration,
    last: ArtifactsWatchState,
}

impl ArtifactsStatProbe {
    pub(crate) fn new(target: PathBuf, poll_initial: Duration) -> Self {
        let events_file = target.join(ARTIFACT_EVENTS_FILE);
        let last = probe_artifacts_watch_state(&target, &events_file);
        let interval = poll_initial.clamp(Duration::from_millis(10), Duration::from_millis(100));
        Self {
            target,
            events_file,
            interval,
            last,
        }
    }

    /// Returns `true` when `stat(2)` observes a metadata change since the previous probe.
    fn poll_changed(&mut self) -> bool {
        let next = probe_artifacts_watch_state(&self.target, &self.events_file);
        if next != self.last {
            self.last = next;
            true
        } else {
            false
        }
    }

    /// Wait on Tokio's clock until `stat(2)` observes a metadata change.
    pub(crate) async fn wait_for_change(&mut self) {
        loop {
            tokio::time::sleep(self.interval).await;
            if self.poll_changed() {
                return;
            }
        }
    }
}

/// A `tunnel wait` with its targets, room, artifacts directory and baseline fixed. Events
/// persisted after [`prepare_tunnel_wait`] returns are new to it; earlier ones are not.
pub struct PreparedWait {
    check: TunnelWaitCheck,
    artifacts_probe: Option<ArtifactsStatProbe>,
    timeout_secs: u64,
    poll: StatusWaitPolling,
}

/// Resolve the options of one `tunnel wait` and take its baseline. Usage errors and a missing
/// artifacts directory source fail here, before anything is polled.
///
/// `cwd_artifacts` is `(candidate_path, candidate_exists)` resolved from the caller's working
/// directory when neither `--artifacts-dir` nor the room state names an artifacts directory.
pub fn prepare_tunnel_wait(
    opts: &TunnelWaitOptions,
    paths: &TunnelStatePaths,
    cwd_artifacts: (&Path, bool),
) -> Result<PreparedWait> {
    let targets =
        resolve_wait_targets(&opts.for_events, opts.wait_seq, opts.since_seq).map_err(|m| {
            TunnelWaitError::err(
                TunnelWaitErrorKind::UsageError,
                format!("xcloom tunnel wait: {m}"),
            )
        })?;
    // The room token goes to this URL: refuse plain http:// to another host before anything is
    // printed or polled, whichever events the wait is for.
    let flag_relay = opt_trim(opts.relay_url.as_deref());
    if let Some(raw) = flag_relay.as_deref() {
        check_relay_url("--relay-url", raw)?;
    }
    let started = Instant::now();
    let room_id =
        opt_trim(opts.room_id.as_deref()).or_else(|| env_trim("XCLOOM_ROOM_ID", "VELOX_ROOM_ID"));
    let saved =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, room_id.as_deref())
            .filter(|s| room_id.as_deref().is_none_or(|r| r == s.room_id));
    let room_id = room_id.or_else(|| saved.as_ref().map(|s| s.room_id.clone()));
    if targets.wants_status() {
        // Checked before the "waiting for" line: the relay would refuse on the first check anyway.
        let token = opt_trim(opts.room_token.as_deref())
            .or_else(|| env_trim("XCLOOM_ROOM_TOKEN", "VELOX_ROOM_TOKEN"))
            .or_else(|| saved.as_ref().map(|s| s.room_token.clone()));
        let relay = match flag_relay {
            Some(r) => Some(r),
            None => match env_trim("XCLOOM_TUNNEL_URL", "VELOX_TUNNEL_URL") {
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
            return Err(TunnelWaitError::err(
                TunnelWaitErrorKind::InvalidArguments,
                format!(
                    "xcloom tunnel wait: no tunnel room to wait on for {}: pass --room-id with --room-token and --relay-url, or start one with `xcloom preview --live` or `xcloom tunnel start`",
                    targets.describe()
                ),
            ));
        }
    }

    let artifacts = if targets.wants_artifacts() {
        let (dir, _source) = resolve_artifacts_dir(
            opts.artifacts_dir.as_deref(),
            saved.as_ref().and_then(|s| s.artifacts_dir.as_deref()),
            cwd_artifacts.0,
            cwd_artifacts.1,
        )
        .map_err(|m| {
            TunnelWaitError::err(
                TunnelWaitErrorKind::InvalidArguments,
                format!("xcloom tunnel wait: {m}"),
            )
        })?;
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
    let artifacts_probe = artifacts
        .as_ref()
        .map(|(dir, _)| ArtifactsStatProbe::new(dir.clone(), opts.poll.initial));
    Ok(PreparedWait {
        check: TunnelWaitCheck {
            targets,
            artifacts,
            status_opts,
            paths: paths.clone(),
            room_id,
            started,
            relay_down: None,
            report_relay: true,
        },
        artifacts_probe,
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
            TunnelWaitError::err(
                TunnelWaitErrorKind::InvalidArguments,
                format!("xcloom tunnel wait: {source}: {e:#}"),
            )
        })
}

impl PreparedWait {
    /// `waiting for ... in room rm_... (events after seq N in <dir>)`, for stderr.
    pub fn describe(&self) -> String {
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
    pub fn quiet(mut self) -> Self {
        self.check.report_relay = false;
        self
    }

    /// Block until an event arrives, the timeout passes, or `shutdown` resolves.
    pub async fn run<S>(mut self, shutdown: S) -> Result<Value>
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
            self.artifacts_probe.take(),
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
    match e.downcast_ref::<TunnelWaitError>() {
        Some(c) => TunnelWaitError::err(c.kind, format!("{}{hint}", c.message)),
        None => anyhow::anyhow!("{e:#}{hint}"),
    }
}

/// Block until the room reaches one of the `--for` events. Returns the event JSON.
#[cfg(test)]
pub(crate) async fn execute_tunnel_wait<S>(
    opts: &TunnelWaitOptions,
    paths: &TunnelStatePaths,
    cwd_artifacts: (&Path, bool),
    shutdown: S,
) -> Result<Value>
where
    S: Future<Output = ()>,
{
    prepare_tunnel_wait(opts, paths, cwd_artifacts)?
        .run(shutdown)
        .await
}

/// The condition of one `tunnel wait`: the next artifact event after the baseline (read from
/// `events.jsonl` only), else the room status from the relay.
struct TunnelWaitCheck {
    targets: WaitTargets,
    artifacts: Option<(PathBuf, u64)>,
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
            let status =
                match execute_tunnel_status_once(&self.status_opts, &self.paths, true).await {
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

#[cfg(test)]
#[path = "wait_tests.rs"]
mod tests;
