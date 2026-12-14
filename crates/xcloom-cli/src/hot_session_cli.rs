//! Live preview hot-reload session IPC commands: `xcloom hot apply|wait|status` and MCP
//! `xcloom_hot` `action: "apply" | "wait" | "status"`.
//!
//! Consumes the canonical session IPC directory owned by `xcloom preview --live`
//! (`xcloom_pack::live_preview::{session_ipc, events}`) without adding any new top-level MCP tool.

use crate::args::{HotApplyArgs, HotCmdArgs, HotStatusArgs, HotSubcommand, HotWaitArgs};
use crate::output::Output;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use xcloom_pack::live_preview::events::{
    terminal_outcome, HotWaitOutcome, LiveEvent, LiveEventKind,
};
use xcloom_pack::live_preview::full_ota::OtaStateName;
use xcloom_pack::live_preview::session_ipc::{
    is_session_running, read_events_from, read_state, request_apply, ApplyRequestFile,
    LiveSessionPaths, LiveSessionState, LIVE_SESSION_DIR,
};

pub(crate) const DEFAULT_HOT_WAIT_TIMEOUT_MS: u64 = 60_000;
const HOT_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Typed CLI exit error carrying a [`HotWaitOutcome`] exit code (`1`, `2`, `10`, `11`, `12`).
#[derive(Debug, Clone)]
pub(crate) struct HotWaitExitError {
    pub(crate) outcome: HotWaitOutcome,
    pub(crate) message: String,
}

impl HotWaitExitError {
    pub(crate) fn error_code(&self) -> &'static str {
        match self.outcome {
            HotWaitOutcome::CompileFailed => "compile_failed",
            HotWaitOutcome::NeedsFullOta => "needs_full_ota",
            HotWaitOutcome::Timeout => "hot_wait_timeout",
            HotWaitOutcome::Usage => "usage_error",
            HotWaitOutcome::Error | HotWaitOutcome::Applied => "hot_apply_failed",
        }
    }

    pub(crate) fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|e| e.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for HotWaitExitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HotWaitExitError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HotWaitReport {
    pub(crate) ok: bool,
    pub(crate) outcome: HotWaitOutcome,
    pub(crate) exit_code: i32,
    #[serde(rename = "gen", skip_serializing_if = "Option::is_none")]
    pub(crate) generation: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) noop: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) request_id: Option<String>,
    pub(crate) session_id: String,
    pub(crate) session_dir: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) event: Option<LiveEvent>,
    pub(crate) message: String,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn effective_repo(sub_repo: &Path, parent_repo: &Path) -> PathBuf {
    if sub_repo == Path::new(".") && parent_repo != Path::new(".") {
        parent_repo.to_path_buf()
    } else {
        sub_repo.to_path_buf()
    }
}

fn live_session_paths_for_repo_input(repo: &Path) -> Result<LiveSessionPaths> {
    let resolved = crate::project_detect::resolve_repo_dir(repo)?;
    let rebased = crate::project_detect::rebase_to_native_ios_subdir(resolved);
    Ok(crate::preview_live::live_session_paths_for_repo(&rebased))
}

/// Resolve a `--session <DIR|ID>` or `--repo <DIR>` into its [`LiveSessionPaths`].
///
/// Accepts:
/// 1. Direct path to a `live-session/` directory (containing `state.json` or named `live-session`);
/// 2. Direct path to a direct-build work dir containing `live-session/`;
/// 3. Existing repository directory (resolved via `live_session_paths_for_repo`);
/// 4. A `session_id` string matched against the repo's session or scanned across local cache
///    `derived-data/*/direct-build/live-session/state.json`.
pub(crate) fn resolve_live_session_paths(
    session_arg: Option<&str>,
    repo: &Path,
) -> Result<LiveSessionPaths> {
    if let Some(raw) = session_arg.map(str::trim).filter(|s| !s.is_empty()) {
        let candidate = Path::new(raw);
        if candidate.is_dir() {
            if candidate.join("state.json").is_file()
                || candidate.file_name().is_some_and(|n| n == LIVE_SESSION_DIR)
            {
                return Ok(LiveSessionPaths::in_dir(candidate.to_path_buf()));
            }
            let nested = candidate.join(LIVE_SESSION_DIR);
            if nested.is_dir() {
                return Ok(LiveSessionPaths::in_dir(nested));
            }
            if let Ok(by_repo) = live_session_paths_for_repo_input(candidate)
                && by_repo.state.is_file()
            {
                return Ok(by_repo);
            }
            return Err(HotWaitExitError {
                outcome: HotWaitOutcome::Usage,
                message: format!(
                    "no live preview session found under '{}' (missing state.json); start `xcloom preview --live` first",
                    candidate.display()
                ),
            }
            .into());
        }

        // Not an existing directory: treat as a `session_id` lookup.
        if let Ok(repo_paths) = live_session_paths_for_repo_input(repo)
            && let Ok(st) = read_state(&repo_paths)
            && st.session_id == raw
        {
            return Ok(repo_paths);
        }

        for dir in discover_local_live_session_dirs() {
            let paths = LiveSessionPaths::in_dir(dir);
            if let Ok(st) = read_state(&paths)
                && st.session_id == raw
            {
                return Ok(paths);
            }
        }

        return Err(HotWaitExitError {
            outcome: HotWaitOutcome::Usage,
            message: format!(
                "no live preview session found for '{raw}'; pass `--session <live-session-dir>` or start `xcloom preview --live`"
            ),
        }
        .into());
    }

    let paths = live_session_paths_for_repo_input(repo)?;
    if !paths.state.is_file() {
        return Err(HotWaitExitError {
            outcome: HotWaitOutcome::Usage,
            message: format!(
                "no live preview session found for '{}' ({}); start `xcloom preview --live` first",
                repo.display(),
                paths.dir.display()
            ),
        }
        .into());
    }
    Ok(paths)
}

fn discover_local_live_session_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(dd) = std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR") {
        let trimmed = dd.trim();
        if !trimmed.is_empty() {
            let cand = PathBuf::from(trimmed)
                .join("direct-build")
                .join(LIVE_SESSION_DIR);
            if cand.is_dir() {
                dirs.push(cand);
            }
        }
    }
    let derived_root = xcloom_core::cache_root::cache_root().join("derived-data");
    if let Ok(entries) = fs::read_dir(&derived_root) {
        for entry in entries.flatten() {
            let cand = entry.path().join("direct-build").join(LIVE_SESSION_DIR);
            if cand.is_dir() {
                dirs.push(cand);
            }
        }
    }
    dirs
}

fn describe_event_outcome(outcome: HotWaitOutcome, event: &LiveEvent) -> String {
    match &event.kind {
        LiveEventKind::Applied {
            generation,
            rebound_swift,
            rebound_objc,
            roundtrip_ms,
            segments,
            ..
        } => {
            let mut line = format!(
                "applied gen {generation} (rebound_swift={rebound_swift}, rebound_objc={rebound_objc}, {roundtrip_ms} ms)"
            );
            if !segments.is_empty() {
                line.push_str(&format!(" [{}]", segments.summary()));
            }
            line
        }
        LiveEventKind::CompileFailed {
            generation,
            phase,
            error,
            ..
        } => format!("gen {generation} failed during {}: {error}", phase.as_str()),
        LiveEventKind::NeedsFullOta {
            generation,
            reasons,
            ..
        } => match generation {
            Some(g) => format!("gen {g} needs full .dev OTA: {}", reasons.join("; ")),
            None => format!("changes need full .dev OTA: {}", reasons.join("; ")),
        },
        LiveEventKind::ApplyFailed {
            generation,
            phase,
            error,
        } => format!("gen {generation} failed during {}: {error}", phase.as_str()),
        LiveEventKind::ApplyNoop { request_id } => {
            format!("no pending changes to apply (request_id={request_id})")
        }
        LiveEventKind::OtaState(u) => match u.state {
            OtaStateName::Published | OtaStateName::Prompted => format!(
                "full .dev OTA ready ({}): {}",
                match u.state {
                    OtaStateName::Prompted => "prompted",
                    _ => "published",
                },
                u.manifest_url.as_deref().unwrap_or("reinstall required")
            ),
            OtaStateName::Installed => format!(
                "full .dev OTA installed (baseline={})",
                u.new_baseline_uuid
                    .as_ref()
                    .map(|b| b.as_str())
                    .unwrap_or("unknown")
            ),
            OtaStateName::Failed => format!(
                "full .dev OTA failed: {}",
                u.reason.as_deref().unwrap_or("unknown error")
            ),
            OtaStateName::Building => "building full .dev OTA".to_string(),
        },
        _ => format!("live hot wait ended with {}", outcome.as_str()),
    }
}

fn match_events_for_wait(
    events: &[LiveEvent],
    after_gen: u64,
    apply_request_id: Option<&str>,
    allow_unnumbered_events: bool,
    session_id: &str,
    session_dir: &Path,
) -> Option<HotWaitReport> {
    for ev in events {
        if let Some((g, outcome)) = terminal_outcome(&ev.kind)
            && g > after_gen
        {
            return Some(HotWaitReport {
                ok: outcome == HotWaitOutcome::Applied,
                outcome,
                exit_code: outcome.exit_code(),
                generation: Some(g),
                noop: false,
                request_id: apply_request_id.map(str::to_string),
                session_id: session_id.to_string(),
                session_dir: session_dir.to_path_buf(),
                message: describe_event_outcome(outcome, ev),
                event: Some(ev.clone()),
            });
        }
        if let Some(want_id) = apply_request_id
            && let LiveEventKind::ApplyNoop { request_id } = &ev.kind
            && request_id == want_id
        {
            return Some(HotWaitReport {
                ok: true,
                outcome: HotWaitOutcome::Applied,
                exit_code: HotWaitOutcome::Applied.exit_code(),
                generation: None,
                noop: true,
                request_id: Some(want_id.to_string()),
                session_id: session_id.to_string(),
                session_dir: session_dir.to_path_buf(),
                message: describe_event_outcome(HotWaitOutcome::Applied, ev),
                event: Some(ev.clone()),
            });
        }
        if allow_unnumbered_events {
            // Do not abort early on an unnumbered `NeedsFullOta { generation: None }` when a full
            // rebuild is starting automatically OR when an explicit `hot apply --wait` is waiting
            // for the full rebuild it just triggered to emit `OtaState(Published|Installed|Failed)`.
            if matches!(
                ev.kind,
                LiveEventKind::NeedsFullOta {
                    generation: None,
                    auto_rebuilding: false,
                    ..
                }
            ) && apply_request_id.is_none()
            {
                return Some(HotWaitReport {
                    ok: false,
                    outcome: HotWaitOutcome::NeedsFullOta,
                    exit_code: HotWaitOutcome::NeedsFullOta.exit_code(),
                    generation: None,
                    noop: false,
                    request_id: apply_request_id.map(str::to_string),
                    session_id: session_id.to_string(),
                    session_dir: session_dir.to_path_buf(),
                    message: describe_event_outcome(HotWaitOutcome::NeedsFullOta, ev),
                    event: Some(ev.clone()),
                });
            }
            if let LiveEventKind::OtaState(ref u) = ev.kind {
                let mapped = match u.state {
                    OtaStateName::Published | OtaStateName::Prompted => {
                        Some((false, HotWaitOutcome::NeedsFullOta))
                    }
                    OtaStateName::Installed => Some((true, HotWaitOutcome::Applied)),
                    OtaStateName::Failed => Some((false, HotWaitOutcome::Error)),
                    OtaStateName::Building => None,
                };
                if let Some((ok, outcome)) = mapped {
                    return Some(HotWaitReport {
                        ok,
                        outcome,
                        exit_code: outcome.exit_code(),
                        generation: None,
                        noop: false,
                        request_id: apply_request_id.map(str::to_string),
                        session_id: session_id.to_string(),
                        session_dir: session_dir.to_path_buf(),
                        message: describe_event_outcome(outcome, ev),
                        event: Some(ev.clone()),
                    });
                }
            }
            if matches!(ev.kind, LiveEventKind::Summary(_)) {
                return Some(HotWaitReport {
                    ok: false,
                    outcome: HotWaitOutcome::Error,
                    exit_code: HotWaitOutcome::Error.exit_code(),
                    generation: None,
                    noop: false,
                    request_id: apply_request_id.map(str::to_string),
                    session_id: session_id.to_string(),
                    session_dir: session_dir.to_path_buf(),
                    message: "live preview session ended before producing an outcome".to_string(),
                    event: Some(ev.clone()),
                });
            }
        }
    }
    None
}

/// Core wait loop shared by `xcloom hot wait`, `xcloom hot apply --wait`, and MCP `xcloom_hot`.
pub(crate) async fn execute_hot_wait(
    paths: &LiveSessionPaths,
    explicit_after_gen: Option<u64>,
    apply_request: Option<ApplyRequestFile>,
    timeout_ms: u64,
) -> Result<HotWaitReport> {
    if timeout_ms == 0 {
        return Err(HotWaitExitError {
            outcome: HotWaitOutcome::Usage,
            message: "`--timeout-ms` must be greater than 0".to_string(),
        }
        .into());
    }

    let initial_state = read_state(paths).with_context(|| {
        format!(
            "reading live preview session state from {}",
            paths.state.display()
        )
    })?;
    let session_id = initial_state.session_id.clone();

    if apply_request.is_some() && !is_session_running(paths) {
        return Err(HotWaitExitError {
            outcome: HotWaitOutcome::Error,
            message: format!(
                "live preview session '{}' (pid {}) is not running; start `xcloom preview --live`",
                initial_state.session_id, initial_state.pid
            ),
        }
        .into());
    }

    // Default to `settled_gen` (NOT `latest_gen`) so an in-flight compile started right before
    // `hot wait` is caught instead of skipped; scope `--after-gen` reads to `session_start_offset`
    // so stale events from a previous session in `events.ndjson` never match.
    let after_gen = explicit_after_gen.unwrap_or(initial_state.settled_gen);
    let live_start_offset = initial_state.events_offset;
    let mut offset = if explicit_after_gen.is_some() {
        initial_state.session_start_offset
    } else {
        live_start_offset
    };

    let apply_request_id = if let Some(ref req) = apply_request {
        request_apply(paths, req).context("writing live preview apply.trigger")?;
        Some(req.request_id.as_str())
    } else {
        None
    };

    // If `--after-gen` was specified, first inspect existing events up to `live_start_offset` for
    // already-settled generations > `after_gen` (without triggering on old unnumbered events).
    if explicit_after_gen.is_some() {
        let (existing, next_offset) = read_events_from(&paths.events, offset)?;
        offset = next_offset;
        if let Some(report) = match_events_for_wait(
            &existing,
            after_gen,
            apply_request_id,
            false,
            &session_id,
            &paths.dir,
        ) {
            return Ok(report);
        }
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let (events, next_offset) = read_events_from(&paths.events, offset)?;
        offset = next_offset;
        if let Some(report) = match_events_for_wait(
            &events,
            after_gen,
            apply_request_id,
            true,
            &session_id,
            &paths.dir,
        ) {
            return Ok(report);
        }

        if !is_session_running(paths) {
            // Final drain in case the session flushed its outcome right before releasing the lock.
            let (final_events, _) = read_events_from(&paths.events, offset)?;
            if let Some(report) = match_events_for_wait(
                &final_events,
                after_gen,
                apply_request_id,
                true,
                &session_id,
                &paths.dir,
            ) {
                return Ok(report);
            }
            return Ok(HotWaitReport {
                ok: false,
                outcome: HotWaitOutcome::Error,
                exit_code: HotWaitOutcome::Error.exit_code(),
                generation: None,
                noop: false,
                request_id: apply_request_id.map(str::to_string),
                session_id,
                session_dir: paths.dir.clone(),
                event: None,
                message: format!(
                    "live preview session (pid {}) is not running",
                    initial_state.pid
                ),
            });
        }

        let now = Instant::now();
        if now >= deadline {
            let (final_events, _) = read_events_from(&paths.events, offset)?;
            if let Some(report) = match_events_for_wait(
                &final_events,
                after_gen,
                apply_request_id,
                true,
                &session_id,
                &paths.dir,
            ) {
                return Ok(report);
            }
            return Ok(HotWaitReport {
                ok: false,
                outcome: HotWaitOutcome::Timeout,
                exit_code: HotWaitOutcome::Timeout.exit_code(),
                generation: None,
                noop: false,
                request_id: apply_request_id.map(str::to_string),
                session_id,
                session_dir: paths.dir.clone(),
                event: None,
                message: format!(
                    "timed out after {timeout_ms} ms waiting for hot-reload outcome after gen {after_gen}"
                ),
            });
        }

        let sleep_for = (deadline - now).min(HOT_WAIT_POLL_INTERVAL);
        tokio::time::sleep(sleep_for).await;
    }
}

pub(crate) fn status_document(
    paths: &LiveSessionPaths,
    state: &LiveSessionState,
    running: bool,
) -> Value {
    json!({
        "ok": true,
        "running": running,
        "session_dir": paths.dir,
        "session_id": state.session_id,
        "pid": state.pid,
        "baseline_uuid": state.baseline_uuid,
        "latest_gen": state.latest_gen,
        "settled_gen": state.settled_gen,
        "reported_device_state": state.reported_device_state,
        "ota_state": state.ota_state,
        "manual_apply": state.manual_apply,
        "session_start_offset": state.session_start_offset,
        "events_offset": state.events_offset,
        "updated_at_ms": state.updated_at_ms,
    })
}

fn wait_report_json(report: &HotWaitReport) -> Result<Value> {
    let mut doc = serde_json::to_value(report)?;
    if !report.ok {
        let err: anyhow::Error = HotWaitExitError {
            outcome: report.outcome,
            message: report.message.clone(),
        }
        .into();
        let failure = crate::output::render_cli_error_json(&err, report.exit_code);
        doc["error"] = failure["error"].clone();
    }
    Ok(doc)
}

fn finish_wait_report_cli(report: HotWaitReport, as_json: bool) -> Result<()> {
    if as_json {
        let doc = wait_report_json(&report)?;
        if !report.ok {
            Output::mark_json_emitted();
        }
        crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
    } else if report.ok {
        println!("xcloom hot: {}", report.message);
    }

    if report.ok {
        Ok(())
    } else {
        Err(HotWaitExitError {
            outcome: report.outcome,
            message: report.message,
        }
        .into())
    }
}

/// CLI entrypoint for `xcloom hot apply|wait|status`.
pub(crate) async fn run_cli_hot_subcommand(
    sub: &HotSubcommand,
    parent: &HotCmdArgs,
    as_json: bool,
) -> Result<()> {
    match sub {
        HotSubcommand::Status(a) => run_cli_status(a, parent, as_json),
        HotSubcommand::Apply(a) => run_cli_apply(a, parent, as_json).await,
        HotSubcommand::Wait(a) => run_cli_wait(a, parent, as_json).await,
    }
}

fn run_cli_status(args: &HotStatusArgs, parent: &HotCmdArgs, as_json: bool) -> Result<()> {
    let repo = effective_repo(&args.repo, &parent.target.repo);
    let paths = resolve_live_session_paths(args.session.as_deref(), &repo)?;
    let state = read_state(&paths)?;
    let running = is_session_running(&paths);
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&status_document(
            &paths, &state, running,
        ))?);
    } else {
        let status_label = if running { "running" } else { "stopped" };
        let baseline = state
            .baseline_uuid
            .as_ref()
            .map(|b| b.as_str())
            .unwrap_or("none");
        let device_gen = state
            .reported_device_state
            .as_ref()
            .map(|d| d.applied_gen.to_string())
            .unwrap_or_else(|| "none".to_string());
        println!(
            "xcloom hot status: {status_label} (session={}, pid={}, latest_gen={}, device_gen={}, baseline={}, manual_apply={})",
            state.session_id,
            state.pid,
            state.latest_gen,
            device_gen,
            baseline,
            state.manual_apply
        );
    }
    Ok(())
}

async fn run_cli_apply(args: &HotApplyArgs, parent: &HotCmdArgs, as_json: bool) -> Result<()> {
    let repo = effective_repo(&args.repo, &parent.target.repo);
    let paths = resolve_live_session_paths(args.session.as_deref(), &repo)?;
    let req = ApplyRequestFile {
        request_id: format!("apply-{}", crate::ota_cli::random_hex(8)),
        requested_at_ms: now_unix_ms(),
    };
    if args.wait {
        let report = execute_hot_wait(&paths, None, Some(req), args.timeout_ms).await?;
        return finish_wait_report_cli(report, as_json);
    }

    let state = read_state(&paths)?;
    if !is_session_running(&paths) {
        return Err(HotWaitExitError {
            outcome: HotWaitOutcome::Error,
            message: format!(
                "live preview session '{}' (pid {}) is not running; start `xcloom preview --live`",
                state.session_id, state.pid
            ),
        }
        .into());
    }
    request_apply(&paths, &req).context("writing live preview apply.trigger")?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&json!({
            "ok": true,
            "requested": true,
            "request_id": req.request_id,
            "after_gen": state.settled_gen,
            "session_id": state.session_id,
            "session_dir": paths.dir,
        }))?);
    } else {
        println!(
            "xcloom hot apply: queued request {} (session={}, after_gen={})",
            req.request_id, state.session_id, state.settled_gen
        );
    }
    Ok(())
}

async fn run_cli_wait(args: &HotWaitArgs, parent: &HotCmdArgs, as_json: bool) -> Result<()> {
    let repo = effective_repo(&args.repo, &parent.target.repo);
    let paths = resolve_live_session_paths(args.session.as_deref(), &repo)?;
    let report = execute_hot_wait(&paths, args.after_gen, None, args.timeout_ms).await?;
    finish_wait_report_cli(report, as_json)
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct HotSessionMcpArgs {
    #[serde(alias = "repo")]
    repo_dir: Option<PathBuf>,
    session: Option<String>,
    after_gen: Option<u64>,
    timeout_ms: Option<u64>,
    wait: bool,
}

/// MCP `xcloom_hot` handler for `action: "apply" | "wait" | "status"`.
pub(crate) async fn run_mcp_hot_session(action: &str, args_obj: &Value) -> Result<String> {
    let opts: HotSessionMcpArgs =
        serde_json::from_value(args_obj.clone()).map_err(|e| anyhow!("xcloom_hot: {e}"))?;
    let repo = opts
        .repo_dir
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."));
    let session = opts
        .session
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let paths = resolve_live_session_paths(session.as_deref(), &repo)?;
    let timeout_ms = opts.timeout_ms.unwrap_or(DEFAULT_HOT_WAIT_TIMEOUT_MS);

    let doc = match action {
        "status" => {
            let state = read_state(&paths)?;
            status_document(&paths, &state, is_session_running(&paths))
        }
        "apply" => {
            let req = ApplyRequestFile {
                request_id: format!("apply-{}", crate::ota_cli::random_hex(8)),
                requested_at_ms: now_unix_ms(),
            };
            if opts.wait {
                let report = execute_hot_wait(&paths, None, Some(req), timeout_ms).await?;
                wait_report_json(&report)?
            } else {
                let state = read_state(&paths)?;
                if !is_session_running(&paths) {
                    return Err(HotWaitExitError {
                        outcome: HotWaitOutcome::Error,
                        message: format!(
                            "live preview session '{}' (pid {}) is not running; start `xcloom preview --live`",
                            state.session_id, state.pid
                        ),
                    }
                    .into());
                }
                request_apply(&paths, &req).context("writing live preview apply.trigger")?;
                json!({
                    "ok": true,
                    "requested": true,
                    "request_id": req.request_id,
                    "after_gen": state.settled_gen,
                    "session_id": state.session_id,
                    "session_dir": paths.dir,
                })
            }
        }
        "wait" => {
            let report = execute_hot_wait(&paths, opts.after_gen, None, timeout_ms).await?;
            wait_report_json(&report)?
        }
        other => {
            return Err(HotWaitExitError {
                outcome: HotWaitOutcome::Usage,
                message: format!(
                    "xcloom_hot: unknown action '{other}' (expected reload, apply, wait, or status)"
                ),
            }
            .into());
        }
    };
    Ok(serde_json::to_string_pretty(&doc)?)
}

#[cfg(test)]
#[path = "hot_session_cli_tests.rs"]
mod tests;
