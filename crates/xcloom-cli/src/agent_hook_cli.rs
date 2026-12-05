//! `xcloom __agent-hook`: the Claude Code `PostToolUse` and `UserPromptSubmit` hook that
//! `xcloom init` installs.
//!
//! Both events also pass on unread feedback from the `.dev` app (Circle & Pin, traces): the
//! `events.jsonl` lines of the project's `xcloom preview --live` artifacts newer than its
//! `.agent-seen-seq` cursor ([`crate::preview_live::feedback_inbox`]), read from local files in
//! well under a millisecond, as `additionalContext`. `UserPromptSubmit` does nothing else.
//!
//! Claude Code runs it after every Edit, Write, or MultiEdit and writes the tool call as JSON to
//! stdin (`tool_input.file_path`, `cwd`). When the edited file is a Swift file inside a project
//! whose hot-reload session (`xcloom run` / `xcloom dev`) still has a running app, it hot-patches
//! the file the same way `xcloom hot --hook` does and tells the agent what happened.
//!
//! Output contract (Claude Code hooks): the process always exits 0. Every skipped edit prints
//! nothing on stdout or stderr. A finished reload prints one JSON object on stdout:
//! - patched, or not patchable without a rebuild, or any other failure:
//!   `hookSpecificOutput.additionalContext`, which Claude Code adds to the model's context
//!   without interrupting it;
//! - a compile error in the edit: `decision: "block"` with `reason`, which Claude Code feeds back
//!   to the model right away (the edit already happened; the turn continues).
//!
//! Plain stdout on exit 0 reaches only the transcript view and stderr on exit 0 reaches only
//! debug output, so neither would reach the agent.
//!
//! It never builds, never boots a simulator, sends no telemetry, and stops waiting after
//! [`HOOK_CEILING`], well under Claude Code's 60 s default hook timeout. `main` dispatches it
//! before building the clap tree and the multi-threaded runtime.

use crate::args::HotCmdArgs;
use crate::hot_reload_cli::{
    execute_hot_reload_once_with_hook_stdin, hot_session_path, is_swift_file_path,
    load_hot_session_state, parse_claude_hook_file_path, read_hook_stdin_bounded, HotReloadRequest,
    HotReloadResponse, HotSessionState,
};
use crate::tunnel_cli::TunnelStatePaths;
use clap::Parser;
use serde_json::{json, Value};
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

/// The hidden subcommand name `main` dispatches early.
pub(crate) const AGENT_HOOK_SUBCOMMAND: &str = "__agent-hook";

/// The longest the hook waits for a reload before reporting it as unfinished.
pub(crate) const HOOK_CEILING: Duration = Duration::from_secs(20);

/// How long the probe for the running app's hot agent waits (loopback refuses at once).
const AGENT_PROBE_TIMEOUT: Duration = Duration::from_millis(250);

/// How long the probe of a physical-device session's relay room may take in all.
const DEVICE_PROBE_TIMEOUT: Duration = Duration::from_millis(1_500);

/// The longest message line passed to the agent.
const MAX_MESSAGE_CHARS: usize = 240;

/// Entry point from `main`; returns the process exit code (always 0).
pub(crate) fn run() -> i32 {
    let stdin = read_hook_stdin_bounded();
    let project_dir = std::env::var_os("CLAUDE_PROJECT_DIR").map(PathBuf::from);
    let event = stdin
        .as_deref()
        .and_then(hook_event_name)
        .unwrap_or_else(|| "PostToolUse".to_string());
    let reload_out = if event == "PostToolUse" {
        run_with(
            stdin.as_deref(),
            project_dir.as_deref(),
            &TunnelStatePaths::home(),
            HOOK_CEILING,
            reload,
        )
    } else {
        None
    };
    let unread: Vec<_> = feedback_roots(stdin.as_deref(), project_dir.as_deref())
        .iter()
        .flat_map(|root| crate::preview_live::feedback_inbox::take_unread_in(root))
        .collect();
    let feedback = crate::preview_live::feedback_inbox::render_context(&unread);
    if let Some(out) = merge_feedback(reload_out, &event, feedback) {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{out}");
        let _ = stdout.flush();
    }
    0
}

/// `hook_event_name` from Claude Code's JSON (`PostToolUse`, `UserPromptSubmit`).
pub(crate) fn hook_event_name(raw: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(raw).ok()?;
    Some(v.get("hook_event_name")?.as_str()?.trim().to_string()).filter(|s| !s.is_empty())
}

/// The project roots whose preview feedback the hook reads: Claude Code's project directory and
/// the hook's `cwd`, canonical and without repeats.
pub(crate) fn feedback_roots(stdin: Option<&[u8]>, project_dir: Option<&Path>) -> Vec<PathBuf> {
    let cwd = stdin.and_then(hook_cwd);
    let mut roots: Vec<PathBuf> = Vec::new();
    for r in [project_dir, cwd.as_deref()].into_iter().flatten() {
        if let Ok(c) = std::fs::canonicalize(r)
            && !roots.contains(&c)
        {
            roots.push(c);
        }
    }
    roots
}

/// The hook's stdout: the reload report (if any) with the unread feedback added to its
/// `additionalContext` (a blocking report keeps its `reason` and gains the context), or the
/// feedback alone for `event`. `None` prints nothing. Pure.
pub(crate) fn merge_feedback(
    reload_out: Option<String>,
    event: &str,
    feedback: Option<String>,
) -> Option<String> {
    let Some(feedback) = feedback else {
        return reload_out;
    };
    let mut v: Value = reload_out
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(|| json!({}));
    let hso = &mut v["hookSpecificOutput"];
    if !hso.is_object() {
        *hso = json!({ "hookEventName": event });
    }
    let text = match hso["additionalContext"].as_str() {
        Some(prev) if !prev.is_empty() => format!("{prev}\n\n{feedback}"),
        _ => feedback,
    };
    hso["additionalContext"] = json!(text);
    Some(ascii_json(&v))
}

/// The edit the hook acts on: a Swift file inside a project with a live hot-reload session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HookTarget {
    /// The project root the edited file is under (Claude Code's project directory or `cwd`).
    pub(crate) root: PathBuf,
    /// The directory the session lives in (the project, or its native `ios/` directory).
    pub(crate) repo: PathBuf,
    /// The edited file, canonical.
    pub(crate) file: PathBuf,
    /// The edited file relative to the project root, for messages and the next command.
    pub(crate) file_rel: String,
    /// `--repo` for the next command, when the project root is not the agent's working directory.
    pub(crate) repo_arg: Option<String>,
}

/// What one reload did, as far as the agent needs to know.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum HookReport {
    /// Nothing for the agent: the engine skipped the file, or the app went away mid-reload.
    Silent,
    /// The running app now runs the edited code.
    Patched { secs: f64 },
    /// The edit changes layout or ABI (or deletes a file); only a rebuild brings it in.
    NeedsRebuild { reason: String },
    /// The edit does not compile.
    CompileError {
        at: String,
        message: String,
        more: usize,
    },
    /// Any other reason the patch did not land.
    Failed { reason: String },
    /// The reload did not finish within the ceiling.
    TimedOut { secs: u64 },
}

/// The hook body with its inputs passed in: `stdin` (Claude Code's JSON), the Claude Code project
/// directory, where tunnel rooms are saved, the time ceiling, and the reload to run. Returns the
/// line to print on stdout.
pub(crate) fn run_with<F>(
    stdin: Option<&[u8]>,
    project_dir: Option<&Path>,
    tunnel: &TunnelStatePaths,
    ceiling: Duration,
    reload: F,
) -> Option<String>
where
    F: FnOnce(&HookTarget, &[u8]) -> Result<HotReloadResponse, String> + Send + 'static,
{
    let raw = stdin?;
    let target = hook_target(raw, project_dir, tunnel)?;
    let (tx, rx) = mpsc::channel();
    let (job_target, job_raw) = (target.clone(), raw.to_vec());
    std::thread::Builder::new()
        .name("xcloom-agent-hook".into())
        .spawn(move || {
            let result = reload(&job_target, &job_raw);
            // A failed send means the hook already gave up at the ceiling and reported the
            // timeout; this late result has nobody left to tell.
            tx.send(result).ok();
        })
        .ok()?;
    let report = match rx.recv_timeout(ceiling) {
        Ok(result) => classify(&result, &target),
        Err(mpsc::RecvTimeoutError::Timeout) => HookReport::TimedOut {
            secs: ceiling.as_secs().max(1),
        },
        Err(mpsc::RecvTimeoutError::Disconnected) => HookReport::Failed {
            reason: "the hot reload stopped without a result".to_string(),
        },
    };
    render(&report, &target)
}

/// The edit to hot-patch, or `None` for every edit the hook must ignore without a sound:
/// malformed input, a non-Swift file, a file outside the project, no session, or no running app.
/// A physical-device session that can never reach a device again is also removed.
pub(crate) fn hook_target(
    raw: &[u8],
    project_dir: Option<&Path>,
    tunnel: &TunnelStatePaths,
) -> Option<HookTarget> {
    let file = parse_claude_hook_file_path(raw)?;
    if !is_swift_file_path(&file) {
        return None;
    }
    let cwd = hook_cwd(raw);
    let file = match (file.is_absolute(), &cwd) {
        (true, _) => file,
        (false, Some(cwd)) => cwd.join(file),
        (false, None) => return None,
    };
    let file = std::fs::canonicalize(file).ok()?;
    let cwd_real = cwd.as_deref().and_then(|c| std::fs::canonicalize(c).ok());
    let roots = [project_dir, cwd.as_deref()];
    let mut seen: Vec<PathBuf> = Vec::new();
    for root in roots.into_iter().flatten() {
        let Ok(root) = std::fs::canonicalize(root) else {
            continue;
        };
        if seen.contains(&root) || !file.starts_with(&root) {
            continue;
        }
        seen.push(root.clone());
        let Some((repo, session)) = session_under(&root) else {
            continue;
        };
        if !file.starts_with(&repo) || !app_is_running(&repo, &session, tunnel) {
            return None;
        }
        let file_rel = file
            .strip_prefix(&root)
            .unwrap_or(&file)
            .to_string_lossy()
            .into_owned();
        let repo_arg =
            (cwd_real.as_deref() != Some(root.as_path())).then(|| root.display().to_string());
        return Some(HookTarget {
            root,
            repo,
            file,
            file_rel,
            repo_arg,
        });
    }
    None
}

/// The project directory Claude Code reports (`cwd`), when it is an existing directory.
fn hook_cwd(raw: &[u8]) -> Option<PathBuf> {
    let v: Value = serde_json::from_slice(raw).ok()?;
    let cwd = PathBuf::from(v.get("cwd")?.as_str()?.trim());
    cwd.is_dir().then_some(cwd)
}

/// The session for `root`: saved at the root, or in the native `ios/` directory the hot-reload
/// engine rebases to. Looks at the root first so the common case scans nothing.
fn session_under(root: &Path) -> Option<(PathBuf, HotSessionState)> {
    if let Some(s) = load_hot_session_state(root) {
        return Some((root.to_path_buf(), s));
    }
    let ios = crate::project_detect::native_ios_subdir(root)?;
    load_hot_session_state(&ios).map(|s| (ios, s))
}

/// True when the session's app can take a patch: its hot agent answers on loopback, or, for a
/// physical device, its tunnel room has a paired device. A device session whose room is gone is
/// removed, so later edits skip it without a probe.
fn app_is_running(repo: &Path, session: &HotSessionState, tunnel: &TunnelStatePaths) -> bool {
    let p = session.platform.trim();
    if !(p.eq_ignore_ascii_case("ios") || p.eq_ignore_ascii_case("iphoneos")) {
        let addr = SocketAddr::from(([127, 0, 0, 1], session.hot_port));
        return TcpStream::connect_timeout(&addr, AGENT_PROBE_TIMEOUT).is_ok();
    }
    match probe_device_room(session, tunnel) {
        DeviceRoom::Paired => true,
        DeviceRoom::NotNow => false,
        DeviceRoom::Gone => {
            forget_device_session(repo, session);
            false
        }
    }
}

/// What a physical-device session's tunnel room says before a reload is tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeviceRoom {
    /// The relay has the room and a device has paired with it.
    Paired,
    /// No device has paired yet, or a remote relay did not answer in time: nothing to patch now,
    /// and the session may still work later.
    NotNow,
    /// The session can never reach a device again: it names no room, this Mac has no saved
    /// state for the room, the loopback relay that `xcloom dev` ran has stopped listening, or
    /// the relay answered that the room is gone.
    Gone,
}

/// [`DeviceRoom`] for `session`, from its saved room and one bounded relay request
/// ([`DEVICE_PROBE_TIMEOUT`]). Reads the room without acknowledging anything.
fn probe_device_room(session: &HotSessionState, tunnel: &TunnelStatePaths) -> DeviceRoom {
    let Some(room) = session
        .room_id
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    else {
        return DeviceRoom::Gone;
    };
    let Some(saved) = crate::tunnel_cli::load_saved_tunnel_room_from_paths(
        &tunnel.rooms_dir,
        &tunnel.active_file,
        Some(room),
    )
    .filter(|s| s.room_id == room) else {
        return DeviceRoom::Gone;
    };
    let Ok(host) = xcloom_core::edge_tunnel::normalize_relay_base_url(saved.host_relay()) else {
        return DeviceRoom::Gone;
    };
    let loopback = xcloom_core::edge_tunnel::relay_url_is_loopback(&host);
    let url = format!("{host}/v1/edge/rooms/{room}/host-poll?after_seq=0&wait_ms=0");
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return DeviceRoom::NotNow;
    };
    rt.block_on(async {
        let Ok(http) = crate::ota_cli::no_redirect_http_client(DEVICE_PROBE_TIMEOUT) else {
            return DeviceRoom::NotNow;
        };
        let sent = http
            .get(&url)
            .header(
                xcloom_core::edge_tunnel::ROOM_TOKEN_HEADER,
                &saved.room_token,
            )
            .send()
            .await;
        match sent {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                device_room_from_reply(Ok((status, &body)))
            }
            Err(e) => device_room_from_reply(Err(loopback && e.is_connect())),
        }
    })
}

/// [`DeviceRoom`] for the relay's reply: `Ok((status, body))`, or `Err(refused)` when no reply
/// came, `refused` meaning a loopback relay refused the connection. Pure.
pub(crate) fn device_room_from_reply(reply: Result<(u16, &str), bool>) -> DeviceRoom {
    match reply {
        Err(true) => DeviceRoom::Gone,
        Err(false) => DeviceRoom::NotNow,
        Ok((404 | 410, _)) => DeviceRoom::Gone,
        Ok((200..=299, body)) => {
            let paired = serde_json::from_str::<Value>(body)
                .ok()
                .and_then(|v| v["paired"].as_bool())
                .unwrap_or(false);
            if paired {
                DeviceRoom::Paired
            } else {
                DeviceRoom::NotNow
            }
        }
        Ok(_) => DeviceRoom::NotNow,
    }
}

/// Removes `repo`'s session file when it still is `seen`: an `xcloom dev` that saved a new
/// session since the probe keeps it.
fn forget_device_session(repo: &Path, seen: &HotSessionState) {
    let unchanged = load_hot_session_state(repo).is_some_and(|now| {
        now.room_id == seen.room_id
            && now.updated_unix == seen.updated_unix
            && now.platform == seen.platform
    });
    if unchanged {
        let _ = std::fs::remove_file(hot_session_path(repo));
    }
}

#[derive(Parser)]
struct HookArgs {
    #[command(flatten)]
    hot: HotCmdArgs,
}

/// The real reload: `xcloom hot --hook` for the target file (no fallback rebuild).
fn reload(target: &HookTarget, raw: &[u8]) -> Result<HotReloadResponse, String> {
    let repo_arg = target.repo.to_string_lossy().into_owned();
    let file_arg = target.file.to_string_lossy().into_owned();
    let args = HookArgs::try_parse_from([
        "xcloom", "--hook", "--quiet", "--repo", &repo_arg, "--file", &file_arg,
    ])
    .map_err(|e| e.to_string())?;
    let req = HotReloadRequest::from_hot_cmd_args(&args.hot);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(execute_hot_reload_once_with_hook_stdin(&req, Some(raw)))
        .map_err(|e| reload_failure_text(&e))
}

/// A failed reload as one message, without the `xcloom:` prefixes that nested errors carry
/// (the hook adds its own `xcloom hot:`).
pub(crate) fn reload_failure_text(err: &anyhow::Error) -> String {
    crate::output::render_error_message(err)
}

/// Sorts a reload result into what the agent needs to hear. Pure.
pub(crate) fn classify(
    result: &Result<HotReloadResponse, String>,
    target: &HookTarget,
) -> HookReport {
    let resp = match result {
        Ok(r) => r,
        Err(e) => return HookReport::Failed { reason: e.clone() },
    };
    if resp.skipped {
        return HookReport::Silent;
    }
    if resp.reloaded == Some(true) {
        return HookReport::Patched {
            secs: resp.ms / 1000.0,
        };
    }
    if resp.requires_full_rebuild {
        return HookReport::NeedsRebuild {
            reason: resp
                .reason
                .clone()
                .unwrap_or_else(|| "structural Swift change".to_string()),
        };
    }
    let errors: Vec<_> = resp
        .diagnostics
        .iter()
        .filter(|d| d.severity.eq_ignore_ascii_case("error") && d.line.is_some())
        .collect();
    let in_file = |d: &&&xcloom_core::diagnostics::CompilerDiagnostic| {
        d.file.as_deref().is_some_and(|f| {
            Path::new(f).ends_with(&target.file_rel) || Path::new(f) == target.file
        })
    };
    if let Some(first) = errors.iter().find(in_file).or_else(|| errors.first()) {
        let file = first.file.as_deref().map_or_else(
            || target.file_rel.clone(),
            |f| display_path(Path::new(f), target),
        );
        return HookReport::CompileError {
            at: format!("{file}:{}", first.line.unwrap_or(0)),
            message: first.message.clone(),
            more: errors.len() - 1,
        };
    }
    let reason = resp
        .reason
        .clone()
        .or_else(|| resp.diagnostics.first().map(|d| d.message.clone()))
        .unwrap_or_else(|| "the running app did not confirm the patch".to_string());
    // The app quit between the probe and the delivery: same as no running app.
    if reason.contains("connecting to XCLoomHotAgent") {
        return HookReport::Silent;
    }
    HookReport::Failed { reason }
}

/// `path` relative to the project root when inside it. The compiler may report a path through a
/// symlink (`/var` for `/private/var`), so a non-matching path is compared in canonical form.
fn display_path(path: &Path, target: &HookTarget) -> String {
    if path.ends_with(&target.file_rel) {
        return target.file_rel.clone();
    }
    let canonical = std::fs::canonicalize(path).ok();
    [Some(path), canonical.as_deref()]
        .into_iter()
        .flatten()
        .find_map(|p| p.strip_prefix(&target.root).ok())
        .map_or_else(
            || path.display().to_string(),
            |p| p.to_string_lossy().into_owned(),
        )
}

/// The command that brings the edit into the running app: `xcloom hot --reload` recompiles the
/// file and, when it cannot be patched, rebuilds incrementally and relaunches the app.
pub(crate) fn next_command(target: &HookTarget) -> String {
    let mut cmd = String::from("xcloom hot --reload");
    if let Some(repo) = &target.repo_arg {
        cmd.push_str(" --repo ");
        cmd.push_str(&quote(repo));
    }
    cmd.push_str(" --file ");
    cmd.push_str(&quote(&target.file_rel));
    cmd
}

fn quote(s: &str) -> String {
    shlex::try_quote(s).map_or_else(|_| s.to_string(), |q| q.into_owned())
}

/// The JSON line Claude Code reads on stdout for `report`, or `None` to print nothing. Pure.
pub(crate) fn render(report: &HookReport, target: &HookTarget) -> Option<String> {
    // Paths and the next command stay whole: cut short, they would not run.
    let file = first_line_plain(&target.file_rel);
    let next = first_line_plain(&next_command(target));
    let out = match report {
        HookReport::Silent => return None,
        HookReport::Patched { secs } => {
            context(format!("xcloom hot: patched {file} in {secs:.1}s"))
        }
        HookReport::NeedsRebuild { reason } => context(format!(
            "xcloom hot: {file} was not hot-patched ({}); the running app still has the old code.\nnext (rebuilds and relaunches): {next}",
            clean(reason)
        )),
        HookReport::CompileError { at, message, more } => {
            let more = match more {
                0 => String::new(),
                1 => " (+1 more error)".to_string(),
                n => format!(" (+{n} more errors)"),
            };
            json!({
                "decision": "block",
                "reason": format!(
                    "xcloom hot: {}: error: {}{more}\nnext: fix the error (the hook patches again on the next edit); to list every error: {next}",
                    clean(at),
                    clean(message)
                ),
            })
        }
        HookReport::Failed { reason } => context(format!(
            "xcloom hot: could not patch {file}: {}\nnext: {next}",
            clean(reason)
        )),
        HookReport::TimedOut { secs } => context(format!(
            "xcloom hot: patching {file} did not finish within {secs}s; the running app may still have the old code.\nnext: {next}"
        )),
    };
    Some(ascii_json(&out))
}

fn context(text: String) -> Value {
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": text,
        }
    })
}

/// [`first_line_plain`] of a message, at most [`MAX_MESSAGE_CHARS`] characters.
pub(crate) fn clean(s: &str) -> String {
    let out = first_line_plain(s);
    if out.chars().count() > MAX_MESSAGE_CHARS {
        let cut: String = out.chars().take(MAX_MESSAGE_CHARS - 3).collect();
        return format!("{}...", cut.trim_end());
    }
    out
}

/// First line of `s`, without ANSI escapes or control characters.
pub(crate) fn first_line_plain(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.trim().chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' | '\r' => break,
            '\u{1b}' => {
                // CSI `ESC [ ... final-byte`; any other escape drops just the next character.
                if chars.next_if_eq(&'[').is_some() {
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                } else {
                    chars.next();
                }
            }
            '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.trim_end().to_string()
}

/// `v` as one line of JSON with every non-ASCII character written as a `\uXXXX` escape, so the
/// bytes are ASCII while the text the agent reads is unchanged.
pub(crate) fn ascii_json(v: &Value) -> String {
    let s = v.to_string();
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "agent_hook_cli_tests.rs"]
mod tests;
