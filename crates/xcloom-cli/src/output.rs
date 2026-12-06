//! Unified CLI output and structured error formatting (`Output` context + `CliError`).
//!
//! Consolidates `JSON_DOCUMENT_EMITTED` tracking, pretty JSON emission, warnings, and `--json`
//! error envelopes so individual command handlers never duplicate stdout/stderr plumbing.

use crate::error_guidance::{self, ErrorFacts};
use anyhow::Result;
use serde::Serialize;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

/// Error carrying a stable machine-readable code for `--json` output.
#[derive(Debug)]
pub(crate) struct CliError {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    /// What the failing site knows about the next step (see [`error_guidance`]).
    pub(crate) facts: ErrorFacts,
}

impl CliError {
    pub(crate) fn err(code: &'static str, message: impl Into<String>) -> anyhow::Error {
        Self::with_facts(code, message, ErrorFacts::default())
    }

    /// An error whose `--json` object carries the site's `next_command` and scheme list.
    pub(crate) fn with_facts(
        code: &'static str,
        message: impl Into<String>,
        facts: ErrorFacts,
    ) -> anyhow::Error {
        anyhow::Error::new(CliError {
            code,
            message: message.into(),
            facts,
        })
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

/// Exit code for a failed command (usage errors exit with 2 via clap).
pub(crate) const EXIT_FAILURE: i32 = 1;
/// Exit code for invalid command-line usage.
pub(crate) const EXIT_USAGE: i32 = 2;

/// Set once a command has written its own JSON document to stdout.
static JSON_DOCUMENT_EMITTED: AtomicBool = AtomicBool::new(false);

/// The command this CLI process runs (`build`, `sim screenshot`), named in error suggestions.
static CLI_COMMAND: OnceLock<String> = OnceLock::new();

/// Record the command this process runs; set once in `main` after argument parsing.
pub(crate) fn set_cli_command(name: &str) {
    let _ = CLI_COMMAND.set(name.replace('.', " "));
}

pub(crate) fn cli_command() -> Option<&'static str> {
    CLI_COMMAND.get().map(String::as_str)
}

/// Shared CLI output context controlling JSON vs human-readable rendering.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Output {
    json: bool,
}

impl Output {
    pub(crate) fn new(json: bool) -> Self {
        Self { json }
    }

    pub(crate) fn is_json(self) -> bool {
        self.json
    }

    /// Return `true` if either the global `--json` flag or a legacy subcommand `--json` flag is set.
    pub(crate) fn json_with(self, sub_flag: bool) -> bool {
        self.json || sub_flag
    }

    /// Serialize `value` as pretty JSON and emit it as the single stdout JSON document.
    pub(crate) fn emit_json<T: Serialize + ?Sized>(self, value: &T) -> Result<()> {
        emit_json_line(serde_json::to_string_pretty(value)?);
        Ok(())
    }

    /// Emit `value` as pretty JSON when JSON mode is active, otherwise run `human` to print text.
    pub(crate) fn emit_or<T: Serialize + ?Sized>(
        self,
        sub_json: bool,
        value: &T,
        human: impl FnOnce(),
    ) -> Result<()> {
        if self.json_with(sub_json) {
            self.emit_json(value)?;
        } else {
            human();
        }
        Ok(())
    }

    pub(crate) fn was_json_emitted() -> bool {
        JSON_DOCUMENT_EMITTED.load(Ordering::SeqCst)
    }

    pub(crate) fn mark_json_emitted() {
        JSON_DOCUMENT_EMITTED.store(true, Ordering::SeqCst);
    }
}

/// The worker command prints through the same `--json` document and warning rules.
#[cfg(feature = "cluster-worker")]
impl xcloom_cluster::cli::CliOutput for Output {
    fn emit_or<T: Serialize + ?Sized>(
        self,
        sub_json: bool,
        value: &T,
        human: impl FnOnce(),
    ) -> Result<()> {
        Output::emit_or(self, sub_json, value, human)
    }

    fn warn(self, msg: impl std::fmt::Display) {
        eprintln!("xcloom: warning: {msg}");
    }
}

/// Renders an error chain once, dropping `xcloom:` prefixes that inner layers added and the
/// `user:password@` part of any URL in it.
pub(crate) fn render_error_message(err: &anyhow::Error) -> String {
    let mut msg = format!("{err:#}");
    while let Some(rest) = msg.strip_prefix("xcloom: ") {
        msg = rest.to_string();
    }
    crate::sensitive_args::redact_url_userinfo(&msg.replace(": xcloom: ", ": ")).into_owned()
}

/// The stderr line for a failed command: `xcloom: <message>`, without a second prefix when the
/// message already starts with the command (`xcloom preflight failed ...`).
pub(crate) fn stderr_error_line(message: &str) -> String {
    if message.starts_with("xcloom ") || message.starts_with("xcloom_") {
        message.to_string()
    } else {
        format!("xcloom: {message}")
    }
}

/// Concise single-line error mirror written to `stderr` when a `--json` command exits non-zero,
/// keeping `stdout` 100% pure JSON while preventing silent failures under shell pipelines like
/// `APP=$(xcloom build --json | jq -r .app_path)`.
pub(crate) fn format_json_stderr_summary(code: &str, message: &str) -> String {
    // The same line as the JSON `summary`: the first line without a leading `<code>: `, cut at
    // a clause or word boundary, never inside a word.
    let line = error_guidance::summary_line(code, message);
    let line = if message.trim().is_empty() {
        "command failed".to_string()
    } else {
        line
    };
    format!("xcloom: error [{code}]: {line}")
}

/// `--remote-cas-required` and the remote cache could not be reached (see
/// `xcloom_worker::RemoteCacheUnreachable`).
pub(crate) const REMOTE_CACHE_UNREACHABLE_CODE: &str = "remote_cache_unreachable";

/// `xcloom build --products-dir` could not place the built products (see
/// `xcloom_worker::ProductsDirError`).
pub(crate) const PRODUCTS_DIR_FAILED_CODE: &str = "products_dir_failed";

/// The project generator (`xcodegen generate`, `tuist generate`) failed: run by `xcloom init`, or
/// by a build through `.xcloom.json` `project_generator` (see `xcloom_worker::ProjectGeneratorFailed`).
pub(crate) const GENERATOR_FAILED_CODE: &str = "generator_failed";

pub(crate) fn error_code(err: &anyhow::Error) -> &str {
    err.chain()
        .find_map(|e| e.downcast_ref::<CliError>())
        .map(|c| c.code)
        .or_else(|| {
            crate::source_sync::BuildCapacityUnavailableError::find(err)
                .map(|_| "build_capacity_unavailable")
        })
        .or_else(|| xcloom_sim::error::SimError::find(err).map(|e| e.code.as_str()))
        .or_else(|| xcloom_direct::DirectInvalidInputError::find(err).map(|e| e.code()))
        .or_else(|| xcloom_worker::ProductsDirError::find(err).map(|_| PRODUCTS_DIR_FAILED_CODE))
        .or_else(|| xcloom_worker::ProjectGeneratorFailed::find(err).map(|_| GENERATOR_FAILED_CODE))
        .or_else(|| xcloom_asc::KeychainExportError::find(err).map(|k| k.code.as_str()))
        .or_else(|| xcloom_car::car_error_code(err))
        .or_else(|| {
            xcloom_core::config::LoginRequired::find(err)
                .map(|_| xcloom_core::config::LOGIN_REQUIRED_CODE)
        })
        .or_else(|| xcloom_core::config::InvalidRepoConfig::find(err).map(|_| "invalid_config"))
        .or_else(|| xcloom_pack::PreflightInputError::find(err).map(|e| e.code()))
        .or_else(|| {
            xcloom_worker::RemoteCacheUnreachable::find(err).map(|_| REMOTE_CACHE_UNREACHABLE_CODE)
        })
        .or_else(|| {
            err.chain()
                .any(|e| e.is::<xcloom_core::config::UnknownExportMethod>())
                .then_some("usage_error")
        })
        .or_else(|| {
            err.chain()
                .any(|e| e.is::<xcloom_sim::boot::AmbiguousBootedSimulator>())
                .then_some("ambiguous_booted_simulator")
        })
        .or_else(|| {
            err.chain()
                .any(|e| e.is::<xcloom_sim::lease::ForeignLeaseError>())
                .then_some(xcloom_sim::lease::SIMULATOR_LEASED)
        })
        .or_else(|| crate::hot_session_cli::HotWaitExitError::find(err).map(|e| e.error_code()))
        .unwrap_or("runtime_error")
}

/// Process exit code for a command error: typed [`HotWaitExitError`] outcomes return `10`, `11`,
/// `12`, `1`, or `2`; `2` for `usage_error` and `invalid_config`; `1` otherwise.
pub(crate) fn error_exit_code(err: &anyhow::Error) -> i32 {
    if let Some(hw) = crate::hot_session_cli::HotWaitExitError::find(err) {
        return hw.outcome.exit_code();
    }
    if matches!(error_code(err), "usage_error" | "invalid_config") {
        EXIT_USAGE
    } else {
        EXIT_FAILURE
    }
}

/// Dedicated unwind marker raised strictly when writing to CLI stdout fails with `BrokenPipe`.
///
/// Unlike `std::process::exit(0)`, unwinding via `StdoutClosed` runs every RAII `Drop` guard
/// (`SimLeaseGuard`, `TestSimSession`, `ChildKillGuard`, `DetachedWorktreeGuard`, `RefoldGuard`)
/// before `main` catches the unwind and exits cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StdoutClosed;

impl std::fmt::Display for StdoutClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stdout closed (broken pipe)")
    }
}

impl std::error::Error for StdoutClosed {}

/// Write a line to stdout; on `BrokenPipe`, unwind with [`StdoutClosed`] so all RAII `Drop`
/// guards execute before process exit.
pub(crate) fn write_stdout_line_checked(line: &str) {
    let mut stdout = std::io::stdout().lock();
    if let Err(err) = writeln!(stdout, "{line}") {
        if err.kind() == std::io::ErrorKind::BrokenPipe {
            std::panic::panic_any(StdoutClosed);
        }
        panic!("failed printing to stdout: {err}");
    }
    if let Err(err) = stdout.flush()
        && err.kind() == std::io::ErrorKind::BrokenPipe
    {
        std::panic::panic_any(StdoutClosed);
    }
}

/// Write raw bytes to stdout; on `BrokenPipe`, unwind with [`StdoutClosed`] so all RAII `Drop`
/// guards execute before process exit.
pub(crate) fn write_stdout_bytes_checked(bytes: &[u8]) {
    let mut stdout = std::io::stdout().lock();
    if let Err(err) = stdout.write_all(bytes) {
        if err.kind() == std::io::ErrorKind::BrokenPipe {
            std::panic::panic_any(StdoutClosed);
        }
        panic!("failed printing to stdout: {err}");
    }
    if let Err(err) = stdout.flush()
        && err.kind() == std::io::ErrorKind::BrokenPipe
    {
        std::panic::panic_any(StdoutClosed);
    }
}

/// Returns `true` ONLY when `err`'s cause chain carries the dedicated [`StdoutClosed`] marker
/// (never matching arbitrary socket/subprocess `io::ErrorKind::BrokenPipe` errors).
pub(crate) fn is_stdout_closed_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.is::<StdoutClosed>())
}

/// Returns `true` when a panic message is strictly Rust std's stdout `BrokenPipe` panic
/// (`println!` / `print!` failing after a downstream reader like `head` or `jq` closed stdout).
pub(crate) fn is_broken_pipe_panic_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("failed printing to stdout")
        && (lower.contains("broken pipe")
            || lower.contains("os error 32")
            || lower.contains("pipe is being closed")
            || lower.contains("os error 232"))
}

/// Returns `true` when a `catch_unwind` panic payload is [`StdoutClosed`] or Rust std's stdout
/// `BrokenPipe` panic.
pub(crate) fn is_stdout_closed_panic_payload(payload: &(dyn std::any::Any + Send)) -> bool {
    if payload.is::<StdoutClosed>() {
        return true;
    }
    let msg = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("");
    is_broken_pipe_panic_message(msg)
}

/// Returns `true` when `argv` invokes `xcloom mcp` stdio JSON-RPC server mode (not `mcp install`,
/// `mcp uninstall`, `mcp help`, or `--help`), where stdout transport errors must not be silenced
/// by the CLI pipe hook.
pub(crate) fn is_mcp_stdio_invocation(argv: &[std::ffi::OsString]) -> bool {
    let mut non_flags = argv.iter().skip(1).filter_map(|a| {
        let s = a.to_str()?;
        if s.starts_with('-') {
            None
        } else {
            Some(s)
        }
    });
    if non_flags.next() != Some("mcp") {
        return false;
    }
    let wants_help = argv
        .iter()
        .skip(1)
        .any(|a| a.to_str().is_some_and(|s| s == "-h" || s == "--help"));
    if wants_help {
        return false;
    }
    !matches!(non_flags.next(), Some("install" | "uninstall" | "help"))
}

/// Install a process-wide panic hook that suppresses stderr panic backtraces for [`StdoutClosed`]
/// and Rust std's stdout `BrokenPipe` panics WITHOUT calling `std::process::exit`, allowing normal
/// stack unwinding to execute every RAII `Drop` guard before `main` catches the unwind and exits.
pub(crate) fn install_broken_pipe_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if info.payload().is::<StdoutClosed>() {
            return;
        }
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        if is_broken_pipe_panic_message(msg) {
            return;
        }
        prev(info);
    }));
}

/// Print a command's JSON result. `--json` promises one JSON document on stdout, so a command that
/// prints its report here and then fails gets its failure on stderr and in the exit code instead of
/// a second `{"ok":false,"error":...}` document (see `async_main`). This is the success path: an
/// object document without `ok` gets `"ok": true` ([`with_default_ok`]); a report printed before
/// the command fails goes through [`emit_json_report`] instead.
pub(crate) fn emit_json_line(doc: String) {
    JSON_DOCUMENT_EMITTED.store(true, Ordering::SeqCst);
    write_stdout_line_checked(&finish_json_text(doc, cli_command()));
}

/// Emit `report` for a command that, when `failure` is `Some((code, message))`, fails right after:
/// the document then gets `ok: false` and the shared `error` object like every other `--json`
/// failure, and `ok: true` otherwise.
pub(crate) fn emit_json_report<T: Serialize + ?Sized>(
    report: &T,
    failure: Option<(&str, &str)>,
) -> Result<()> {
    let doc = json_status_document(serde_json::to_value(report)?, failure);
    emit_json_line(serde_json::to_string_pretty(&doc)?);
    Ok(())
}

/// A success document: objects without a top-level `ok` get `"ok": true`; other values and
/// documents that already say `ok` are returned unchanged.
pub(crate) fn with_default_ok(mut doc: Value) -> Value {
    if let Some(obj) = doc.as_object_mut() {
        obj.entry("ok").or_insert(Value::Bool(true));
    }
    doc
}

/// The text of a JSON document as printed: `"ok": true` added when missing
/// ([`with_default_ok`]) and the `error` object of a failed document completed with the guidance
/// fields for `command` ([`error_guidance::complete_document_error`]).
pub(crate) fn finish_json_text(doc: String, command: Option<&str>) -> String {
    if !doc.trim_start().starts_with('{') {
        return doc;
    }
    let Ok(mut v @ Value::Object(_)) = serde_json::from_str::<Value>(&doc) else {
        return doc;
    };
    let add_ok = v.get("ok").is_none();
    if add_ok {
        v = with_default_ok(v);
    }
    let completed = error_guidance::complete_document_error(&mut v, command);
    if !add_ok && !completed {
        return doc;
    }
    let text = if doc.contains('\n') {
        serde_json::to_string_pretty(&v)
    } else {
        serde_json::to_string(&v)
    };
    text.unwrap_or(doc)
}

/// Print a `--json` error document for a failure that has no `anyhow::Error` (a command line
/// clap rejected), with the facts the caller knows.
pub(crate) fn print_json_error(code: &str, message: &str, exit_code: i32, facts: &ErrorFacts) {
    let doc = json_error_document(code, message, exit_code, facts);
    emit_json_line(serde_json::to_string_pretty(&doc).unwrap_or_default());
}

/// `{"ok": false, "error": {code, message, exit_code}}` plus the site's facts; the guidance
/// fields are added when it is printed.
pub(crate) fn json_error_document(
    code: &str,
    message: &str,
    exit_code: i32,
    facts: &ErrorFacts,
) -> Value {
    let mut doc = format_json_error_with_asc_writes(code, message, exit_code, &[]);
    if let Some(err_obj) = doc.get_mut("error").and_then(Value::as_object_mut) {
        error_guidance::insert_facts(err_obj, facts);
    }
    doc
}

/// The `error` object of every `--json` failure: `{code, message, exit_code}`.
pub(crate) fn json_error_object(code: &str, message: &str, exit_code: i32) -> Value {
    json!({"code": code, "message": message, "exit_code": exit_code})
}

/// Give a `--json` / MCP result document the top-level `ok` every command reports, and when
/// `failure` is `Some((code, message))` the shared `error` object (exit code 1).
pub(crate) fn json_status_document(mut doc: Value, failure: Option<(&str, &str)>) -> Value {
    if let Some(obj) = doc.as_object_mut() {
        obj.insert("ok".into(), json!(failure.is_none()));
        if let Some((code, message)) = failure {
            obj.insert(
                "error".into(),
                json_error_object(code, message, EXIT_FAILURE),
            );
        }
    }
    doc
}

pub(crate) fn format_json_error_with_asc_writes(
    code: &str,
    message: &str,
    exit_code: i32,
    asc_write_calls: &[String],
) -> Value {
    let mut doc = json!({
        "ok": false,
        "error": json_error_object(code, message, exit_code),
    });
    if !asc_write_calls.is_empty() {
        doc["asc_write_calls"] = json!(asc_write_calls);
    }
    doc
}

pub(crate) fn render_cli_error_json(err: &anyhow::Error, exit_code: i32) -> Value {
    let message = render_error_message(err);
    let asc_writes = xcloom_asc::extract_asc_write_calls(err);
    let mut doc =
        format_json_error_with_asc_writes(error_code(err), &message, exit_code, &asc_writes);
    if let Some(err_obj) = doc.get_mut("error").and_then(Value::as_object_mut) {
        if let Some(cap) = crate::source_sync::BuildCapacityUnavailableError::find(err) {
            cap.attach_json_fields(err_obj);
        }
        error_guidance::insert_facts(err_obj, &error_guidance::error_facts(err));
    }
    doc
}

/// True when `--json` appears on the command line before any `--` terminator.
pub(crate) fn argv_requests_json(argv: &[std::ffi::OsString]) -> bool {
    argv.iter()
        .skip(1)
        .take_while(|a| a.as_os_str() != "--")
        .any(|a| a.as_os_str() == "--json")
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
