//! Model Context Protocol (MCP) server, JSON-RPC message routing, result shaping, and
//! `xcloom mcp` CLI subcommand entrypoints.

mod args;
mod compact;
mod device;
mod dispatch_analysis;
mod dispatch_build;
mod dispatch_sim;
mod exe_stamp;
pub(crate) mod install;
mod profile;
#[cfg(test)]
mod profile_tests;
mod registry;
mod schema;
mod stdio;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use dispatch_build::build_args_from_mcp;
#[cfg(all(test, feature = "linux-cross"))]
pub(crate) use dispatch_build::linux_build_options_from_mcp;
#[cfg(test)]
pub(crate) use dispatch_sim::sim_flow_options_from_mcp;
pub use profile::{mcp_tools_for_profile, McpProfile};
#[cfg(test)]
pub use registry::tool_payload_failure;
pub(crate) use registry::{opt_path_arg, req_path_arg};
pub use schema::mcp_tools_schema;
pub use stdio::run_mcp_stdio;

#[cfg(test)]
use registry::dispatch_mcp_tool_call_with_cancel;
#[cfg(test)]
use stdio::{
    id_key, run_canvas_record_clip_tool_call_with_runner, CallContext, InFlight, RuntimeConfig,
    ToolCallRequest,
};

use crate::{format_summary, Cli};
use anyhow::Result;
use clap::{CommandFactory, Subcommand};
use serde_json::{json, Value};
#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
#[cfg(test)]
use std::sync::{Arc, Mutex};
#[cfg(test)]
use std::time::Duration;
#[cfg(test)]
use tokio::sync::{mpsc, oneshot, watch};

pub(crate) fn is_known_arg_alias(tool: &str, name: &str) -> bool {
    args::is_known_arg_alias(tool, name)
}

#[cfg(test)]
pub(crate) fn normalize_tool_args_for_test(tool: &str, args: Value) -> Result<Value, String> {
    let mut map = args
        .as_object()
        .cloned()
        .ok_or_else(|| "arguments must be a JSON object".to_string())?;
    args::normalize_tool_args(&mcp_tools_schema(), tool, &mut map)?;
    Ok(Value::Object(map))
}

/// Which client config files `mcp install` / `mcp uninstall` edit. With no client flag,
/// only Claude Code is edited.
#[derive(clap::Args, Clone, Debug)]
pub struct McpTargetArgs {
    /// Repository whose project-level config files are edited (ignored with --global)
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Claude Code: `<repo>/.mcp.json`, or `~/.claude.json` with --global
    #[arg(long)]
    pub claude: bool,
    /// Codex: `<repo>/.codex/config.toml` (read only for trusted projects), or `$CODEX_HOME/config.toml` (default `~/.codex/config.toml`) with --global
    #[arg(long)]
    pub codex: bool,
    /// Antigravity: `~/.gemini/config/mcp_config.json` (plus legacy `~/.gemini/antigravity/mcp_config.json` if present; writes global config even without --global; alias: --agy)
    #[arg(long, alias = "agy")]
    pub antigravity: bool,
    /// Cursor: `<repo>/.cursor/mcp.json`, or `~/.cursor/mcp.json` with --global
    #[arg(long)]
    pub cursor: bool,
    /// OpenCode: `<repo>/opencode.json`, or `~/.config/opencode/opencode.json` (`$XDG_CONFIG_HOME/opencode/opencode.json`) with --global
    #[arg(long)]
    pub opencode: bool,
    /// Zed: `<repo>/.zed/settings.json`, or `~/.config/zed/settings.json` with --global
    #[arg(long)]
    pub zed: bool,
    /// VS Code: `<repo>/.vscode/mcp.json`, or User `mcp.json` with --global (`XCLOOM_VSCODE_USER_DIR` overrides)
    #[arg(long)]
    pub vscode: bool,
    /// Windsurf: `<repo>/.windsurf/mcp.json`, or `~/.codeium/windsurf/mcp_config.json` with --global
    #[arg(long)]
    pub windsurf: bool,
    /// Edit all supported MCP clients (Claude Code, Codex, Antigravity, Cursor, OpenCode, Zed, VS Code, Windsurf)
    #[arg(long)]
    pub all: bool,
    /// Edit the user-level files in your home directory instead of the repository's
    #[arg(long)]
    pub global: bool,
    /// Show what would change without writing any file
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
}

/// Flags for serving MCP over stdio (`xcloom mcp` without a subcommand).
#[derive(clap::Args, Clone, Debug, Default)]
pub struct McpServeArgs {
    /// Tools listed to the agent: `core` (the common ones) or `full` (all); every tool can be called under either
    #[arg(long, value_enum, env = "XCLOOM_MCP_PROFILE", default_value = "core")]
    pub profile: McpProfile,
}

#[derive(Subcommand)]
pub enum McpSub {
    /// Register `xcloom mcp` as an MCP server in Claude Code, Codex, Antigravity, Cursor, OpenCode, Zed, VS Code, or Windsurf configs (preserves existing entries and writes backups)
    Install(McpTargetArgs),
    /// Remove the `xcloom` MCP server entry from selected client config files, leaving all other entries in place
    Uninstall(McpTargetArgs),
}

/// `xcloom mcp [install|uninstall]`. With no subcommand, serves MCP over stdio.
pub async fn run_mcp_command(serve: McpServeArgs, sub: Option<McpSub>) -> Result<()> {
    let (op, a) = match sub {
        None => return run_mcp_stdio(serve.profile).await,
        Some(McpSub::Install(a)) => (install::Op::Install, a),
        Some(McpSub::Uninstall(a)) => (install::Op::Uninstall, a),
    };
    install::run(&install::ConfigRequest {
        op,
        repo: &a.repo,
        claude: a.claude,
        cursor: a.cursor,
        codex: a.codex,
        opencode: a.opencode,
        zed: a.zed,
        vscode: a.vscode,
        antigravity: a.antigravity,
        windsurf: a.windsurf,
        all: a.all,
        global: a.global,
        repo_local_only: false,
        home_override: None,
        dry_run: a.dry_run,
        json: a.json,
    })
}

/// Registers `xcloom mcp` in the selected client config files (`xcloom mcp install`).
#[cfg(test)]
pub fn run_mcp_install(
    repo: &Path,
    claude: bool,
    cursor: bool,
    codex: bool,
    global: bool,
    dry_run: bool,
    as_json: bool,
) -> Result<()> {
    install::run(&install::ConfigRequest {
        op: install::Op::Install,
        repo,
        claude,
        cursor,
        codex,
        opencode: false,
        zed: false,
        vscode: false,
        antigravity: false,
        windsurf: false,
        all: false,
        global,
        repo_local_only: false,
        home_override: None,
        dry_run,
        json: as_json,
    })
}

#[inline(never)]
fn build_cli_subcommands_list() -> Vec<String> {
    Cli::command()
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .filter(|n| !crate::help_groups::is_internal(n))
        .collect()
}

pub fn cli_subcommands_list() -> Vec<String> {
    static CACHE: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    CACHE.get_or_init(build_cli_subcommands_list).clone()
}

fn tool_names(tools: &Value) -> impl Iterator<Item = &str> {
    let list = tools.as_array().map(Vec::as_slice).unwrap_or_default();
    list.iter().filter_map(|tool| tool["name"].as_str())
}

pub fn mcp_tool_names_list() -> Vec<String> {
    tool_names(&mcp_tools_schema()).map(str::to_owned).collect()
}

/// MCP protocol revisions this server speaks, newest first. `initialize` echoes the
/// client's requested revision when it is listed here, otherwise answers with the newest.
pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 4] =
    ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Hidden tool that never completes. Callable only when `XCLOOM_MCP_TEST_HOOKS=1`;
/// never listed by `tools/list`. Used by the end-to-end tests for cancellation,
/// progress, and timeouts.
const TEST_HANG_TOOL: &str = "__xcloom_test_hang";

pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    SUPPORTED_PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|&v| requested == Some(v))
        .unwrap_or(SUPPORTED_PROTOCOL_VERSIONS[0])
}

fn test_hooks_enabled() -> bool {
    std::env::var("XCLOOM_MCP_TEST_HOOKS").is_ok_and(|v| v == "1")
}

pub(super) fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message.into()}})
}

pub(super) fn rpc_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

pub(super) fn parse_error(e: &serde_json::Error) -> Value {
    rpc_error(Value::Null, -32700, format!("Parse error: {e}"))
}

/// What to do with one incoming JSON-RPC message.
#[derive(Debug)]
pub(super) enum Incoming {
    /// Answer immediately with this message.
    Respond(Value),
    /// Run a tool; the answer comes later.
    Call {
        id: Value,
        name: String,
        args: Value,
        progress_token: Option<Value>,
    },
    /// `notifications/cancelled` for this request id.
    Cancel(Value),
    /// Notification or client response: no answer.
    Ignore,
}

fn known_tool(tools: &Value, name: &str) -> bool {
    tool_names(tools).any(|tool| tool == name)
        || registry::is_legacy_tool_alias(name)
        || (name == TEST_HANG_TOOL && test_hooks_enabled())
}

/// `initialize` instructions: which tools to start with, the profiles, shared simulators, and
/// the output budget.
pub(crate) fn server_instructions(profile: McpProfile) -> String {
    let listing = match profile {
        McpProfile::Core => format!(
            "This core profile lists {} tools with their common arguments; every xcloom tool and argument is accepted, and `xcloom mcp --profile full` (or XCLOOM_MCP_PROFILE=full) lists every argument.",
            self::profile::CORE_TOOLS.len()
        ),
        McpProfile::Full => "This server lists every tool and argument (profile `full`); `xcloom mcp --profile core` lists a smaller set, and every tool stays callable under either profile.".to_string(),
    };
    format!(
        "Start with xcloom_build, xcloom_test, xcloom_sim and xcloom_hot; when something fails, pass the error text or build to xcloom_explain and read xcloom_logs or xcloom_crash. {listing} When xcloom_hot, xcloom_build or xcloom_tunnel returns `device_feedback`, the user circled something in the .dev app on their iPhone: read each screenshot and act on the note. Simulators are shared with other agents on this machine, so shut down or release the ones you booted or leased when you finish. Results leave out null and empty fields and are capped to XCLOOM_MCP_MAX_OUTPUT_BYTES (16384 bytes by default); pass `full_output: true` for the whole, unmodified result."
    )
}

/// Validates the JSON-RPC 2.0 envelope and routes the message.
pub(super) fn classify_message(msg: &Value, tools: &Value, profile: McpProfile) -> Incoming {
    let Some(obj) = msg.as_object() else {
        let why = if msg.is_array() {
            "Invalid Request: batch (array) requests are not supported; send one JSON object per line"
        } else {
            "Invalid Request: expected a JSON object"
        };
        return Incoming::Respond(rpc_error(Value::Null, -32600, why));
    };
    let id = obj.get("id");
    let id_ok = matches!(id, None | Some(Value::String(_)) | Some(Value::Number(_)));
    let reply_id = if id_ok {
        id.cloned().unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Incoming::Respond(rpc_error(
            reply_id,
            -32600,
            "Invalid Request: \"jsonrpc\" must be \"2.0\"",
        ));
    }
    if !id_ok {
        return Incoming::Respond(rpc_error(
            Value::Null,
            -32600,
            "Invalid Request: \"id\" must be a string or a number",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        if obj.contains_key("result") || obj.contains_key("error") {
            return Incoming::Ignore;
        }
        return Incoming::Respond(rpc_error(
            reply_id,
            -32600,
            "Invalid Request: missing \"method\"",
        ));
    };
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
    if method == "notifications/cancelled" {
        return match params.get("requestId") {
            Some(rid @ (Value::String(_) | Value::Number(_))) => Incoming::Cancel(rid.clone()),
            _ => Incoming::Ignore,
        };
    }
    let Some(id) = id.cloned() else {
        return Incoming::Ignore;
    };
    match method {
        "initialize" => {
            let version = negotiate_protocol_version(params["protocolVersion"].as_str());
            let mut server_info = json!({"name": "xcloom", "version": env!("CARGO_PKG_VERSION")});
            if let Some(warning) = exe_stamp::current_warning() {
                server_info["warning"] = json!(warning);
            }
            Incoming::Respond(rpc_result(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": false}, "logging": {}},
                    "serverInfo": server_info,
                    "instructions": server_instructions(profile),
                }),
            ))
        }
        "ping" => Incoming::Respond(rpc_result(id, json!({}))),
        "tools/list" => Incoming::Respond(rpc_result(
            id,
            json!({"tools": mcp_tools_for_profile(profile)}),
        )),
        "tools/call" => {
            let Some(name) = params["name"].as_str() else {
                return Incoming::Respond(rpc_error(
                    id,
                    -32602,
                    "Invalid params: \"name\" (string) is required",
                ));
            };
            if !known_tool(tools, name) {
                return Incoming::Respond(rpc_error(id, -32602, unknown_tool_message(tools, name)));
            }
            let mut args = match params.get("arguments") {
                None | Some(Value::Null) => serde_json::Map::new(),
                Some(Value::Object(m)) => m.clone(),
                Some(_) => {
                    return Incoming::Respond(rpc_error(
                        id,
                        -32602,
                        "Invalid params: \"arguments\" must be an object",
                    ))
                }
            };
            if let Err(msg) = args::normalize_tool_args(tools, name, &mut args) {
                return Incoming::Respond(rpc_error(id, -32602, msg));
            }
            if let Some(arg) = args::missing_required(tools, name, &args) {
                let err =
                    crate::output::CliError::err("usage_error", format!("{name} requires `{arg}`"));
                let result = tool_call_result(name, &Value::Object(args), Err(err));
                return Incoming::Respond(rpc_result(id, result));
            }
            let args = Value::Object(args);
            let progress_token = params["_meta"]["progressToken"].clone();
            Incoming::Call {
                id,
                name: name.to_string(),
                args,
                progress_token: matches!(progress_token, Value::String(_) | Value::Number(_))
                    .then_some(progress_token),
            }
        }
        other => Incoming::Respond(rpc_error(id, -32601, format!("Method not found: {other}"))),
    }
}

/// `Unknown tool: <name>` with the closest tool name, when one is close (`xcloom_bulid` ->
/// `xcloom_build`).
fn unknown_tool_message(tools: &Value, name: &str) -> String {
    match xcloom_core::suggest::closest_name(name, tool_names(tools)) {
        Some(s) => format!("Unknown tool: {name} (did you mean `{s}`?)"),
        None => format!("Unknown tool: {name}"),
    }
}

/// [`tool_call_result`], then move the feedback cursors for the `device_feedback` the rendered
/// reply carries (compaction or the output cap may have dropped it; then nothing moves).
pub(crate) fn finish_tool_result(name: &str, args: &Value, res: Result<String>) -> Value {
    let result = tool_call_result(name, args, res);
    if let Some(text) = result["content"][0]["text"].as_str() {
        crate::preview_live::feedback_inbox::mark_delivered(text);
    }
    result
}

pub(crate) fn tool_call_result(name: &str, args: &Value, res: Result<String>) -> Value {
    let mut result = tool_call_result_inner(name, args, res);
    if let (Some(warning), Some(content)) = (
        exe_stamp::current_warning(),
        result["content"].as_array_mut(),
    ) {
        content.push(json!({"type": "text", "text": format!("xcloom: warning: {warning}")}));
    }
    result
}

/// One result shape for every tool: the tool's output first (a JSON document carries a top-level
/// `ok`, set here when the tool did not, and a failed document's `error` object gets the
/// guidance fields of `error_guidance`), then at most one text item with the human summary
/// and/or the failure reason. Errors are [`error_tool_result`].
fn tool_call_result_inner(name: &str, args: &Value, res: Result<String>) -> Value {
    let command = crate::error_guidance::mcp_tool_command(name);
    let mut raw_text = match res {
        Ok(t) => t,
        Err(e) => return error_tool_result(&e, &command, args),
    };
    let spec = registry::find_tool(name);
    let failure = spec.and_then(|s| s.check_payload_failure(args, &raw_text));
    let doc = serde_json::from_str::<Value>(raw_text.trim())
        .ok()
        .filter(Value::is_object);
    let mut notes: Vec<String> = Vec::new();
    if let Some(reason) = &failure {
        notes.push(format!("xcloom: {name} failed: {reason}"));
    }
    let include_summary = spec.is_some_and(|s| s.include_build_summary);
    if let (Some(d), true) = (&doc, include_summary)
        && args["action"].as_str() != Some("bisect")
    {
        notes.push(format_summary(d));
    }
    if let Some(mut d) = doc {
        let add_ok = d.get("ok").is_none();
        if add_ok {
            d["ok"] = json!(failure.is_none());
        }
        let add_error = d["ok"] == json!(false) && d.get("error").is_none();
        if let (true, Some(reason)) = (add_error, &failure) {
            let code = spec.map_or(TOOL_FAILED_CODE, |s| s.default_failure_code);
            d["error"] = payload_failure_error(code, &d, reason);
        }
        let completed = crate::error_guidance::complete_document_error(&mut d, Some(&command));
        if completed || add_ok || add_error {
            raw_text = serde_json::to_string_pretty(&d).unwrap_or(raw_text);
        }
    }
    let text =
        compact::apply_mcp_context_budget(name, args, raw_text, compact::mcp_max_output_bytes());
    let mut content = vec![json!({"type": "text", "text": text})];
    if !notes.is_empty() {
        content.push(json!({"type": "text", "text": notes.join("\n")}));
    }
    json!({"isError": failure.is_some(), "content": content})
}

/// The `error` code of a tool report that failed without an `error` object.
pub(super) const TOOL_FAILED_CODE: &str = "tool_failed";

fn payload_failure_error(code: &str, doc: &Value, reason: &str) -> Value {
    let message = doc["reason"]
        .as_str()
        .filter(|r| !r.trim().is_empty())
        .unwrap_or(reason);
    crate::output::json_error_object(code, message, crate::output::EXIT_FAILURE)
}

fn error_tool_result(err: &anyhow::Error, command: &str, args: &Value) -> Value {
    let usage = crate::error_guidance::missing_argument_usage_error(err);
    let err = usage.as_ref().unwrap_or(err);
    let mut doc = crate::output::render_cli_error_json(err, crate::output::error_exit_code(err));
    crate::error_guidance::complete_document_error(&mut doc, Some(command));
    let (text, body) = compact::error_items(doc, args, compact::mcp_max_output_bytes());
    json!({"isError": true, "content": [
        {"type": "text", "text": text},
        {"type": "text", "text": body},
    ]})
}

#[cfg(test)]
async fn dispatch_tool(name: &str, args: Value) -> Result<String> {
    dispatch_tool_with_cancel(name, args, crate::matrix_cli::ParallelCancelContext::new())
        .await
        .map(|x| x.0)
}

pub(super) async fn dispatch_tool_with_cancel(
    name: &str,
    args: Value,
    cancel_ctx: crate::matrix_cli::ParallelCancelContext,
) -> Result<registry::WithRuns<String>> {
    if name == TEST_HANG_TOOL && test_hooks_enabled() {
        std::future::pending::<()>().await;
    }
    let attach_feedback = registry::find_tool(name).is_some_and(|s| s.attach_device_feedback);
    let roots = if attach_feedback {
        feedback_roots(&args)
    } else {
        Vec::new()
    };
    let (out, runs) = Box::pin(registry::dispatch_mcp_tool_call_with_cancel(
        name, args, cancel_ctx,
    ))
    .await?;
    if roots.is_empty() {
        return Ok((out, runs));
    }
    // Peek only: the cursors move once the reply the agent gets carries the feedback
    // ([`finish_tool_result`]).
    let unread: Vec<_> = roots
        .iter()
        .flat_map(|r| crate::preview_live::feedback_inbox::peek_unread_in(r))
        .collect();
    Ok((attach_device_feedback(out, &unread), runs))
}

fn feedback_roots(args: &Value) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let named = ["repo_dir", "repo"]
        .iter()
        .filter_map(|k| args[*k].as_str())
        .map(PathBuf::from);
    for r in named.chain(std::env::current_dir().ok()) {
        if let Ok(c) = std::fs::canonicalize(&r)
            && !roots.contains(&c)
        {
            roots.push(c);
        }
    }
    roots
}

/// The tool's JSON reply with `device_feedback` (unread Circle & Pin feedback from the `.dev`
/// app) added when there is any. A reply that is not a JSON object is returned as it is. Pure.
pub(crate) fn attach_device_feedback(
    out: String,
    unread: &[crate::preview_live::feedback_inbox::UnreadFeedback],
) -> String {
    if unread.is_empty() {
        return out;
    }
    let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(&out) else {
        return out;
    };
    obj.insert(
        "device_feedback".to_string(),
        crate::preview_live::feedback_inbox::summary_json(unread),
    );
    serde_json::to_string_pretty(&Value::Object(obj)).unwrap_or(out)
}

#[cfg(test)]
#[allow(dead_code)]
async fn dispatch_mcp_tool_call(name: &str, args_obj: Value) -> Result<String> {
    dispatch_mcp_tool_call_with_cancel(
        name,
        args_obj,
        crate::matrix_cli::ParallelCancelContext::new(),
    )
    .await
    .map(|x| x.0)
}

/// Handles one parsed message inline (tool calls are awaited before returning).
/// The stdio server uses the concurrent path in [`run_mcp_stdio`] instead.
#[cfg(test)]
pub async fn handle_mcp_request(req: &Value, tools: &Value) -> Option<Value> {
    match classify_message(req, tools, McpProfile::Full) {
        Incoming::Respond(v) => Some(v),
        Incoming::Ignore | Incoming::Cancel(_) => None,
        Incoming::Call { id, name, args, .. } => {
            let res = dispatch_tool(&name, args.clone()).await;
            Some(rpc_result(id, finish_tool_result(&name, &args, res)))
        }
    }
}

/// Parses and handles one stdio line inline (see `handle_mcp_request`).
#[cfg(test)]
pub async fn process_mcp_stdio_line(line: &str, tools: &Value) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(req) => handle_mcp_request(&req, tools).await,
        Err(e) => Some(parse_error(&e)),
    }
}

#[cfg(test)]
#[path = "../mcp_server_tests.rs"]
mod path_validation_tests;
