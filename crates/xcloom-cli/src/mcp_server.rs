mod args;
mod compact;
mod device;
mod exe_stamp;
pub(crate) mod install;
mod profile;
#[cfg(test)]
mod profile_tests;
mod schema;
#[cfg(test)]
mod tests;

pub use profile::{mcp_tools_for_profile, McpProfile};
pub use schema::mcp_tools_schema;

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

use crate::sim_screenshot_cli::run_mcp_sim_screenshot;
use crate::with_optional_tunnel;
use crate::{
    car_compile_json, execute_order_profile_value, format_summary, run_build_flow, BuildArgs, Cli,
};
use anyhow::{bail, Result};
use clap::{CommandFactory, Subcommand};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use xcloom_asc::{AscCredentials, AscUploadClient};
use xcloom_car::{compile_xcassets_multi_with_policy, inspect_car, CompileXcassetsOptions};
use xcloom_core::config::ClientConfig;
#[cfg(feature = "linux-cross")]
use xcloom_linux::{build_ios_project_headless, LinuxIosBuildOptions};
use xcloom_sign::{load_entitlements_plist_file, verify_signature_pure, SignSettings};
use xcloom_sim::display::SimDisplayTarget;
use xcloom_sim::{
    analyze_app_slim_requirements, boot::shutdown_simulator_as, boot_simulator_report_with_plan,
    build_slim_profiles_catalog, diff_png_files, enumerate_sim_displays, import_maestro_path,
    list_sim_devices_filtered, macos_capture_ui_tree, macos_screenshot_window, macos_tap,
    macos_type_text, parse_capture_manifest_file, parse_lat_lon, render_compact_ui_tree,
    run_e2e_path, run_sim_assert, run_sim_capture, run_sim_flow_with_options,
    sim_act_with_telemetry, sim_install_app, sim_launch_app, sim_location_clear,
    sim_location_route, sim_location_set, sim_open_url_report, sim_press_button, sim_press_key,
    sim_privacy, sim_push_apns, sim_recent_logs, sim_set_locale, sim_wait_for_selector_on_display,
    AppSlimPlan, DaemonRequest, E2eRunOptions, LeaseRequest, LocationWaypoint, MacOsTarget,
    SimActOptions, SimActionKind, SimAssertRequest, SimAssertSpec, SimCaptureOptions,
    SimDaemonClient, SimFlowOptions, SimFlowStep, SimListFilter, SimVideoRecordOptions, SlimPolicy,
    UiTreeFilterOptions,
};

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

pub fn mcp_tool_names_list() -> Vec<String> {
    mcp_tools_schema()
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t["name"].as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// MCP protocol revisions this server speaks, newest first. `initialize` echoes the
/// client's requested revision when it is listed here, otherwise answers with the newest.
pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 4] =
    ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Hidden tool that never completes. Callable only when `XCLOOM_MCP_TEST_HOOKS=1`;
/// never listed by `tools/list`. Used by the end-to-end tests for cancellation,
/// progress, and timeouts.
const TEST_HANG_TOOL: &str = "__xcloom_test_hang";
/// Legacy alias still accepted by `tools/call` (not listed).
const LEGACY_TOOL_ALIASES: [&str; 1] = ["xcloom_sim_screenshot"];

pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    requested
        .and_then(|r| {
            SUPPORTED_PROTOCOL_VERSIONS
                .iter()
                .find(|v| **v == r)
                .copied()
        })
        .unwrap_or(SUPPORTED_PROTOCOL_VERSIONS[0])
}

fn test_hooks_enabled() -> bool {
    std::env::var("XCLOOM_MCP_TEST_HOOKS").is_ok_and(|v| v == "1")
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message.into()}})
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// What to do with one incoming JSON-RPC message.
#[derive(Debug)]
enum Incoming {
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
    tools
        .as_array()
        .is_some_and(|a| a.iter().any(|t| t["name"].as_str() == Some(name)))
        || LEGACY_TOOL_ALIASES.contains(&name)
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
///
/// - Not an object (including batch arrays): -32600, id null.
/// - `jsonrpc` missing or not "2.0", `id` not a string/number, or no `method`: -32600.
/// - Notifications (no `id`) are never answered; client responses are ignored.
/// - Unknown method: -32601. `tools/call` with an unknown tool, an argument name the tool does
///   not accept (see [`args::normalize_tool_args`]) or bad params: -32602.
/// - `tools/call` that leaves out an argument the schema lists as `required`: an `isError`
///   result with `error.code` `usage_error` (see [`args::missing_required`]), answered here
///   without running the tool.
///
/// `tools` is every tool (`tools/call` accepts all of them); `profile` picks what `tools/list`
/// shows.
fn classify_message(msg: &Value, tools: &Value, profile: McpProfile) -> Incoming {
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
    let names = tools
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| t["name"].as_str());
    match xcloom_core::suggest::closest_name(name, names) {
        Some(s) => format!("Unknown tool: {name} (did you mean `{s}`?)"),
        None => format!("Unknown tool: {name}"),
    }
}

/// Reason a successful tool run still reports a failure in its payload, if it does.
/// Only structured, unambiguous fields are used:
/// - xcloom_build / xcloom_testflight: `status` other than succeeded / queued / running / dry_run
/// - xcloom_preflight, xcloom_test, xcloom_symbolicate: `ok: false`
/// - xcloom_ci (JSON output): `passed: false`; action=lint: `ok: false`
/// - xcloom_sim action=diff: `passed: false`
/// - xcloom_canvas patch / rewrite_modifier: `succeeded: false`
///
/// Tools that already return errors for failures (verify, skill check, ci with
/// fail_on_error, every bail) need nothing here.
pub fn tool_payload_failure(name: &str, args: &Value, text: &str) -> Option<String> {
    let parse = |s: &str| serde_json::from_str::<Value>(s.trim()).ok();
    match name {
        "xcloom_build" | "xcloom_testflight" => {
            if name == "xcloom_build" && args["action"].as_str() == Some("bisect") {
                return (parse(text)?["ok"] == json!(false)).then(|| "bisect failed".to_string());
            }
            let v = parse(text)?;
            let st = v["status"].as_str().unwrap_or("unknown");
            (!crate::build_flow::build_status_is_success(st))
                .then(|| format!("build status is `{st}`"))
        }
        "xcloom_verify" => {
            let v = parse(text)?;
            (v["ok"] == json!(false)).then(|| {
                v["error"]["message"]
                    .as_str()
                    .unwrap_or("verification failed")
                    .to_string()
            })
        }
        "xcloom_preflight" => (parse(text)?["ok"] == json!(false))
            .then(|| "preflight found blocking issues".to_string()),
        "xcloom_test" => (parse(text)?["ok"] == json!(false)).then(|| "tests failed".to_string()),
        "xcloom_hot" => {
            (parse(text)?["ok"] == json!(false)).then(|| "hot reload failed".to_string())
        }
        "xcloom_explain" => (parse(text)?["ok"] == json!(false))
            .then(|| crate::explain_cli::NO_CATALOG_MATCH_MESSAGE.to_string()),
        "xcloom_symbolicate" => (parse(text)?["ok"] == json!(false))
            .then(|| "an address did not resolve in the dSYM".to_string()),
        "xcloom_matrix" => (parse(text)?["ok"] == json!(false))
            .then(|| "matrix found error-severity layout findings".to_string()),
        "xcloom_diff_ui" => {
            let v = parse(text)?;
            (v["ok"] == json!(false) || v["verdict"].as_str() == Some("fail"))
                .then(|| "diff-ui detected blocking regressions".to_string())
        }
        "xcloom_disk" => {
            let v = parse(text)?;
            v["errors"]
                .as_array()
                .filter(|errs| !errs.is_empty())
                .map(|errs| format!("disk prune reported {} error(s)", errs.len()))
        }
        "xcloom_ci" if args["action"] == "lint" => (parse(text)?["ok"] == json!(false))
            .then(|| "CI workflow lint found error-severity findings".to_string()),
        "xcloom_ci" => {
            (parse(text)?["passed"] == json!(false)).then(|| "CI gate failed".to_string())
        }
        "xcloom_sim" if args["action"] == "diff" => (parse(text)?["passed"] == json!(false))
            .then(|| "screenshots differ beyond the tolerance".to_string()),
        "xcloom_sim" if args["action"] == "assert" => {
            (parse(text)?["ok"] == json!(false)).then(|| "simulator assertions failed".to_string())
        }
        "xcloom_sim" if args["action"] == "capture" => (parse(text)?["ok"] == json!(false))
            .then(|| "simulator capture batch had failing shot(s)".to_string()),
        "xcloom_e2e" => {
            (parse(text)?["ok"] == json!(false)).then(|| "declarative E2E flow failed".to_string())
        }
        "xcloom_frameworks" if args["action"] == "snapshot_verify" => {
            let v = parse(text)?;
            (v["ok"] == json!(false) || v["valid"] == json!(false))
                .then(|| "framework snapshot verification failed".to_string())
        }
        "xcloom_ux" if args["action"].as_str() == Some("report") => {
            (parse(text)?["ok"] == json!(false)).then(|| "UX report generation failed".to_string())
        }
        "xcloom_ux" if args["action"].as_str() == Some("verify_pack") => {
            let v = parse(text)?;
            (v["ok"] == json!(false) || v["valid"] == json!(false))
                .then(|| "UX repro pack verification failed".to_string())
        }
        "xcloom_ux" => {
            let v = parse(text)?;
            (v["ok"] == json!(false) || v["passed"] == json!(false))
                .then(|| "UX exploration failed or was unverified".to_string())
        }
        "xcloom_canvas"
            if matches!(args["action"].as_str(), Some("patch" | "rewrite_modifier")) =>
        {
            (parse(text)?["succeeded"] == json!(false)).then(|| "compile failed".to_string())
        }
        _ => None,
    }
}

/// A tool result, plus a last text item telling the user to restart the server when the
/// `xcloom` executable on disk changed since it started (see [`exe_stamp`]).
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
    let raw_text = match res {
        Ok(t) => t,
        Err(e) => return error_tool_result(&e, &command),
    };
    let failure = tool_payload_failure(name, args, &raw_text);
    let doc = serde_json::from_str::<Value>(raw_text.trim())
        .ok()
        .filter(Value::is_object);
    let mut notes: Vec<String> = Vec::new();
    if let Some(reason) = &failure {
        notes.push(format!("xcloom: {name} failed: {reason}"));
    }
    if let (Some(d), true) = (&doc, matches!(name, "xcloom_build" | "xcloom_testflight"))
        && args["action"].as_str() != Some("bisect")
    {
        notes.push(format_summary(d));
    }
    let raw_text = match doc {
        Some(mut d) => {
            let add_ok = d.get("ok").is_none();
            if add_ok {
                d["ok"] = json!(failure.is_none());
            }
            let add_error = d["ok"] == json!(false) && d.get("error").is_none();
            if let (true, Some(reason)) = (add_error, &failure) {
                d["error"] = payload_failure_error(name, &d, reason);
            }
            let completed = crate::error_guidance::complete_document_error(&mut d, Some(&command));
            if add_ok || add_error || completed {
                serde_json::to_string_pretty(&d).unwrap_or(raw_text)
            } else {
                raw_text
            }
        }
        None => raw_text,
    };
    let text =
        compact::apply_mcp_context_budget(name, args, raw_text, compact::mcp_max_output_bytes());
    let mut content = vec![json!({"type": "text", "text": text})];
    if !notes.is_empty() {
        content.push(json!({"type": "text", "text": notes.join("\n")}));
    }
    json!({"isError": failure.is_some(), "content": content})
}

/// The `error` code of a tool report that failed without an `error` object.
const TOOL_FAILED_CODE: &str = "tool_failed";

/// The `error` object for a tool report that failed without one: the code the matching CLI
/// command gives for the same failure, and the report's own `reason` when it has one.
fn payload_failure_error(name: &str, doc: &Value, reason: &str) -> Value {
    // `xcloom_hot` documents normally carry their own error object
    // (`hot_reload_cli::mcp_hot_document`); one without it is a failed patch or rebuild.
    let code = match name {
        "xcloom_hot" => "build_failed",
        "xcloom_test" => "test_failed",
        _ => TOOL_FAILED_CODE,
    };
    let message = doc["reason"]
        .as_str()
        .filter(|r| !r.trim().is_empty())
        .unwrap_or(reason);
    crate::output::json_error_object(code, message, crate::output::EXIT_FAILURE)
}

/// The result of a tool that returned an error: the message text as before, then the JSON error
/// document `--json` prints for the same error (`{"ok": false, "error": {"code", "message",
/// "exit_code", "summary", "likely_cause", "next_command", ...}}`).
fn error_tool_result(err: &anyhow::Error, command: &str) -> Value {
    let usage = crate::error_guidance::missing_argument_usage_error(err);
    let err = usage.as_ref().unwrap_or(err);
    let mut doc = crate::output::render_cli_error_json(err, crate::output::error_exit_code(err));
    crate::error_guidance::complete_document_error(&mut doc, Some(command));
    json!({"isError": true, "content": [
        {"type": "text", "text": crate::sensitive_args::redact_url_userinfo(&format!("{err:#}"))},
        {"type": "text", "text": serde_json::to_string(&doc).unwrap_or_default()},
    ]})
}

#[cfg(test)]
async fn dispatch_tool(name: &str, args: Value) -> Result<String> {
    dispatch_tool_with_cancel(name, args, crate::matrix_cli::ParallelCancelContext::new()).await
}

async fn dispatch_tool_with_cancel(
    name: &str,
    args: Value,
    cancel_ctx: crate::matrix_cli::ParallelCancelContext,
) -> Result<String> {
    if name == TEST_HANG_TOOL && test_hooks_enabled() {
        std::future::pending::<()>().await;
    }
    let roots = matches!(name, "xcloom_hot" | "xcloom_build" | "xcloom_tunnel")
        .then(|| feedback_roots(&args))
        .unwrap_or_default();
    let out = Box::pin(dispatch_mcp_tool_call_with_cancel(name, args, cancel_ctx)).await?;
    if roots.is_empty() {
        return Ok(out);
    }
    // Peek only: the cursors move once the reply the agent gets carries the feedback
    // ([`finish_tool_result`]).
    let unread: Vec<_> = roots
        .iter()
        .flat_map(|r| crate::preview_live::feedback_inbox::peek_unread_in(r))
        .collect();
    Ok(attach_device_feedback(out, &unread))
}

/// Project roots whose `preview --live` feedback an MCP reply reports: the call's `repo_dir` /
/// `repo` and the server's working directory, canonical and without repeats.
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

/// Build `BuildArgs` from MCP `xcloom_build` / `xcloom_testflight` JSON arguments with strict
/// type and paired-credential (`cert` + `key`) checks.
pub(crate) fn build_args_from_mcp(args_obj: &Value) -> Result<BuildArgs> {
    let opt_string = |key: &str| -> Result<Option<String>> {
        match args_obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => bail!("xcloom_build: argument `{key}` must be a string"),
        }
    };
    let opt_non_empty_path = |key: &str| -> Result<Option<PathBuf>> {
        Ok(opt_string(key)?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from))
    };
    let opt_bool = |key: &str| -> Result<Option<bool>> {
        match args_obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => bail!("xcloom_build: argument `{key}` must be a boolean"),
        }
    };

    let groups: Vec<String> = match args_obj.get("groups") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    bail!("xcloom_build: argument `groups` array elements must be strings");
                };
                out.push(s.to_string());
            }
            out
        }
        Some(_) => bail!("xcloom_build: argument `groups` must be an array of strings"),
    };

    let repo_dir_explicit = opt_string("repo_dir")?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let resolve_mcp_path = |raw: Option<PathBuf>| -> Option<PathBuf> {
        raw.map(|p| {
            if p.is_relative() {
                if let Some(ref rd) = repo_dir_explicit {
                    PathBuf::from(rd).join(&p)
                } else {
                    p
                }
            } else {
                p
            }
        })
    };

    let cert = resolve_mcp_path(opt_non_empty_path("cert")?);
    let key = resolve_mcp_path(opt_non_empty_path("key")?);
    if cert.is_some() != key.is_some() {
        bail!(
            "XCLOOM-DIRECT-SIGNING: `cert` and `key` must both be provided together (needs both a certificate and its private key)"
        );
    }

    let p12 = resolve_mcp_path(opt_non_empty_path("p12")?);
    let p12_password = opt_string("p12_password")?.filter(|s| !s.is_empty());
    let p12_password_env_opt = opt_string("p12_password_env")?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let p12_password_env_explicit = p12_password_env_opt.is_some();
    if p12.is_none() && (p12_password.is_some() || p12_password_env_explicit) {
        bail!(
            "XCLOOM-DIRECT-SIGNING: `p12_password` / `p12_password_env` requires `p12` to be provided"
        );
    }
    let p12_password_env =
        p12_password_env_opt.unwrap_or_else(|| "XCLOOM_P12_PASSWORD".to_string());
    let profile = resolve_mcp_path(opt_non_empty_path("profile")?);
    let chain = resolve_mcp_path(opt_non_empty_path("chain")?);
    let cloned_source_packages_dir =
        resolve_mcp_path(opt_non_empty_path("cloned_source_packages_dir")?);
    let fallback_config = resolve_mcp_path(opt_non_empty_path("fallback_config")?);
    let archive_out = resolve_mcp_path(opt_non_empty_path("archive_out")?);
    let products_dir = resolve_mcp_path(opt_non_empty_path("products_dir")?);
    let extension_profile: Vec<PathBuf> = match args_obj.get("extension_profile") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    bail!(
                        "xcloom_build: argument `extension_profile` array elements must be strings"
                    );
                };
                if let Some(p) = resolve_mcp_path(Some(PathBuf::from(s.trim())))
                    .filter(|p| !p.as_os_str().is_empty())
                {
                    out.push(p);
                }
            }
            out
        }
        Some(_) => bail!("xcloom_build: argument `extension_profile` must be an array of strings"),
    };
    let workspace_root = resolve_mcp_path(opt_non_empty_path("workspace_root")?);
    let out = resolve_mcp_path(opt_non_empty_path("out")?)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let engine = opt_string("engine")?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Ok(BuildArgs {
        repo: repo_dir_explicit.unwrap_or_else(|| ".".to_string()),
        git_ref: opt_string("ref")?.unwrap_or_else(|| "HEAD".to_string()),
        scheme: opt_string("scheme")?.unwrap_or_default(),
        platform: opt_string("platform")?.unwrap_or_default(),
        xcode: opt_string("xcode")?.unwrap_or_default(),
        team_id: opt_string("team_id")?.unwrap_or_default(),
        local: opt_bool("local")?.unwrap_or(false),
        dirty: opt_bool("dirty")?.unwrap_or(false),
        require_clean: opt_bool("require_clean")?.unwrap_or(false),
        wait: opt_bool("wait")?.unwrap_or(false),
        changelog: opt_string("changelog")?.unwrap_or_default(),
        groups,
        uses_non_exempt_encryption: opt_bool("uses_non_exempt_encryption")?,
        submit_beta_review: opt_bool("submit_beta_review")?.unwrap_or(false),
        dry_run: opt_bool("dry_run")?.unwrap_or(false),
        allow_asc_writes: opt_bool("allow_asc_writes")?.unwrap_or(false),
        configuration: opt_string("configuration")?.unwrap_or_default(),
        workspace_root,
        explain_cache: opt_bool("explain_cache")?.unwrap_or(false),
        no_warm_slots: opt_bool("no_warm_slots")?.unwrap_or(false),
        engine,
        p12,
        p12_password_env,
        p12_password_env_explicit,
        p12_password,
        profile,
        cert,
        key,
        chain,
        extension_profile,
        adhoc_inspect: opt_bool("adhoc_inspect")?.unwrap_or(false),
        hot_ready: opt_bool("hot_ready")?.unwrap_or(false),
        untrusted_pr: opt_bool("untrusted_pr")?.unwrap_or(false),
        cloned_source_packages_dir,
        out,
        fallback_config,
        locked_packages: opt_bool("locked_packages")?.unwrap_or(false),
        remote_cas: opt_string("remote_cas")?.filter(|s| !s.trim().is_empty()),
        remote_cas_read_only: opt_bool("remote_cas_read_only")?.unwrap_or(false),
        remote_cas_required: opt_bool("remote_cas_required")?.unwrap_or(false),
        archive_out,
        products_dir,
        overwrite: opt_bool("overwrite")?.unwrap_or(false),
        build_number: opt_string("build_number")?.unwrap_or_default(),
        xcode_archive: opt_bool("xcode_archive")?.unwrap_or(false),
        xcode_export: opt_bool("xcode_export")?.unwrap_or(false),
        no_upload_symbols: opt_bool("no_upload_symbols")?.unwrap_or(false),
        auto_bump_closed_train: opt_bool("auto_bump_closed_train")?.unwrap_or(false),
        fresh_vm: opt_bool("fresh_vm")?.unwrap_or(false),
        json: true,
        ..Default::default()
    })
}

#[cfg(feature = "linux-cross")]
pub(crate) fn linux_build_options_from_mcp(args_obj: &Value) -> Result<LinuxIosBuildOptions> {
    let opt_str = |key: &str| {
        args_obj[key]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    };
    let opt_path = |key: &str| opt_str(key).map(PathBuf::from);
    let repo_p = opt_path("repo_dir").unwrap_or_else(|| PathBuf::from("."));
    let out_p = opt_path("output_ipa").unwrap_or_else(|| PathBuf::from("./App.ipa"));
    let p12 = opt_path("p12");
    let cert = opt_path("cert");
    let key = opt_path("key");
    let chain = opt_path("chain");
    let p12_password_env =
        opt_str("p12_password_env").unwrap_or_else(|| "XCLOOM_P12_PASSWORD".to_string());
    let material = crate::sign_asc_cli::signing_material_from_inputs(
        p12.as_deref(),
        cert.as_deref(),
        key.as_deref(),
        &p12_password_env,
        chain.as_deref(),
    )?;
    let mut lopts = LinuxIosBuildOptions::new(&repo_p, &out_p);
    lopts.iphoneos_sdk_path = opt_path("sdk_path");
    lopts.swift_sdk_id = opt_str("swift_sdk");
    lopts.scheme_or_target = opt_str("scheme");
    if let Some(cfg) = opt_str("configuration") {
        lopts.configuration = cfg;
    }
    lopts.ios_deployment_target = opt_str("deployment_target");
    lopts.bundle_id_override = opt_str("bundle_id");
    lopts.marketing_version_override = opt_str("short_version");
    lopts.build_number_override = opt_str("build_number");
    lopts.work_dir = opt_path("work_dir");
    lopts.object_cache_dir = opt_path("object_cache_dir");
    lopts.profile_path = opt_path("profile");
    lopts.entitlements_path = opt_path("entitlements");
    lopts.team_id = args_obj["team_id"].as_str().unwrap_or("").to_string();
    lopts.signing_material = material;
    lopts.allow_untrusted_plugins = !args_obj["untrusted"].as_bool().unwrap_or(false);
    lopts.sandbox_mode = args_obj["sandbox"].as_str().unwrap_or("auto").parse()?;
    let allow: Vec<String> = args_obj["allow_unsupported"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    lopts.allow_unsupported = xcloom_linux::parse_allow_unsupported(&allow)?;
    Ok(lopts)
}

pub(crate) fn sim_flow_options_from_mcp(
    args_obj: &Value,
    steps: &[SimFlowStep],
    display: Option<SimDisplayTarget>,
) -> SimFlowOptions {
    if let Some(rec_path) = args_obj["record"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let fps = args_obj["fps"]
            .as_u64()
            .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
            .unwrap_or(60);
        let status_bar = args_obj["status_bar"].as_bool().unwrap_or(true);
        let mut rec_opts = SimVideoRecordOptions::new(PathBuf::from(rec_path));
        rec_opts.fps = fps;
        rec_opts.display = display;
        rec_opts.status_bar = status_bar;
        SimFlowOptions {
            record: Some(rec_opts),
            display,
            use_daemon: true,
        }
    } else {
        let has_drag = steps.iter().any(|s| matches!(s, SimFlowStep::Drag { .. }));
        SimFlowOptions {
            record: None,
            display,
            use_daemon: has_drag,
        }
    }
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
}

async fn dispatch_mcp_tool_call_with_cancel(
    name: &str,
    mut args_obj: Value,
    cancel_ctx: crate::matrix_cli::ParallelCancelContext,
) -> Result<String> {
    // `full_output` belongs to the result budget (`compact.rs` reads it from its own copy of the
    // arguments); tools that deserialize with `deny_unknown_fields` never see it.
    if let Some(m) = args_obj.as_object_mut() {
        m.remove("full_output");
    }
    if name == "xcloom_build"
        && args_obj["action"]
            .as_str()
            .is_some_and(|a| a.trim().eq_ignore_ascii_case("bisect"))
    {
        let mut opts: crate::bisect_cli::BisectOptions = serde_json::from_value(args_obj.clone())?;
        opts.json = true;
        let b_before = args_obj["build_before_cmd"].as_bool().unwrap_or(false);
        let rep = crate::bisect_cli::execute_bisect(&opts, b_before).await?;
        return Ok(serde_json::to_string_pretty(&rep)?);
    }
    if name == "xcloom_build" || name == "xcloom_testflight" {
        let mode = if name == "xcloom_testflight" {
            "testflight"
        } else {
            "build"
        };
        let mut bargs = build_args_from_mcp(&args_obj)?;
        // `xcloom_testflight` has no `dirty` property (the schema check rejects it with -32602);
        // an agent ships only committed sources even if that check is bypassed.
        if name == "xcloom_testflight" {
            bargs.dirty = false;
            bargs.hot_ready = false;
        }
        let mut r = run_build_flow(&bargs, mode).await?;
        if bargs.explain_cache
            && let Some(cache_rep) = r.get("cache_report").filter(|v| !v.is_null()).cloned()
        {
            let summary = xcloom_worker::cache_explain::format_human(&cache_rep);
            if let Some(obj) = r.as_object_mut() {
                obj.insert("explain_cache_summary".to_string(), json!(summary));
            }
        }
        Ok(serde_json::to_string_pretty(&r)?)
    } else if name == "xcloom_status" {
        let bid = args_obj["build_id"].as_str().unwrap_or("").trim();
        let cancel = args_obj["cancel"].as_bool().unwrap_or(false);
        let retry = args_obj["retry"].as_bool().unwrap_or(false);
        let reason = args_obj["reason"].as_str().unwrap_or("");
        let context = args_obj["context"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let slot = args_obj["slot"].as_str().unwrap_or("").trim();
        if cancel && retry {
            bail!("xcloom_status: `cancel` and `retry` cannot both be true");
        }
        if (cancel || retry) && bid.is_empty() {
            bail!("xcloom_status: `cancel` and `retry` require `build_id`");
        }
        if !bid.is_empty() {
            crate::cluster_cli::validate_remote_path_id("build_id", bid)?;
            crate::cluster_cli::validate_build_id(bid)?;
        }
        let ccfg = ClientConfig::load();
        let (url, tok, ssh) =
            ccfg.resolve_auth_with_context(context, "", "", "", slot, "", false)?;
        let (active, _tun) = with_optional_tunnel(&url, &ssh)?;
        let http = xcloom_core::http_client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()?;
        if cancel {
            let v =
                crate::build_flow::cancel_remote_build(&http, &active, &tok, bid, reason).await?;
            return Ok(serde_json::to_string_pretty(&v)?);
        }
        let (ep, resp) = if retry {
            let ep = format!("{active}/v1/builds/{bid}/retry");
            let resp = http.post(&ep).bearer_auth(&tok).send().await?;
            (ep, resp)
        } else {
            let ep = if bid.is_empty() {
                format!("{active}/health")
            } else {
                format!("{active}/v1/builds/{bid}")
            };
            let resp = http.get(&ep).bearer_auth(&tok).send().await?;
            (ep, resp)
        };
        let st = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            let detail = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v.get("detail").cloned().or_else(|| v.get("error").cloned()))
                .map(|d| {
                    d.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| d.to_string())
                })
                .unwrap_or_else(|| text.trim().to_string());
            bail!("xcloom_status failed (HTTP {st}): {detail}");
        }
        let mut v: Value = serde_json::from_str(&text)
            .map_err(|e| anyhow::anyhow!("xcloom_status: invalid JSON from {ep}: {e}"))?;
        if !retry && !bid.is_empty() {
            crate::cluster_cli::normalize_status_build_json(&mut v);
        }
        Ok(serde_json::to_string_pretty(&v)?)
    } else if name == "xcloom_provision" {
        let bundle_ids: Vec<String> = args_obj["bundle_ids"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let dev_for = args_obj["dev_for"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let scheme = args_obj["scheme"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let bundle_id_suffix = args_obj["bundle_id_suffix"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let profile_type = args_obj["profile_type"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let devices: Vec<String> = args_obj["devices"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let mut ent_specs = Vec::new();
        if let Some(ent_map) = args_obj["entitlements"].as_object() {
            for (k, v) in ent_map {
                if let Some(ps) = v.as_str().filter(|s| !s.is_empty()) {
                    ent_specs.push(format!("{k}={ps}"));
                }
            }
        } else if let Some(ps) = args_obj["entitlements"].as_str().filter(|s| !s.is_empty()) {
            ent_specs.push(ps.to_string());
        }
        let keys = args_obj["key"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| vec![PathBuf::from(s)])
            .unwrap_or_default();
        let p12s = args_obj["p12"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| vec![PathBuf::from(s)])
            .unwrap_or_default();
        let resolved = crate::sign_asc_cli::resolve_provision_inputs(
            crate::sign_asc_cli::ProvisionInputParams {
                bundle_ids,
                dev_for,
                scheme,
                bundle_id_suffix,
                profile_type,
                cert_type: args_obj["cert_type"].as_str().map(String::from),
                team_id: args_obj["team_id"].as_str().map(String::from),
                devices,
                entitlements: ent_specs,
                revoke_expired: args_obj["revoke_expired"].as_bool().unwrap_or(false),
                revoke_certificates: args_obj["revoke_certificate_ids"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
                keys,
                p12s,
                p12_password: args_obj["p12_password"].as_str().map(String::from),
                p12_password_env: args_obj["p12_password_env"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("XCLOOM_P12_PASSWORD")
                    .to_string(),
                cache_dir: args_obj["cache_dir"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from),
                force_refresh: args_obj["force_refresh"].as_bool().unwrap_or(false),
                has_asc_api_credentials: true,
                is_mcp: true,
            },
        )?;
        let creds = AscCredentials::discover_local().ok_or_else(|| {
            crate::sign_asc_cli::missing_asc_credentials_error(resolved.dev_discovery.as_ref())
        })?;
        let client = AscUploadClient::new(creds, None, 4)?;
        if args_obj["dry_run"].as_bool().unwrap_or(false) {
            let mut plan = client.plan_signing_assets(&resolved.prov_opts).await?;
            if let Some(ref disc) = resolved.dev_discovery {
                plan.warnings.extend(disc.warnings.iter().cloned());
            }
            plan.dev_discovery = resolved.dev_discovery;
            plan.manual_checklist = resolved.manual_checklist;
            return Ok(serde_json::to_string_pretty(&plan)?);
        }
        let mut assets = client
            .ensure_signing_assets_with_options(&resolved.prov_opts)
            .await?;
        if let Some(ref disc) = resolved.dev_discovery {
            assets.warnings.extend(disc.warnings.iter().cloned());
        }
        assets.dev_discovery = resolved.dev_discovery;
        assets.manual_checklist = resolved.manual_checklist;
        Ok(serde_json::to_string_pretty(&assets)?)
    } else if name == "xcloom_linux_build" {
        #[cfg(feature = "linux-cross")]
        {
            let lopts = linux_build_options_from_mcp(&args_obj)?;
            let res = build_ios_project_headless(&lopts)?;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        #[cfg(not(feature = "linux-cross"))]
        {
            bail!("MCP tool `xcloom_linux_build` is unavailable (built without the `linux-cross` feature)")
        }
    } else if name == "xcloom_xray" {
        crate::tools_cli::run_mcp_xray(&args_obj)
    } else if name == "xcloom_car" {
        let act = args_obj["action"].as_str().unwrap_or("inspect");
        match act {
            "compile" => {
                let catalogs: Vec<PathBuf> = args_obj["xcassets"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(PathBuf::from))
                            .collect()
                    })
                    .unwrap_or_default();
                if catalogs.is_empty() {
                    bail!("xcloom_car compile requires non-empty `xcassets` array");
                }
                let out_dir = PathBuf::from(args_obj["out_dir"].as_str().unwrap_or("."));
                let res = compile_xcassets_multi_with_policy(
                    &catalogs,
                    &out_dir,
                    &CompileXcassetsOptions {
                        platform: args_obj["platform"].as_str().unwrap_or("ios").to_string(),
                        minimum_deployment_target: args_obj["min_deployment_target"]
                            .as_str()
                            .unwrap_or("17.0")
                            .to_string(),
                        app_icon_name: args_obj["app_icon"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(String::from),
                    },
                    args_obj["allow_unsupported"].as_bool().unwrap_or(false),
                )?;
                Ok(serde_json::to_string_pretty(&car_compile_json(&res))?)
            }
            "inspect" => {
                let cp = args_obj["car_path"].as_str().unwrap_or("");
                let rep = inspect_car(Path::new(cp))?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            other => bail!("unknown xcloom_car action: {other}"),
        }
    } else if name == "xcloom_order_profile" {
        let verify = args_obj["verify"].as_bool().unwrap_or(false);
        let binary_opt = args_obj["binary"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let app_opt = args_obj["app"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let ordered_app_opt = args_obj["ordered_app"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let linkmap_opt = args_obj["linkmap"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let order_file_opt = args_obj["order_file"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let out_opt = args_obj["out"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let out_md_opt = args_obj["out_md"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let trace_opt = args_obj["trace_offsets"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let emit_probe_opt = args_obj["emit_probe"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let print_flags = args_obj["print_flags"].as_bool().unwrap_or(false);
        let sample_opt = args_obj["sample"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(String::from);
        let sample_file_opt = args_obj["sample_file"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        if verify {
            let req = crate::tools_cli::OrderVerifyCliRequest {
                app: app_opt.or(binary_opt),
                ordered_app: ordered_app_opt,
                order_file: order_file_opt.or(out_opt),
                linkmap: linkmap_opt,
                rounds: args_obj["rounds"].as_u64().unwrap_or(4).max(1) as usize,
                udid: args_obj["udid"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .map(String::from),
                out_md: out_md_opt,
            };
            let (v, _) = crate::tools_cli::execute_order_verify_value(&req)?;
            return Ok(serde_json::to_string_pretty(&v)?);
        }

        let has_profile_op = emit_probe_opt.is_some()
            || print_flags
            || trace_opt.is_some()
            || sample_opt.is_some()
            || sample_file_opt.is_some();
        if !has_profile_op && let Some(ref lm_path) = linkmap_opt {
            let (v, _) = crate::tools_cli::execute_linkmap_leaderboard_value(
                lm_path,
                order_file_opt.as_deref(),
                app_opt.as_deref().or(binary_opt.as_deref()),
                out_md_opt.as_deref(),
            )?;
            return Ok(serde_json::to_string_pretty(&v)?);
        }

        let mut v = execute_order_profile_value(
            binary_opt.clone().or(app_opt.clone()),
            trace_opt,
            emit_probe_opt,
            print_flags,
            sample_opt,
            sample_file_opt,
            args_obj["duration_secs"].as_f64().unwrap_or(2.0),
            out_opt.clone(),
        )?;
        if let Some(ref lm_path) = linkmap_opt {
            let (lm_val, _) = crate::tools_cli::execute_linkmap_leaderboard_value(
                lm_path,
                order_file_opt.as_deref().or(out_opt.as_deref()),
                binary_opt.as_deref().or(app_opt.as_deref()),
                out_md_opt.as_deref(),
            )?;
            if let Some(obj) = v.as_object_mut() {
                obj.insert(
                    "linkmap_analysis".to_string(),
                    lm_val["linkmap_analysis"].clone(),
                );
                obj.insert(
                    "package_leaderboard".to_string(),
                    lm_val["package_leaderboard"].clone(),
                );
            }
        }
        Ok(serde_json::to_string_pretty(&v)?)
    } else if name == "xcloom_symbolicate" {
        let dsym_opt = args_obj["dsym"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        if let Some(cf) = args_obj["crash_file"].as_str().filter(|s| !s.is_empty()) {
            let search_roots: Vec<PathBuf> = args_obj["search_roots"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                        .map(PathBuf::from)
                        .collect()
                })
                .unwrap_or_default();
            let sym = crate::tools_cli::symbolicate_crash_with_auto_dsym(
                Path::new(cf),
                dsym_opt.as_deref(),
                &search_roots,
            )?;
            let failure = sym.explicit_dsym_failure(dsym_opt.as_deref());
            let doc = crate::output::json_status_document(
                serde_json::to_value(&sym)?,
                failure
                    .as_deref()
                    .map(|m| (crate::tools_cli::DSYM_MISMATCH_CODE, m)),
            );
            Ok(serde_json::to_string_pretty(&doc)?)
        } else {
            let dsym_p = dsym_opt.ok_or_else(|| {
                anyhow::anyhow!(
                    "xcloom_symbolicate requires `dsym` when symbolicating raw `address`/`addresses` (omit `dsym` only with `crash_file` for UUID auto-discovery)"
                )
            })?;
            let addrs: Vec<String> = args_obj["address"]
                .as_str()
                .into_iter()
                .chain(
                    args_obj["addresses"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str),
                )
                .map(String::from)
                .collect();
            if addrs.is_empty() {
                bail!("xcloom_symbolicate needs `crash_file`, `address` or `addresses`");
            }
            let res = crate::tools_cli::symbolicate_addresses(
                &dsym_p,
                &addrs,
                args_obj["load_address"].as_str().unwrap_or("0x100000000"),
                None,
            )?;
            Ok(serde_json::to_string_pretty(&res.document)?)
        }
    } else if name == "xcloom_sign" {
        let action = args_obj["action"].as_str().unwrap_or("sign");
        match action {
            "list-keychain" => {
                let opts: crate::args::SignListKeychainOptions =
                    serde_json::from_value(args_obj.clone())?;
                let rep = crate::sign_asc_cli::execute_sign_list_keychain(&opts)?;
                return Ok(serde_json::to_string_pretty(&rep)?);
            }
            "import-keychain" => {
                let opts: crate::args::SignImportKeychainOptions =
                    serde_json::from_value(args_obj.clone())?;
                let rep = crate::sign_asc_cli::execute_sign_import_keychain(&opts, false)?;
                return Ok(serde_json::to_string_pretty(&rep)?);
            }
            "sign" | "verify" => {}
            other => bail!("unknown xcloom_sign action: {other}"),
        }
        let target_raw = args_obj["target"].as_str().unwrap_or("").trim();
        if target_raw.is_empty() {
            bail!("xcloom_sign requires `target` for action '{action}'");
        }
        let target = PathBuf::from(target_raw);
        if action == "verify" || args_obj["verify_only"].as_bool().unwrap_or(false) {
            let vr = verify_signature_pure(&target)?;
            Ok(serde_json::to_string_pretty(&vr)?)
        } else {
            let path_arg = |k: &str| {
                args_obj[k]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(Path::new)
            };
            let p12_password_env = match args_obj.get("p12_password_env") {
                None | Some(Value::Null) => "XCLOOM_P12_PASSWORD",
                Some(Value::String(s)) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        "XCLOOM_P12_PASSWORD"
                    } else {
                        trimmed
                    }
                }
                Some(_) => bail!("xcloom_sign: argument `p12_password_env` must be a string"),
            };
            let mat = crate::sign_asc_cli::signing_material_from_inputs(
                path_arg("p12"),
                path_arg("cert"),
                path_arg("key"),
                p12_password_env,
                path_arg("chain"),
            )?;
            let mut ent_map = BTreeMap::new();
            if let Some(ep) = args_obj["entitlements"].as_str().filter(|s| !s.is_empty()) {
                ent_map.insert(target.clone(), load_entitlements_plist_file(Path::new(ep))?);
            }
            let team = mat.resolve_team_id(args_obj["team_id"].as_str().unwrap_or(""))?;
            let hardened = args_obj["hardened_runtime"].as_bool().unwrap_or(false);
            let n = xcloom_sign::sign_app_tree_preserving_entitlements(
                &target,
                &team,
                &ent_map,
                &mat,
                &SignSettings {
                    hardened_runtime: hardened,
                    runtime_version_packed: None,
                },
            )?
            .signed_items;
            let vr = verify_signature_pure(&target)?;
            Ok(serde_json::to_string_pretty(&json!({
                "signed_items": n,
                "verified": vr,
            }))?)
        }
    } else if name == "xcloom_sim_screenshot" {
        run_mcp_sim_screenshot(&args_obj)
    } else if name == "xcloom_sim" {
        let act = args_obj["action"].as_str().unwrap_or("list");
        let udid = args_obj["udid"].as_str().unwrap_or("booted");
        let display = SimDisplayTarget::from_json(args_obj.get("display"))?;
        let want_tel = args_obj["telemetry"].as_bool().unwrap_or(false);
        let want_tree = args_obj["return_tree"].as_bool().unwrap_or(false);
        let act_opts = SimActOptions {
            bundle_id: args_obj["bundle_id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(String::from),
            return_tree: want_tree,
            collect_telemetry: want_tel,
            settle_timeout_ms: 1500,
            dsym_path: args_obj["dsym"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            wait_change_ms: if act == "tap" {
                args_obj["wait_change_ms"].as_u64()
            } else {
                None
            },
            first: args_obj["first"].as_bool().unwrap_or(false),
        };
        let parse_string_list_arg = |field: &str| -> Result<Vec<String>> {
            match args_obj.get(field) {
                None | Some(Value::Null) => Ok(Vec::new()),
                Some(Value::String(s)) => Ok(vec![s.clone()]),
                Some(Value::Array(arr)) => {
                    let mut out = Vec::with_capacity(arr.len());
                    for item in arr {
                        let s = item.as_str().ok_or_else(|| {
                            anyhow::anyhow!("argument `{field}` entries must be strings")
                        })?;
                        out.push(s.to_string());
                    }
                    Ok(out)
                }
                Some(_) => bail!("argument `{field}` must be an array of strings"),
            }
        };
        let resolve_mcp_slim_plan =
            |stock: bool| -> Result<(Option<AppSlimPlan>, xcloom_sim::SlimPlanSource)> {
                let flags = crate::args::SimSlimFlags {
                    for_path: args_obj
                        .get("for_path")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from),
                    profile: args_obj
                        .get("profile_path")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from),
                    keep_category: parse_string_list_arg("keep_categories")?,
                    disable_category: parse_string_list_arg("disable_categories")?,
                    keep: parse_string_list_arg("keep_daemons")?,
                };
                let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                crate::sim_launch_cli::resolve_boot_slim_plan(&flags, stock, &cwd)
            };
        match act {
            "status" => Ok(serde_json::to_string_pretty(
                &crate::sim_status_cli::collect_sim_status_report()?,
            )?),
            "profiles" => {
                let cat = args_obj
                    .get("category")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let catalog = build_slim_profiles_catalog(cat)?;
                Ok(serde_json::to_string_pretty(&catalog)?)
            }
            "explain" => {
                let for_path = args_obj
                    .get("for_path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "xcloom_sim(explain) requires `for_path` (.app bundle or project directory)"
                        )
                    })?;
                let profile_path = args_obj
                    .get("profile_path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from);
                let keep_cats = parse_string_list_arg("keep_categories")?;
                let disable_cats = parse_string_list_arg("disable_categories")?;
                let keep_daemons = parse_string_list_arg("keep_daemons")?;
                let policy = SlimPolicy::from_profile_and_overrides(
                    profile_path.as_deref(),
                    &keep_cats,
                    &disable_cats,
                    &keep_daemons,
                )?;
                let plan = analyze_app_slim_requirements(Path::new(for_path), &policy)?;
                Ok(serde_json::to_string_pretty(&plan)?)
            }
            "list" => {
                let rep = list_sim_devices_filtered(&SimListFilter {
                    booted_only: args_obj["booted"].as_bool().unwrap_or(false),
                    shutdown_only: args_obj["shutdown"].as_bool().unwrap_or(false),
                    runtime: args_obj["runtime"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    device_type: args_obj["device_type"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                })?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "boot" => {
                let stock = args_obj["stock"].as_bool().unwrap_or(false);
                let (plan, slim_source) = resolve_mcp_slim_plan(stock)?;
                let rep = boot_simulator_report_with_plan(udid, !stock, true, plan)?;
                let doc = crate::sim_launch_cli::with_slim_source(
                    serde_json::to_value(&rep)?,
                    &slim_source,
                )?;
                Ok(serde_json::to_string_pretty(&doc)?)
            }
            "shutdown" => {
                let caller = xcloom_sim::lease::Caller::resolve(args_obj["lease_token"].as_str())?;
                let u = shutdown_simulator_as(udid, &caller)?;
                Ok(serde_json::to_string_pretty(&json!({"shutdown": u}))?)
            }
            "lease" => {
                let dt = args_obj["device_type"].as_str().unwrap_or("iPhone");
                let stock = args_obj["stock"].as_bool().unwrap_or(false);
                let ttl_only = args_obj["ttl_only"].as_bool().unwrap_or(false);
                let owner_pid = match args_obj.get("owner_pid") {
                    None | Some(Value::Null) => None,
                    Some(v) => {
                        let pid = v
                            .as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .filter(|&n| n > 0)
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "xcloom_sim(lease): `owner_pid` must be a positive integer"
                                )
                            })?;
                        Some(pid)
                    }
                };
                if ttl_only && owner_pid.is_some() {
                    bail!("xcloom_sim(lease): `ttl_only` cannot be combined with `owner_pid`");
                }
                let ttl_secs = match args_obj.get("ttl_secs") {
                    None | Some(Value::Null) => 900u64,
                    Some(v) => v.as_u64().filter(|&n| n > 0).ok_or_else(|| {
                        anyhow::anyhow!("xcloom_sim(lease): `ttl_secs` must be a positive integer")
                    })?,
                };
                let owner = if ttl_only {
                    None
                } else {
                    Some(owner_pid.unwrap_or_else(std::process::id))
                };
                let (plan, slim_source) = resolve_mcp_slim_plan(stock)?;
                let mut req = LeaseRequest::new(dt, owner, ttl_secs);
                req.runtime_filter = args_obj["runtime"].as_str().map(String::from);
                req.min_os = args_obj["min_os"].as_str().map(String::from);
                req.adopt_booted = args_obj["adopt"].as_bool().unwrap_or(false);
                req.slim = !stock;
                req.slim_plan = plan;
                req.wait_secs = args_obj["wait_secs"].as_u64().unwrap_or(60);
                req.token = xcloom_sim::lease::Caller::resolve(args_obj["lease_token"].as_str())?
                    .token()
                    .cloned();
                let handover = xcloom_sim::lease::lease_simulator_for_handover(&req)?;
                let doc = crate::sim_launch_cli::with_slim_source(
                    serde_json::to_value(&handover)?,
                    &slim_source,
                )?;
                Ok(serde_json::to_string_pretty(&doc)?)
            }
            "lease_list" => {
                let views = xcloom_sim::list_lease_views()?;
                Ok(serde_json::to_string_pretty(&views)?)
            }
            "lease_renew" => {
                let target_udid = args_obj["udid"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("xcloom_sim(lease_renew) requires `udid`"))?;
                let owner_pid = match args_obj.get("owner_pid") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(
                        v.as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .filter(|&n| n > 0)
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "xcloom_sim(lease_renew): `owner_pid` must be a positive integer"
                                )
                            })?,
                    ),
                };
                let ttl_secs = match args_obj.get("ttl_secs") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(v.as_u64().filter(|&n| n > 0).ok_or_else(|| {
                        anyhow::anyhow!(
                            "xcloom_sim(lease_renew): `ttl_secs` must be a positive integer"
                        )
                    })?),
                };
                let caller =
                    match xcloom_sim::lease::Caller::resolve(args_obj["lease_token"].as_str())? {
                        xcloom_sim::lease::Caller::Pid(pid) => {
                            xcloom_sim::lease::Caller::Pid(owner_pid.unwrap_or(pid))
                        }
                        token => token,
                    };
                let renewed = xcloom_sim::lease::renew_lease(target_udid, ttl_secs, &caller)?;
                Ok(serde_json::to_string_pretty(&renewed)?)
            }
            "lease_release" => {
                let target_udid = args_obj["udid"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("xcloom_sim(lease_release) requires `udid`"))?;
                let owner_pid = match args_obj.get("owner_pid") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(
                        v.as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .filter(|&n| n > 0)
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "xcloom_sim(lease_release): `owner_pid` must be a positive integer"
                                )
                            })?,
                    ),
                };
                let no_shutdown = args_obj["no_shutdown"].as_bool().unwrap_or(false);
                let force = args_obj["force"].as_bool().unwrap_or(false);
                let caller =
                    match xcloom_sim::lease::Caller::resolve(args_obj["lease_token"].as_str())? {
                        xcloom_sim::lease::Caller::Pid(pid) => {
                            xcloom_sim::lease::Caller::Pid(owner_pid.unwrap_or(pid))
                        }
                        token => token,
                    };
                let out = xcloom_sim::release_lease_report_forced(
                    target_udid,
                    !no_shutdown,
                    &caller,
                    force,
                )?;
                Ok(serde_json::to_string_pretty(&out)?)
            }
            "lease_reap" => {
                let reaped = xcloom_sim::reap_expired_leases_once()?;
                Ok(serde_json::to_string_pretty(&reaped)?)
            }
            "install" => {
                sim_install_app(udid, Path::new(args_obj["app_path"].as_str().unwrap_or("")))
            }
            "launch" => {
                let want_inspect = args_obj["inspect"].as_bool().unwrap_or(false);
                // `args` reach the app on every launch path (inspect, telemetry/tree, plain).
                let launch_args: Vec<String> = args_obj["args"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                if want_inspect {
                    let inspect_port = args_obj["inspect_port"]
                        .as_u64()
                        .and_then(|p| u16::try_from(p).ok());
                    let resp = SimDaemonClient::default().call(&DaemonRequest::Launch {
                        udid: udid.to_string(),
                        bundle_id: args_obj["bundle_id"].as_str().unwrap_or("").to_string(),
                        args: launch_args,
                        terminate_existing: true,
                        clear_state: false,
                        inspect: true,
                        inspect_port,
                        settle_ms: 1200,
                    })?;
                    if !resp.ok {
                        return Err(resp.into_error("simulator daemon launch failed"));
                    }
                    Ok(serde_json::to_string_pretty(&resp.launch)?)
                } else if want_tel || want_tree {
                    let out = sim_act_with_telemetry(
                        udid,
                        SimActionKind::Launch {
                            bundle_id: args_obj["bundle_id"].as_str().unwrap_or("").into(),
                            args: launch_args,
                        },
                        &act_opts,
                    )?;
                    Ok(serde_json::to_string_pretty(&out)?)
                } else {
                    sim_launch_app(
                        udid,
                        args_obj["bundle_id"].as_str().unwrap_or(""),
                        &launch_args,
                    )
                }
            }
            "launch_instrumented" => {
                let explicit_udid = args_obj
                    .get("udid")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "xcloom_sim(launch_instrumented) requires explicit `udid` UUID (implicit \"booted\" is refused on shared machines)"
                        )
                    })?
                    .to_string();
                let bundle_id = args_obj["bundle_id"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!("xcloom_sim(launch_instrumented) requires `bundle_id`")
                    })?
                    .to_string();
                let mut dylibs = Vec::new();
                if let Some(single) = args_obj.get("dylib").and_then(|v| v.as_str())
                    && !single.trim().is_empty()
                {
                    dylibs.push(PathBuf::from(single));
                }
                if let Some(arr) = args_obj.get("dylibs") {
                    let list = arr.as_array().ok_or_else(|| {
                        anyhow::anyhow!("argument `dylibs` must be an array of string paths")
                    })?;
                    for item in list {
                        let p =
                            item.as_str()
                                .filter(|s| !s.trim().is_empty())
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "every entry in `dylibs` must be a non-empty string"
                                    )
                                })?;
                        dylibs.push(PathBuf::from(p));
                    }
                }
                if dylibs.is_empty() {
                    bail!("xcloom_sim(launch_instrumented) requires `dylib` or non-empty `dylibs`");
                }
                let mut env_pairs = Vec::new();
                if let Some(env_val) = args_obj.get("env")
                    && !env_val.is_null()
                {
                    let map = env_val.as_object().ok_or_else(|| {
                        anyhow::anyhow!(
                            "argument `env` must be an object mapping KEY to string value"
                        )
                    })?;
                    for (k, v) in map {
                        let vs = v.as_str().ok_or_else(|| {
                            anyhow::anyhow!("env value for '{k}' must be a string")
                        })?;
                        env_pairs.push((k.clone(), vs.to_string()));
                    }
                }
                let hydrate_dir = match args_obj.get("hydrate_dir") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(PathBuf::from(
                        v.as_str().filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                            anyhow::anyhow!("argument `hydrate_dir` must be a non-empty string")
                        })?,
                    )),
                };
                let timeout_secs = match args_obj.get("timeout_secs") {
                    None | Some(Value::Null) => 30u64,
                    Some(v) => v.as_u64().ok_or_else(|| {
                        anyhow::anyhow!("argument `timeout_secs` must be a positive integer")
                    })?,
                };
                let terminate_existing = args_obj["terminate_existing"].as_bool().unwrap_or(false);
                let mut launch_args = Vec::new();
                if let Some(arr_val) = args_obj.get("args")
                    && !arr_val.is_null()
                {
                    let list = arr_val.as_array().ok_or_else(|| {
                        anyhow::anyhow!("argument `args` must be an array of strings")
                    })?;
                    for item in list {
                        let s = item.as_str().ok_or_else(|| {
                            anyhow::anyhow!("every entry in `args` must be a string")
                        })?;
                        launch_args.push(s.to_string());
                    }
                }
                struct CancelOnDrop(Arc<std::sync::atomic::AtomicBool>);
                impl Drop for CancelOnDrop {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
                let report = tokio::task::spawn_blocking(move || {
                    crate::execute_sim_launch_instrumented_cancellable(
                        &explicit_udid,
                        &bundle_id,
                        &dylibs,
                        &env_pairs,
                        hydrate_dir.as_deref(),
                        timeout_secs,
                        terminate_existing,
                        &launch_args,
                        Some(cancel),
                    )
                })
                .await
                .map_err(|e| anyhow::anyhow!("launch_instrumented worker join failed: {e}"))??;
                Ok(serde_json::to_string_pretty(&report)?)
            }
            "open_url" => {
                let url = args_obj["url"].as_str().unwrap_or("");
                let rep = sim_open_url_report(udid, url)?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "location_set" => {
                let wp = if let Some(coords) = args_obj["coords"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    parse_lat_lon(coords)?
                } else {
                    let lat = args_obj["lat"].as_f64().ok_or_else(|| {
                        anyhow::anyhow!(
                            "xcloom_sim(location_set) requires `coords` (\"lat,lon\") or numeric `lat` and `lon`"
                        )
                    })?;
                    let lon = args_obj["lon"].as_f64().ok_or_else(|| {
                        anyhow::anyhow!(
                            "xcloom_sim(location_set) requires `coords` (\"lat,lon\") or numeric `lat` and `lon`"
                        )
                    })?;
                    LocationWaypoint { lat, lon }.validate()?
                };
                let rep = sim_location_set(udid, wp)?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "location_route" => {
                let route_path = args_obj["route_path"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "xcloom_sim(location_route) requires `route_path` (.gpx or .json)"
                        )
                    })?;
                let speed_mps = args_obj["speed_mps"].as_f64();
                let interval_ms = args_obj["interval_ms"].as_u64().unwrap_or(500);
                let keep = args_obj["keep"].as_bool().unwrap_or(false);
                let rep =
                    sim_location_route(udid, Path::new(route_path), speed_mps, interval_ms, keep)?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "location_clear" => {
                let rep = sim_location_clear(udid)?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "privacy" => {
                let privacy_action = args_obj["privacy_action"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "xcloom_sim(privacy) requires `privacy_action` (grant, revoke, or reset)"
                        )
                    })?;
                let service = args_obj["service"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "xcloom_sim(privacy) requires `service` (e.g. location, photos, contacts, all)"
                        )
                    })?;
                let bundle_id = args_obj["bundle_id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let rep = sim_privacy(udid, privacy_action, service, bundle_id)?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "locale" => {
                let locale = args_obj["locale"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "xcloom_sim(locale) requires `locale` (e.g. en_US, zh_CN, ja_JP)"
                        )
                    })?;
                let region = args_obj["region"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let rep = sim_set_locale(udid, locale, region)?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "push" => {
                let bundle_id = args_obj["bundle_id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("xcloom_sim(push) requires `bundle_id`"))?;
                let payload = args_obj["payload"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!("xcloom_sim(push) requires `payload` JSON file path")
                    })?;
                let rep = sim_push_apns(udid, bundle_id, Path::new(payload))?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "capture" => {
                let manifest_path = args_obj["manifest"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!("xcloom_sim(capture) requires `manifest` JSON path")
                    })?;
                let parsed = parse_capture_manifest_file(Path::new(manifest_path))?;
                let explicit_udid = args_obj
                    .get("udid")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let opts = SimCaptureOptions {
                    udid: explicit_udid,
                    app: args_obj["app"]
                        .as_str()
                        .or_else(|| args_obj["app_path"].as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from),
                    bundle_id: args_obj["bundle_id"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    device_type: args_obj["device_type"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    runtime: args_obj["runtime"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    min_os: args_obj["min_os"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    stock: args_obj["stock"].as_bool().unwrap_or(false),
                    out_dir: args_obj["out_dir"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from),
                    wait_secs: args_obj["wait_secs"].as_u64().unwrap_or(60),
                    ttl_secs: args_obj["ttl_secs"].as_u64().unwrap_or(900),
                };
                let rep = run_sim_capture(&parsed, &opts)?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "flow" => {
                let steps: Vec<SimFlowStep> = serde_json::from_value(
                    args_obj.get("steps").cloned().unwrap_or_else(|| json!([])),
                )?;
                let opts = sim_flow_options_from_mcp(&args_obj, &steps, display);
                let is_recording = opts.record.is_some();
                let report = run_sim_flow_with_options(udid, &steps, &opts)?;
                if is_recording {
                    Ok(serde_json::to_string_pretty(&report)?)
                } else {
                    Ok(serde_json::to_string_pretty(&report.steps)?)
                }
            }
            "snapshot" => {
                let include_private_views =
                    args_obj["include_private_views"].as_bool().unwrap_or(false);
                let inspect_port = args_obj["inspect_port"]
                    .as_u64()
                    .and_then(|p| u16::try_from(p).ok());
                let resp = SimDaemonClient::default().call(&DaemonRequest::Snapshot {
                    udid: udid.to_string(),
                    display,
                    include_private_views,
                    inspect_bundle_id: args_obj["bundle_id"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    inspect_port,
                })?;
                if !resp.ok {
                    return Err(resp.into_error("simulator daemon snapshot failed"));
                }
                let snap = resp.snapshot.ok_or_else(|| {
                    anyhow::anyhow!("simulator daemon snapshot response missing payload")
                })?;
                Ok(serde_json::to_string_pretty(&snap)?)
            }
            "daemon_status" => {
                let st = SimDaemonClient::default().status();
                Ok(serde_json::to_string_pretty(&st)?)
            }
            "daemon_stop" => {
                let client = SimDaemonClient::default();
                let stopped = client.stop()?;
                Ok(serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "stopped": stopped,
                    "socket_path": client.socket_path().display().to_string(),
                }))?)
            }
            "tree" => {
                let include_private_views =
                    args_obj["include_private_views"].as_bool().unwrap_or(false);
                let (snap, scan) = xcloom_sim::capture_ui_tree_with_occlusion(
                    udid,
                    display,
                    UiTreeFilterOptions {
                        include_private_views,
                    },
                )?;
                Ok(xcloom_sim::occlusion::format_compact_tree_with_occlusion(
                    &snap, &scan,
                ))
            }
            "assert" => {
                let str_list = |key: &str| -> Vec<String> {
                    args_obj[key]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                let req = SimAssertRequest {
                    udid: udid.to_string(),
                    display,
                    app: args_obj["app"]
                        .as_str()
                        .or_else(|| args_obj["bundle_id"].as_str())
                        .map(String::from),
                    process: args_obj["process"].as_str().map(String::from),
                    dsym: args_obj["dsym"].as_str().map(PathBuf::from),
                    last_secs: args_obj["last_secs"].as_u64().unwrap_or(30),
                    spec: SimAssertSpec {
                        exists: str_list("exists"),
                        not_exists: str_list("not_exists"),
                        text_contains: str_list("text_contains"),
                        no_truncation: args_obj["no_truncation"].as_bool().unwrap_or(false),
                        no_crashes: args_obj["no_crashes"].as_bool().unwrap_or(false),
                        no_error_logs: args_obj["no_error_logs"].as_bool().unwrap_or(false),
                        include_private_views: args_obj["include_private_views"]
                            .as_bool()
                            .unwrap_or(false),
                        first: act_opts.first,
                        strict_coverage: args_obj["strict_coverage"].as_bool().unwrap_or(false),
                    },
                };
                let rep = run_sim_assert(&req)?;
                let doc = crate::sim_launch_cli::sim_assert_json_document(&rep)?;
                Ok(serde_json::to_string_pretty(&doc)?)
            }
            "displays" => {
                let u = xcloom_sim::boot::resolve_target_udid(udid, true)?;
                let info = enumerate_sim_displays(&u)?;
                Ok(serde_json::to_string_pretty(&json!({
                    "udid": u,
                    "displays": info,
                }))?)
            }
            "tap" | "type" | "swipe" | "drag" => {
                // The same request and executor as `xcloom sim tap|type|swipe|drag`.
                let mut req: xcloom_sim::act::SimActRequest =
                    serde_json::from_value(args_obj.clone())
                        .map_err(|e| anyhow::anyhow!("xcloom_sim {act}: invalid arguments: {e}"))?;
                if req.udid.trim().is_empty() {
                    req.udid = udid.to_string();
                }
                Ok(serde_json::to_string_pretty(&xcloom_sim::act::execute(
                    &req,
                )?)?)
            }
            "key" => {
                let k = args_obj["key"].as_str().unwrap_or("enter");
                if want_tel || want_tree {
                    let out = sim_act_with_telemetry(
                        udid,
                        SimActionKind::PressKey { key: k.into() },
                        &act_opts,
                    )?;
                    Ok(serde_json::to_string_pretty(&out)?)
                } else {
                    sim_press_key(udid, k)
                }
            }
            "button" => {
                let b = args_obj["button"].as_str().unwrap_or("home");
                if want_tel || want_tree {
                    let out = sim_act_with_telemetry(
                        udid,
                        SimActionKind::PressButton { button: b.into() },
                        &act_opts,
                    )?;
                    Ok(serde_json::to_string_pretty(&out)?)
                } else {
                    sim_press_button(udid, b)
                }
            }
            "logs" => {
                let lines = sim_recent_logs(udid, args_obj["bundle_id"].as_str(), 30)?;
                Ok(lines.join("\n"))
            }
            "crashes" => {
                let dsym_p = args_obj["dsym"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(Path::new);
                let udid_filter = match args_obj["udid"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => Some(xcloom_sim::boot::resolve_target_udid(raw, false)?),
                    None => None,
                };
                let cr = xcloom_sim::sim_recent_crashes_for_udid(
                    args_obj["bundle_id"].as_str(),
                    dsym_p,
                    300,
                    udid_filter.as_deref(),
                )?;
                Ok(serde_json::to_string_pretty(&cr)?)
            }
            "macos_tree" => {
                let tgt = MacOsTarget::parse(args_obj["bundle_id"].as_str().unwrap_or(""))?;
                let snap = macos_capture_ui_tree(&tgt)?;
                Ok(render_compact_ui_tree(&snap))
            }
            "macos_tap" => {
                let tgt = MacOsTarget::parse(args_obj["bundle_id"].as_str().unwrap_or(""))?;
                macos_tap(&tgt, args_obj["target"].as_str().unwrap_or(""))
            }
            "macos_type" => {
                let tgt = MacOsTarget::parse(args_obj["bundle_id"].as_str().unwrap_or(""))?;
                macos_type_text(
                    &tgt,
                    args_obj["target"].as_str(),
                    args_obj["text"].as_str().unwrap_or(""),
                    false,
                )
            }
            "macos_screenshot" => {
                let tgt = MacOsTarget::parse(args_obj["bundle_id"].as_str().unwrap_or(""))?;
                let out_p = PathBuf::from(args_obj["path"].as_str().unwrap_or("macos-window.png"));
                let sz = macos_screenshot_window(&tgt, &out_p)?;
                Ok(serde_json::to_string_pretty(
                    &json!({"path": out_p, "bytes": sz}),
                )?)
            }
            "unfold" => {
                let settle_ms = args_obj["settle_ms"]
                    .as_u64()
                    .unwrap_or(xcloom_sim::DEFAULT_HINGE_SETTLE_MS);
                let rep = xcloom_sim::sim_unfold(udid, settle_ms)?;
                let failure =
                    xcloom_sim::posture::posture_failure(&rep.status, rep.reason.as_deref());
                Ok(serde_json::to_string_pretty(
                    &crate::output::json_status_document(
                        serde_json::to_value(&rep)?,
                        failure.as_ref().map(|(c, m)| (*c, m.as_str())),
                    ),
                )?)
            }
            "fold" => {
                let settle_ms = args_obj["settle_ms"]
                    .as_u64()
                    .unwrap_or(xcloom_sim::DEFAULT_HINGE_SETTLE_MS);
                let rep = xcloom_sim::sim_fold(udid, settle_ms)?;
                let failure =
                    xcloom_sim::posture::posture_failure(&rep.status, rep.reason.as_deref());
                Ok(serde_json::to_string_pretty(
                    &crate::output::json_status_document(
                        serde_json::to_value(&rep)?,
                        failure.as_ref().map(|(c, m)| (*c, m.as_str())),
                    ),
                )?)
            }
            "hinge" => {
                let angle = args_obj["angle"].as_f64().ok_or_else(|| {
                    anyhow::anyhow!("xcloom_sim(hinge) requires numeric `angle` (0..180)")
                })?;
                let settle_ms = args_obj["settle_ms"]
                    .as_u64()
                    .unwrap_or(xcloom_sim::DEFAULT_HINGE_SETTLE_MS);
                let rep = xcloom_sim::sim_set_hinge_angle(udid, angle, settle_ms)?;
                let failure =
                    xcloom_sim::posture::posture_failure(&rep.status, rep.reason.as_deref());
                Ok(serde_json::to_string_pretty(
                    &crate::output::json_status_document(
                        serde_json::to_value(&rep)?,
                        failure.as_ref().map(|(c, m)| (*c, m.as_str())),
                    ),
                )?)
            }
            "ui" => {
                let settings: xcloom_sim::SimUiSettings = serde_json::from_value(args_obj.clone())
                    .map_err(|e| anyhow::anyhow!("xcloom_sim(ui): invalid arguments: {e}"))?;
                let rep = xcloom_sim::sim_set_ui(udid, &settings)?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "calibrate" => {
                let orientations: Vec<String> = args_obj["orientations"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .or_else(|| {
                        args_obj["orientations"]
                            .as_str()
                            .map(|s| vec![s.to_string()])
                    })
                    .unwrap_or_default();
                let req = xcloom_sim::display::probe::CalibrateRequest {
                    udid: udid.to_string(),
                    display,
                    orientations: xcloom_sim::display::probe::parse_orientations(&orientations)?,
                    bundle_id: args_obj["bundle_id"].as_str().map(String::from),
                    dry_run: args_obj["dry_run"].as_bool().unwrap_or(false),
                };
                let rep = xcloom_sim::display::probe::run_calibration(&req)?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "rotate" => {
                let raw = args_obj["orientation"].as_str().ok_or_else(|| {
                    anyhow::anyhow!(
                        "xcloom_sim(rotate) requires `orientation` (portrait, portrait-upside-down, landscape-left, landscape-right, face-up, face-down)"
                    )
                })?;
                let orient = xcloom_sim::SimOrientation::parse(raw)?;
                let rep = xcloom_sim::sim_rotate_orientation(udid, orient)?;
                let failure =
                    xcloom_sim::posture::posture_failure(&rep.status, rep.reason.as_deref());
                Ok(serde_json::to_string_pretty(
                    &crate::output::json_status_document(
                        serde_json::to_value(&rep)?,
                        failure.as_ref().map(|(c, m)| (*c, m.as_str())),
                    ),
                )?)
            }
            "wait_for" => sim_wait_for_selector_on_display(
                udid,
                display,
                args_obj["target"].as_str().unwrap_or(""),
                args_obj["timeout_ms"].as_u64().unwrap_or(5000),
            ),
            "screenshot" => run_mcp_sim_screenshot(&args_obj),
            "diff" => {
                let base_p = Path::new(args_obj["baseline"].as_str().unwrap_or(""));
                let cand_p = Path::new(args_obj["path"].as_str().unwrap_or(""));
                let dout = args_obj["diff_out"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(Path::new);
                let sum = diff_png_files(base_p, cand_p, dout, 4, 0.25)?;
                Ok(serde_json::to_string_pretty(&sum)?)
            }
            "snapshot_save" => {
                let snap_name = args_obj["name"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("xcloom_sim(snapshot_save) requires `name`"))?
                    .to_string();
                let bundle_id = args_obj["bundle_id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!("xcloom_sim(snapshot_save) requires `bundle_id`")
                    })?
                    .to_string();
                let raw_udid = match args_obj.get("udid") {
                    None | Some(Value::Null) => "",
                    Some(Value::String(s)) => s.as_str(),
                    Some(_) => bail!("xcloom_sim(snapshot_save): `udid` must be a string"),
                };
                let explicit_udid =
                    crate::sim_launch_cli::validate_snapshot_explicit_udid(raw_udid, "save")?;
                let store = xcloom_sim::snapshot::SimSnapshotStore::open_default()?;
                let meta = xcloom_sim::snapshot::save_sim_app_snapshot(
                    &store,
                    &explicit_udid,
                    &bundle_id,
                    &xcloom_sim::snapshot::SaveSimSnapshotOptions {
                        name: snap_name,
                        include_keychain: args_obj["keychain"].as_bool().unwrap_or(false),
                        include_tmp: false,
                        overwrite: args_obj["overwrite"].as_bool().unwrap_or(false),
                        note: args_obj["note"]
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from),
                    },
                )?;
                Ok(serde_json::to_string_pretty(&meta)?)
            }
            "snapshot_restore" => {
                let snap_name = args_obj["name"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("xcloom_sim(snapshot_restore) requires `name`"))?
                    .to_string();
                let raw_udid = match args_obj.get("udid") {
                    None | Some(Value::Null) => "",
                    Some(Value::String(s)) => s.as_str(),
                    Some(_) => bail!("xcloom_sim(snapshot_restore): `udid` must be a string"),
                };
                let explicit_udid =
                    crate::sim_launch_cli::validate_snapshot_explicit_udid(raw_udid, "restore")?;
                let store = xcloom_sim::snapshot::SimSnapshotStore::open_default()?;
                let bundle_id = match args_obj["bundle_id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(explicit) => explicit.to_string(),
                    None => xcloom_sim::snapshot::list_app_snapshots(&store, None)?
                        .into_iter()
                        .find(|s| s.name == snap_name)
                        .map(|s| s.bundle_id)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "snapshot '{}' not found (pass `bundle_id` or save it first)",
                                snap_name
                            )
                        })?,
                };
                let rep = xcloom_sim::snapshot::restore_sim_app_snapshot(
                    &store,
                    &explicit_udid,
                    &bundle_id,
                    &xcloom_sim::snapshot::RestoreSimSnapshotOptions {
                        name: snap_name,
                        restore_keychain: args_obj["keychain"].as_bool().unwrap_or(false),
                    },
                )?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "snapshot_list" => {
                let store = xcloom_sim::snapshot::SimSnapshotStore::open_default()?;
                let filter = args_obj["bundle_id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let snaps = xcloom_sim::snapshot::list_app_snapshots(&store, filter)?;
                let report = xcloom_sim::snapshot::SimSnapshotListReport::new(store.root(), snaps);
                Ok(serde_json::to_string_pretty(&report)?)
            }
            "snapshot_delete" => {
                let snap_name = args_obj["name"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!("xcloom_sim(snapshot_delete) requires `name`")
                    })?;
                let store = xcloom_sim::snapshot::SimSnapshotStore::open_default()?;
                let deleted = xcloom_sim::snapshot::delete_app_snapshot(&store, snap_name)?;
                Ok(serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "name": snap_name,
                    "deleted": deleted,
                }))?)
            }
            other => bail!("unknown xcloom_sim action: {other}"),
        }
    } else if name == "xcloom_device" {
        device::run_mcp_device(&args_obj)
    } else if name == "xcloom_test" {
        let test_args = crate::test_extras_cli::test_args_from_mcp(&args_obj)?;
        let rep = Box::pin(crate::devux::execute_test_suite(&test_args)).await?;
        Ok(serde_json::to_string_pretty(&rep.to_json_document()?)?)
    } else if name == "xcloom_hot" {
        Box::pin(crate::hot_reload_cli::run_mcp_hot(&args_obj)).await
    } else if name == "xcloom_canvas" {
        crate::canvas_cli::run_mcp_canvas_async(args_obj).await
    } else if name == "xcloom_preflight" {
        let target_s = args_obj["target"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("xcloom_preflight requires `target`"))?;
        let method = args_obj["method"].as_str().filter(|s| !s.trim().is_empty());
        let rep = crate::devux::preflight_artifact_with_options(
            Path::new(target_s),
            method.unwrap_or("app-store"),
            crate::devux::PreflightOptions {
                simulator_precheck: args_obj["simulator_precheck"].as_bool().unwrap_or(false),
                auto_simulator_precheck: method.is_none(),
            },
        )?;
        Ok(serde_json::to_string_pretty(&rep)?)
    } else if name == "xcloom_toolchain" {
        crate::toolchain_cli::run_mcp_toolchain(&args_obj)
    } else if name == "xcloom_ci" {
        crate::ci_cli::run_mcp_ci(&args_obj)
    } else if name == "xcloom_cas_gc" {
        let l1_dir = args_obj["l1_dir"].as_str().unwrap_or("");
        let max_gb = args_obj["max_gb"].as_f64().unwrap_or(20.0);
        let max_bytes = args_obj["max_bytes"].as_u64();
        let max_age = args_obj["max_age_days"].as_u64().unwrap_or(30);
        let res = crate::cluster_cli::execute_cas_gc(l1_dir, max_gb, max_bytes, max_age)?;
        Ok(serde_json::to_string_pretty(&res.status_document()?)?)
    } else if name == "xcloom_ota" {
        Box::pin(crate::edge_cli::run_mcp_ota(&args_obj)).await
    } else if name == "xcloom_tunnel" {
        Box::pin(crate::edge_cli::run_mcp_tunnel(&args_obj)).await
    } else if name == "xcloom_skill" {
        let cli_subs = cli_subcommands_list();
        let mcp_names = mcp_tool_names_list();
        crate::edge_cli::run_mcp_skill(&args_obj, &cli_subs, &mcp_names)
    } else if name == "xcloom_verify" {
        if args_obj["action"].as_str() == Some("pr") {
            Box::pin(crate::verify_pr::run_mcp_verify_pr(&args_obj)).await
        } else {
            crate::edge_cli::run_mcp_verify(&args_obj)
        }
    } else if name == "xcloom_merge" {
        crate::merge_cli::run_mcp_merge(&args_obj)
    } else if name == "xcloom_feel" {
        crate::feel_cli::run_mcp_feel(&args_obj)
    } else if name == "xcloom_repro" {
        Box::pin(crate::repro_cli::run_mcp_repro_async(&args_obj)).await
    } else if name == "xcloom_branch" {
        Box::pin(crate::branches_cli::run_mcp_branch_async(&args_obj)).await
    } else if name == "xcloom_sandbox" {
        Box::pin(crate::sandbox_cli::run_mcp_sandbox(&args_obj)).await
    } else if name == "xcloom_frameworks" {
        Box::pin(crate::frameworks_cli::run_mcp_frameworks(&args_obj)).await
    } else if name == "xcloom_matrix" {
        Box::pin(crate::matrix_cli::run_mcp_matrix_with_cancel(
            &args_obj, cancel_ctx,
        ))
        .await
    } else if name == "xcloom_disk" {
        crate::disk_cli::run_mcp_disk(&args_obj)
    } else if name == "xcloom_explain" {
        Box::pin(crate::explain_cli::run_mcp_explain_async(&args_obj)).await
    } else if name == "xcloom_diff_ui" {
        Box::pin(crate::diff_ui_cli::run_mcp_diff_ui_with_cancel(
            &args_obj, cancel_ctx,
        ))
        .await
    } else if name == "xcloom_crash" {
        crate::diag_cli::run_mcp_crash(&args_obj)
    } else if name == "xcloom_logs" {
        crate::diag_cli::run_mcp_logs(&args_obj)
    } else if name == "xcloom_trace" {
        crate::diag_cli::run_mcp_trace(&args_obj)
    } else if name == "xcloom_e2e" {
        let act = args_obj["action"].as_str().unwrap_or("run");
        match act {
            "run" => {
                let flow = args_obj["flow"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| anyhow::anyhow!("xcloom_e2e(run) requires `flow` path"))?;
                let flow_path = PathBuf::from(flow);
                let artifacts_dir = args_obj
                    .get("artifacts_dir")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from);
                let opts = E2eRunOptions {
                    udid: args_obj["udid"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .map(String::from),
                    inspect: args_obj["inspect"].as_bool().unwrap_or(false),
                    fail_fast: args_obj["fail_fast"].as_bool().unwrap_or(false),
                    daemon_socket: None,
                    default_timeout_ms: args_obj["timeout_ms"].as_u64().unwrap_or(8000),
                    artifacts_dir,
                };
                let rep = tokio::task::spawn_blocking(move || run_e2e_path(&flow_path, &opts))
                    .await
                    .map_err(|e| anyhow::anyhow!("xcloom_e2e(run) worker panicked: {e}"))??;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            "import_maestro" => {
                let maestro_path = args_obj["maestro_path"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!("xcloom_e2e(import_maestro) requires `maestro_path`")
                    })?;
                let out_dir = args_obj["out"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| anyhow::anyhow!("xcloom_e2e(import_maestro) requires `out`"))?;
                let rep = import_maestro_path(Path::new(maestro_path), Path::new(out_dir))?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            other => bail!("unknown xcloom_e2e action: {other}"),
        }
    } else if name == "xcloom_ux" {
        crate::ux_cli::run_mcp_ux_with_cancel(&args_obj, cancel_ctx).await
    } else {
        bail!("unknown tool: {name}")
    }
}

fn parse_error(e: &serde_json::Error) -> Value {
    rpc_error(Value::Null, -32700, format!("Parse error: {e}"))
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

/// Runtime limits for tool calls, read from the environment.
#[derive(Clone, Copy, Debug)]
struct RuntimeConfig {
    /// `XCLOOM_MCP_TOOL_TIMEOUT_SECS` (seconds, fractions allowed; `0` disables).
    /// Default: 2 hours, enough for an archive plus TestFlight processing.
    tool_timeout: Option<Duration>,
    /// `XCLOOM_MCP_PROGRESS_INTERVAL_MS`: heartbeat period for `notifications/progress`
    /// (default 5000 ms, minimum 10 ms).
    progress_interval: Duration,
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
type InFlight = Arc<Mutex<HashMap<String, watch::Sender<bool>>>>;

fn id_key(id: &Value) -> String {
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

struct CallContext {
    tx: mpsc::UnboundedSender<Value>,
    inflight: InFlight,
    /// Tool runs whose blocking thread has not returned yet (including abandoned ones).
    busy_workers: Arc<AtomicUsize>,
    cfg: RuntimeConfig,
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
    id: Value,
    name: String,
    args: Value,
    progress_token: Option<Value>,
    cancel_rx: watch::Receiver<bool>,
) {
    if name == "xcloom_canvas" && args["action"].as_str() == Some("record_clip") {
        run_canvas_record_clip_tool_call(ctx, id, name, args, progress_token, cancel_rx).await;
        return;
    }
    let key = id_key(&id);
    let progress_label = {
        let mut details = Vec::new();
        if let Some(act) = args["action"].as_str().filter(|s| !s.is_empty()) {
            details.push(format!("action={act}"));
        }
        if let Some(scheme) = args["scheme"].as_str().filter(|s| !s.is_empty()) {
            details.push(format!("scheme={scheme}"));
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
        let tx = ctx.tx.clone();
        let every = ctx.cfg.progress_interval;
        let label = progress_label.clone();
        let ticks = progress_ticks.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(every);
            loop {
                ticker.tick().await;
                let n = ticks.fetch_add(1, Ordering::Relaxed) as u64;
                let _ = tx.send(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {
                        "progressToken": token,
                        "progress": n,
                        "message": format!("{label} running for {:.1}s", call_started.elapsed().as_secs_f64()),
                    }
                }));
            }
        })
    });

    let (done_tx, done_rx) = oneshot::channel::<Result<String>>();
    let handle = tokio::runtime::Handle::current();
    let worker_cancel = cancel_rx.clone();
    let worker_name = name.clone();
    let worker_args = args.clone();
    let cancel_ctx = crate::matrix_cli::ParallelCancelContext::new();
    let worker_cancel_ctx = cancel_ctx.clone();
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

    let timeout = async {
        match ctx.cfg.tool_timeout {
            Some(d) => {
                let _ = tokio::time::timeout(d, std::future::pending::<()>()).await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    let outcome: Option<Result<String>> = tokio::select! {
        r = done_rx => Some(r.unwrap_or_else(|_| Err(anyhow::anyhow!("{name} stopped without a result")))),
        _ = wait_cancelled(cancel_rx) => None,
        _ = timeout => {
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
    let still_ours = ctx
        .inflight
        .lock()
        .map(|mut m| m.remove(&key))
        .ok()
        .flatten();
    let Some(cancel_tx) = still_ours else {
        return;
    };
    let _ = cancel_tx.send(true);
    if let Some(res) = outcome {
        if let Some(token) = progress_token {
            let n = progress_ticks.fetch_add(1, Ordering::Relaxed) as u64;
            let _ = ctx.tx.send(json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": token,
                    "progress": n,
                    "message": format!("{progress_label} completed in {:.1}s", call_started.elapsed().as_secs_f64()),
                }
            }));
        }
        let err_code = match &res {
            Err(e) => Some(crate::output::error_code(e).to_string()),
            Ok(_) => None,
        };
        let result_val = finish_tool_result(&name, &args, res);
        let is_error = result_val["isError"].as_bool().unwrap_or(false);
        let final_err_code = if is_error {
            err_code.or_else(|| Some(TOOL_FAILED_CODE.to_string()))
        } else {
            None
        };
        crate::telemetry::spawn_mcp_tool_telemetry(
            &name,
            call_started.elapsed(),
            is_error,
            final_err_code.as_deref(),
        );
        let _ = ctx.tx.send(rpc_result(id, result_val));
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
    id: Value,
    name: String,
    args: Value,
    progress_token: Option<Value>,
    cancel_rx: watch::Receiver<bool>,
) {
    run_canvas_record_clip_tool_call_with_runner(
        ctx,
        id,
        name,
        args,
        progress_token,
        cancel_rx,
        Duration::from_secs(10),
        |worker_args, cancel| crate::canvas_cli::run_mcp_canvas_with_cancel(&worker_args, &cancel),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_canvas_record_clip_tool_call_with_runner<F>(
    ctx: Arc<CallContext>,
    id: Value,
    name: String,
    args: Value,
    progress_token: Option<Value>,
    cancel_rx: watch::Receiver<bool>,
    teardown_grace: Duration,
    runner: F,
) where
    F: FnOnce(Value, xcloom_canvas::MotionRecordCancel) -> Result<String> + Send + 'static,
{
    let key = id_key(&id);
    let heartbeat = progress_token.clone().map(|token| {
        let tx = ctx.tx.clone();
        let every = ctx.cfg.progress_interval;
        let tool = name.clone();
        tokio::spawn(async move {
            let started = tokio::time::Instant::now();
            let mut ticker = tokio::time::interval(every);
            let mut n: u64 = 0;
            loop {
                ticker.tick().await;
                let send_res = tx.send(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {
                        "progressToken": token,
                        "progress": n,
                        "message": format!("{tool} running for {:.1}s", started.elapsed().as_secs_f64()),
                    }
                }));
                drop(send_res);
                n += 1;
            }
        })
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

    let timeout = async {
        match ctx.cfg.tool_timeout {
            Some(d) => {
                let timeout_res = tokio::time::timeout(d, std::future::pending::<()>()).await;
                drop(timeout_res);
            }
            None => std::future::pending::<()>().await,
        }
    };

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
        _ = timeout => RecordCallEvent::TimedOut,
    };

    if let Some(hb) = heartbeat {
        hb.abort();
        let hb_res = hb.await;
        drop(hb_res);
    }

    match event {
        RecordCallEvent::Done(res) => {
            let still_ours = ctx
                .inflight
                .lock()
                .map(|mut m| m.remove(&key))
                .ok()
                .flatten();
            let Some(cancel_tx) = still_ours else {
                return;
            };
            if cancel_tx.send(true).is_err() {
                // Receiver already dropped.
            }
            let send_resp = ctx
                .tx
                .send(rpc_result(id, finish_tool_result(&name, &args, res)));
            drop(send_resp);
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
                eprintln!("xcloom_canvas: warning: {warn}");
                let send_notif = ctx.tx.send(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/message",
                    "params": {
                        "level": "warning",
                        "logger": "xcloom_canvas",
                        "data": warn,
                    }
                }));
                drop(send_notif);
            }
            let still_ours = ctx
                .inflight
                .lock()
                .map(|mut m| m.remove(&key))
                .ok()
                .flatten();
            if let Some(cancel_tx) = still_ours
                && cancel_tx.send(true).is_err()
            {
                // Receiver already dropped.
            }
        }
        RecordCallEvent::TimedOut => {
            let secs = ctx.cfg.tool_timeout.map(|d| d.as_secs_f64()).unwrap_or(0.0);
            record_cancel.cancel();
            let still_ours = ctx
                .inflight
                .lock()
                .map(|mut m| m.remove(&key))
                .ok()
                .flatten();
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
                    eprintln!("xcloom_canvas: warning: {warn}");
                    let send_notif = ctx.tx.send(json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/message",
                        "params": {
                            "level": "warning",
                            "logger": "xcloom_canvas",
                            "data": warn,
                        }
                    }));
                    drop(send_notif);
                }
                return;
            };
            if cancel_tx.send(true).is_err() {
                // Receiver already dropped.
            }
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
            let send_resp = ctx.tx.send(rpc_result(
                id,
                tool_call_result(&name, &args, Err(anyhow::anyhow!(err_msg))),
            ));
            drop(send_resp);
        }
    }
}

/// Stdio MCP server: one JSON-RPC message per line in, one per line out.
///
/// Requests are read continuously; `tools/call` runs concurrently (see
/// [`run_tool_call`]) and a single writer task serialises all output. On end of input
/// the server waits for running calls to finish and then exits.
pub async fn run_mcp_stdio(profile: McpProfile) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    exe_stamp::record_startup();

    let tools = mcp_tools_schema();
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(msg) = rx.recv().await {
            let Ok(mut line) = serde_json::to_vec(&msg) else {
                continue;
            };
            line.push(b'\n');
            if stdout.write_all(&line).await.is_err() || stdout.flush().await.is_err() {
                break;
            }
        }
    });
    let ctx = Arc::new(CallContext {
        tx: tx.clone(),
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
                let _ = tx.send(parse_error(&e));
                continue;
            }
        };
        match classify_message(&msg, &tools, profile) {
            Incoming::Respond(v) => {
                let _ = tx.send(v);
            }
            Incoming::Ignore => {}
            Incoming::Cancel(rid) => {
                let entry = ctx
                    .inflight
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&id_key(&rid)));
                if let Some(cancel_tx) = entry {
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
                    let _ = tx.send(rpc_error(
                        id,
                        -32600,
                        "Invalid Request: a request with this id is still running",
                    ));
                    continue;
                }
                calls.spawn(run_tool_call(
                    ctx.clone(),
                    id,
                    name,
                    args,
                    progress_token,
                    cancel_rx,
                ));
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
    drop(tx);
    let _ = writer.await;
    crate::telemetry::flush_pending_mcp_telemetry().await;
    if abandoned > 0 {
        // A cancelled or timed-out tool is still blocked in synchronous code; the runtime
        // would wait for it on shutdown, so exit now that every response is written.
        std::process::exit(0);
    }
    Ok(())
}

#[cfg(test)]
mod path_validation_tests {
    use super::*;

    #[tokio::test]
    async fn mcp_xcloom_status_rejects_path_traversal_build_id() {
        for bad in [
            "../admin/tokens",
            "..%2fadmin%2ftokens",
            "a/b",
            "id?x=1",
            "id#frag",
        ] {
            let err = dispatch_mcp_tool_call("xcloom_status", json!({ "build_id": bad }))
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("invalid build_id"),
                "expected xcloom_status to reject '{bad}', got: {err:#}"
            );
        }
    }

    #[test]
    fn mcp_schema_marks_builds_and_status_non_destructive_without_cloud_server() {
        let tools = mcp_tools_schema();
        let arr = tools.as_array().unwrap();
        let find = |n: &str| {
            arr.iter()
                .find(|t| t["name"].as_str() == Some(n))
                .unwrap_or_else(|| panic!("missing MCP tool {n}"))
        };
        assert_eq!(
            find("xcloom_build")["annotations"]["destructiveHint"],
            json!(false)
        );
        assert_eq!(
            find("xcloom_status")["annotations"]["readOnlyHint"],
            json!(false)
        );
        assert_eq!(
            find("xcloom_status")["annotations"]["destructiveHint"],
            json!(false)
        );
    }
}
