//! Unified single-call hot-reload engine shared by `xcloom hot --reload` / `--hook`,
//! `xcloom dev`, and MCP `xcloom_hot`.
//!
//! Compiles changed or newly added `.swift` files via Direct Engine's `hot-index.json` (which
//! links `hot_rebind.c` and handles local SwiftPM `Packages/`), delivers the signed `.dylib` to
//! the running `libXCLoomHotAgent.dylib` loopback control port, automatically falls back to a
//! Direct Engine incremental rebuild on structural / stored-property layout changes, and captures
//! optional simulator screenshot + accessibility `visible_text`.

mod direct_index;
mod execute;
mod fallback;
mod hot_session;
mod loopback;

pub(crate) use direct_index::{
    deliver_dev_direct_hot_patch, hot_ready_extra_xcode_args,
    resolve_active_direct_hot_work_dir_for_platform, resolve_app_or_exec_uuid,
    resolve_direct_hot_work_dir, resolve_direct_hot_work_dir_for_variant,
    try_compile_via_direct_hot_index, DirectHotIndexCompileRequest,
};
pub(crate) use execute::{
    execute_hot_reload_once, execute_hot_reload_once_with_hook_stdin, is_swift_file_path,
    parse_claude_hook_file_path, read_hook_stdin_bounded,
};
pub(crate) use hot_session::{
    hot_session_path, load_hot_session_state, load_hot_session_token,
    save_dev_tunnel_hot_session_room, save_hot_session_state, save_run_hot_session,
    update_hot_session_state_locked, HotSessionState,
};
pub(crate) use loopback::{
    capture_screenshot_and_visible_text, relaunch_macos_hot_app, resolve_loopback_token,
    simulator_hot_agent_env,
};
#[cfg(test)]
pub(crate) use loopback::{
    fetch_hot_agent_visible_text, pick_reload_simulator, send_loopback_reload,
};

use crate::args::{HotCmdArgs, SigningInputs};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;
use xcloom_core::diagnostics::CompilerDiagnostic;
use xcloom_direct::DirectHotPatchResult;

pub(crate) const DEFAULT_HOT_AGENT_PORT: u16 = 8790;
pub(super) const HOT_SCREENSHOT_REL_PATH: &str = ".xcloom/hot-reload-latest.png";

/// Last line of `xcloom hot` without `--reload`.
pub(crate) const HOT_NEXT_STEP: &str =
    "next: xcloom run, then edit and run xcloom hot --reload (or xcloom dev, which watches for edits)";

/// Next step printed when `xcloom hot --reload` finds no app to reload.
pub(crate) const NO_RUNNING_APP_NEXT_STEP: &str = "start the app first: xcloom run";
/// How [`pick_reload_simulator`]'s reason starts; [`hot_reload_outcome`] reports it as
/// `no_booted_simulator`.
pub(super) const NO_RUNNING_APP: &str = "no running app to reload: ";

pub(super) fn round_ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1000.0 * 10.0).round() / 10.0
}

pub(super) fn is_device_platform(plat: &str) -> bool {
    plat.eq_ignore_ascii_case("ios") || plat.eq_ignore_ascii_case("iphoneos")
}

fn non_blank(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn non_blank_str(s: Option<&str>) -> Option<String> {
    s.map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

/// What `xcloom hot` without `--reload` prints: the patch, with home paths as `~`, and how to get
/// it into a running app (nothing loads it otherwise).
pub(crate) fn format_hot_patch_text(
    res: &DirectHotPatchResult,
    home: Option<&std::path::Path>,
) -> String {
    if res.requires_full_rebuild {
        return format!(
            "xcloom hot (direct): requires_full_rebuild=true ({})\nnext: xcloom run",
            res.rebuild_reason
                .as_deref()
                .unwrap_or("structural Swift change requires full rebuild")
        );
    }
    let files = res.compiled_files.len().max(1);
    format!(
        "xcloom hot (direct): {} -> {} ({} bytes, {} {}, {:.3}s: compile {}ms, link {}ms, sign {}ms)\n{HOT_NEXT_STEP}",
        res.module_name,
        crate::term_style::tilde_path(&res.dylib_path.to_string_lossy(), home),
        res.dylib_bytes,
        files,
        if files == 1 { "file" } else { "files" },
        res.total_seconds,
        res.compile_ms,
        res.link_ms,
        res.sign_ms
    )
}

pub(crate) fn format_non_hot_ready_message(res: &DirectHotPatchResult) -> String {
    let targets: Vec<&str> = if res.non_hot_ready_targets.is_empty() {
        vec![res.target_name.as_str()]
    } else {
        res.non_hot_ready_targets
            .iter()
            .map(String::as_str)
            .collect()
    };
    if targets.len() == 1 {
        format!(
            "target '{}' was not built with hot-reload dynamic dispatch flags (`-enable-implicit-dynamic` / `-Wl,-interposable`); rebuild via `xcloom dev` or enable `fallback_rebuild`",
            targets[0]
        )
    } else {
        let listed = targets
            .iter()
            .map(|t| format!("'{t}'"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "targets {listed} were not built with hot-reload dynamic dispatch flags (`-enable-implicit-dynamic` / `-Wl,-interposable`); rebuild via `xcloom dev` or enable `fallback_rebuild`"
        )
    }
}

/// The stdout line `xcloom hot --reload` prints for `resp`, and its result. A failure prints
/// nothing here: it is reported once, by the returned error. With no running app the code is
/// `no_booted_simulator` and the next command `xcloom run`; any other failure is `build_failed`.
pub(crate) fn hot_reload_outcome(resp: &HotReloadResponse) -> (Option<String>, Result<()>) {
    if !resp.ok {
        let msg = resp
            .reason
            .clone()
            .or_else(|| resp.diagnostics.first().map(|d| d.message.clone()))
            .unwrap_or_else(|| "hot reload failed".to_string());
        let err = if msg.starts_with(NO_RUNNING_APP) {
            let facts = crate::error_guidance::ErrorFacts {
                next_command: Some("xcloom run".to_string()),
                likely_cause: Some(
                    "Hot reload patches a running app, and no app started by `xcloom run` is running on a booted simulator.".to_string(),
                ),
                ..Default::default()
            };
            crate::output::CliError::with_facts("no_booted_simulator", msg, facts)
        } else {
            crate::output::CliError::err("build_failed", msg)
        };
        return (None, Err(err));
    }
    let line = if resp.skipped {
        format!(
            "xcloom hot --reload: skipped ({})",
            resp.reason.as_deref().unwrap_or("nothing to reload")
        )
    } else {
        format!(
            "xcloom hot --reload: ok in {:.1}ms (reloaded={}, fallback_rebuilt={})",
            resp.ms,
            resp.reloaded.unwrap_or(false),
            resp.fallback_rebuilt
        )
    };
    (Some(line), Ok(()))
}

/// Input request for 1-call `xcloom hot --reload` / `--hook` and MCP `xcloom_hot`.
#[derive(Debug, Clone)]
pub(crate) struct HotReloadRequest {
    pub(crate) repo: PathBuf,
    pub(crate) file: Option<PathBuf>,
    pub(crate) scheme: Option<String>,
    pub(crate) platform: Option<String>,
    pub(crate) udid: Option<String>,
    pub(crate) hot_port: Option<u16>,
    pub(crate) screenshot: bool,
    pub(crate) fallback_rebuild: bool,
    pub(crate) hook: bool,
    pub(crate) quiet: bool,
    pub(crate) developer_dir: Option<PathBuf>,
    pub(crate) cloned_source_packages_dir: Option<PathBuf>,
    pub(crate) out_dylib: Option<PathBuf>,
    pub(crate) engine: Option<String>,
    pub(crate) team_id: String,
    pub(crate) signing: SigningInputs,
    pub(crate) adhoc_inspect: bool,
    /// How a patch for a physical iOS device is delivered (through a tunnel room).
    pub(crate) device_tunnel: HotDeviceTunnel,
}

/// Delivery settings for `platform=ios` (a physical device): the Mac's loopback hot agent port
/// cannot reach a phone, so patches go through an E2EE tunnel room created on this host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HotDeviceTunnel {
    /// Room to push through; default: the room saved in the hot session by `xcloom dev`.
    pub(crate) room_id: Option<String>,
    /// Approve the paired device with this fingerprint when the room has no approval yet.
    pub(crate) accept_device: Option<String>,
    /// A person is at this terminal and may be asked to approve the device.
    pub(crate) interactive: bool,
}

impl HotReloadRequest {
    pub(crate) fn from_hot_cmd_args(args: &HotCmdArgs) -> Self {
        // `--local` is accepted for CLI compatibility with `xcloom build --local`; `xcloom hot`
        // always runs locally against the host workspace.
        let _ = args.local;
        Self {
            repo: args.target.repo.clone(),
            file: args.file.clone(),
            scheme: non_blank_str(Some(&args.target.scheme)),
            platform: non_blank_str(Some(&args.platform)),
            udid: non_blank_str(args.udid.as_deref()),
            hot_port: args.hot_port,
            screenshot: args.screenshot,
            fallback_rebuild: args.fallback_rebuild.unwrap_or(!args.hook),
            hook: args.hook,
            quiet: args.quiet || args.hook,
            developer_dir: args.developer_dir.clone(),
            cloned_source_packages_dir: args.cloned_source_packages_dir.clone(),
            out_dylib: args.out.clone(),
            engine: non_blank_str(args.engine.as_deref()),
            team_id: args.team_id.clone(),
            signing: args.signing.clone(),
            adhoc_inspect: args.adhoc_inspect,
            device_tunnel: HotDeviceTunnel {
                room_id: non_blank_str(args.room_id.as_deref()),
                accept_device: non_blank_str(args.accept_device.as_deref()),
                interactive: !args.hook,
            },
        }
    }
}

/// Structured response returned by `xcloom hot --reload` / `--hook` and MCP `xcloom_hot`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct HotReloadResponse {
    pub(crate) ok: bool,
    pub(crate) ms: f64,
    pub(crate) screenshot_path: Option<PathBuf>,
    pub(crate) visible_text: Vec<String>,
    pub(crate) diagnostics: Vec<CompilerDiagnostic>,
    pub(crate) fallback_rebuilt: bool,
    /// The edit cannot be hot-patched (stored-property layout change, deleted file) and no
    /// fallback rebuild ran: the running app keeps the old code until a rebuild.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) requires_full_rebuild: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reloaded: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rebound_swift: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rebound_objc: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rebound_symbols: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dylib_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) module_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) compiled_files: Vec<PathBuf>,
    /// How a fallback rebuild reached a simulator: `"delta"` (changed files only) or `"full"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) install_mode: Option<String>,
}

/// MCP `xcloom_hot` arguments. Same meaning as the `xcloom hot --reload` flags; `room_id` and
/// `accept_device` select and approve the tunnel room for `platform: "ios"`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct HotMcpOptions {
    #[serde(alias = "repo")]
    pub(crate) repo_dir: Option<PathBuf>,
    pub(crate) file: Option<PathBuf>,
    pub(crate) scheme: Option<String>,
    pub(crate) platform: Option<String>,
    pub(crate) udid: Option<String>,
    pub(crate) hot_port: Option<std::num::NonZeroU16>,
    pub(crate) screenshot: bool,
    pub(crate) fallback_rebuild: Option<bool>,
    pub(crate) room_id: Option<String>,
    pub(crate) accept_device: Option<String>,
}

impl From<HotMcpOptions> for HotReloadRequest {
    fn from(o: HotMcpOptions) -> Self {
        Self {
            repo: o
                .repo_dir
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| PathBuf::from(".")),
            file: o.file.filter(|p| !p.as_os_str().is_empty()),
            scheme: non_blank(o.scheme),
            platform: non_blank(o.platform),
            udid: non_blank(o.udid),
            hot_port: o.hot_port.map(std::num::NonZeroU16::get),
            screenshot: o.screenshot,
            fallback_rebuild: o.fallback_rebuild.unwrap_or(true),
            hook: false,
            quiet: true,
            developer_dir: None,
            cloned_source_packages_dir: None,
            out_dylib: None,
            engine: None,
            team_id: String::new(),
            signing: SigningInputs::default(),
            adhoc_inspect: false,
            device_tunnel: HotDeviceTunnel {
                room_id: non_blank(o.room_id),
                accept_device: non_blank(o.accept_device),
                interactive: false,
            },
        }
    }
}

/// Build [`HotReloadRequest`] from MCP `xcloom_hot` arguments (typed: wrong JSON types and
/// ports outside 1..=65535 are errors).
pub(crate) fn hot_reload_request_from_mcp(args_obj: &Value) -> Result<HotReloadRequest> {
    let opts: HotMcpOptions =
        serde_json::from_value(args_obj.clone()).map_err(|e| anyhow::anyhow!("xcloom_hot: {e}"))?;
    Ok(opts.into())
}

/// MCP `xcloom_hot` tool handler.
pub(crate) async fn run_mcp_hot(args_obj: &Value) -> Result<String> {
    if let Some(action) = args_obj
        .get("action")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "reload")
    {
        return crate::hot_session_cli::run_mcp_hot_session(action, args_obj).await;
    }
    let req = hot_reload_request_from_mcp(args_obj)?;
    let resp = execute_hot_reload_once(&req).await?;
    Ok(serde_json::to_string_pretty(&mcp_hot_document(&resp)?)?)
}

/// The MCP `xcloom_hot` result for `resp`: the response, and on failure the `error` object
/// `xcloom hot --reload --json` gives for it ([`hot_reload_outcome`]), so no running app is
/// `no_booted_simulator` with `next_command: xcloom run` in both.
pub(crate) fn mcp_hot_document(resp: &HotReloadResponse) -> Result<Value> {
    let mut doc = serde_json::to_value(resp)?;
    if let (_, Err(err)) = hot_reload_outcome(resp) {
        let rendered =
            crate::output::render_cli_error_json(&err, crate::output::error_exit_code(&err));
        doc["error"] = rendered["error"].clone();
    }
    Ok(doc)
}

#[cfg(test)]
#[path = "../hot_reload_cli_tests.rs"]
mod hot_reload_cli_tests;

#[cfg(test)]
#[path = "../hot_reload_device_tests.rs"]
mod device_tests;
