//! Canonical MCP tool registry mapping each tool name to its handler, payload-failure classifier,
//! error code, and runtime hooks.

use super::{device, dispatch_analysis, dispatch_build, dispatch_sim, TOOL_FAILED_CODE};
use crate::matrix_cli::ParallelCancelContext;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

pub(super) type McpToolFuture<T = String> = Pin<Box<dyn Future<Output = Result<T>>>>;
pub(super) type WithRuns<T> = (T, Vec<xcloom_core::test_results::TestRunDir>);

pub(super) enum ToolHandler {
    Sync(fn(&Value) -> Result<String>),
    Async(fn(Value) -> McpToolFuture),
    WithArtifacts(fn(Value) -> McpToolFuture<WithRuns<String>>),
    Cancellable(fn(Value, ParallelCancelContext) -> McpToolFuture),
}

pub(super) enum PayloadFailure {
    None,
    OkFalse(&'static str),
    Custom(fn(&Value, &Value) -> Option<String>),
}

/// One registered MCP tool entry.
pub(super) struct McpToolSpec {
    pub(super) name: &'static str,
    pub(super) handler: ToolHandler,
    pub(super) payload_failure: PayloadFailure,
    pub(super) default_failure_code: &'static str,
    pub(super) include_build_summary: bool,
    pub(super) compact_build_failure: bool,
    pub(super) attach_device_feedback: bool,
    pub(super) record_clip_action: Option<&'static str>,
    pub(super) legacy_alias: bool,
}

impl McpToolSpec {
    const fn new(name: &'static str, handler: ToolHandler) -> Self {
        Self {
            name,
            handler,
            payload_failure: PayloadFailure::None,
            default_failure_code: TOOL_FAILED_CODE,
            include_build_summary: false,
            compact_build_failure: false,
            attach_device_feedback: false,
            record_clip_action: None,
            legacy_alias: false,
        }
    }

    const fn sync(name: &'static str, f: fn(&Value) -> Result<String>) -> Self {
        Self::new(name, ToolHandler::Sync(f))
    }

    const fn async_fn(name: &'static str, f: fn(Value) -> McpToolFuture) -> Self {
        Self::new(name, ToolHandler::Async(f))
    }

    const fn cancellable(
        name: &'static str,
        f: fn(Value, ParallelCancelContext) -> McpToolFuture,
    ) -> Self {
        Self::new(name, ToolHandler::Cancellable(f))
    }

    const fn with_ok_false(mut self, reason: &'static str) -> Self {
        self.payload_failure = PayloadFailure::OkFalse(reason);
        self
    }

    const fn with_failure(mut self, f: fn(&Value, &Value) -> Option<String>) -> Self {
        self.payload_failure = PayloadFailure::Custom(f);
        self
    }

    const fn with_error_code(mut self, code: &'static str) -> Self {
        self.default_failure_code = code;
        self
    }

    const fn with_build_summary(mut self) -> Self {
        self.include_build_summary = true;
        self
    }

    const fn with_compact_build_failure(mut self) -> Self {
        self.compact_build_failure = true;
        self
    }

    const fn with_device_feedback(mut self) -> Self {
        self.attach_device_feedback = true;
        self
    }

    const fn with_record_clip_action(mut self, action: &'static str) -> Self {
        self.record_clip_action = Some(action);
        self
    }

    const fn with_legacy_alias(mut self) -> Self {
        self.legacy_alias = true;
        self
    }

    pub(super) fn check_payload_failure(&self, args: &Value, text: &str) -> Option<String> {
        let parse = || serde_json::from_str::<Value>(text.trim()).ok();
        match self.payload_failure {
            PayloadFailure::None => None,
            PayloadFailure::OkFalse(msg) => {
                (parse()?["ok"] == json!(false)).then(|| msg.to_string())
            }
            PayloadFailure::Custom(f) => f(args, &parse()?),
        }
    }
}

fn check_build_status_payload(doc: &Value) -> Option<String> {
    let st = doc["status"].as_str().unwrap_or("unknown");
    (!crate::build_flow::build_status_is_success(st)).then(|| format!("build status is `{st}`"))
}

fn check_build_payload(args: &Value, doc: &Value) -> Option<String> {
    if args["action"].as_str() == Some("bisect") {
        return (doc["ok"] == json!(false)).then(|| "bisect failed".to_string());
    }
    check_build_status_payload(doc)
}

fn check_testflight_payload(_args: &Value, doc: &Value) -> Option<String> {
    check_build_status_payload(doc)
}

fn check_verify_payload(_args: &Value, doc: &Value) -> Option<String> {
    (doc["ok"] == json!(false)).then(|| {
        doc["error"]["message"]
            .as_str()
            .unwrap_or("verification failed")
            .to_string()
    })
}

fn check_diff_ui_payload(_args: &Value, doc: &Value) -> Option<String> {
    (doc["ok"] == json!(false) || doc["verdict"].as_str() == Some("fail"))
        .then(|| "diff-ui detected blocking regressions".to_string())
}

fn check_disk_payload(_args: &Value, doc: &Value) -> Option<String> {
    doc["errors"]
        .as_array()
        .filter(|errs| !errs.is_empty())
        .map(|errs| format!("disk prune reported {} error(s)", errs.len()))
}

fn check_ci_payload(args: &Value, doc: &Value) -> Option<String> {
    if args["action"] == "lint" {
        (doc["ok"] == json!(false))
            .then(|| "CI workflow lint found error-severity findings".to_string())
    } else {
        (doc["passed"] == json!(false)).then(|| "CI gate failed".to_string())
    }
}

fn check_sim_payload(args: &Value, doc: &Value) -> Option<String> {
    match args["action"].as_str() {
        Some("diff") => (doc["passed"] == json!(false))
            .then(|| "screenshots differ beyond the tolerance".to_string()),
        Some("assert") => {
            (doc["ok"] == json!(false)).then(|| "simulator assertions failed".to_string())
        }
        Some("capture") => (doc["ok"] == json!(false))
            .then(|| "simulator capture batch had failing shot(s)".to_string()),
        _ => None,
    }
}

fn check_frameworks_payload(args: &Value, doc: &Value) -> Option<String> {
    if args["action"] == "snapshot_verify" {
        (doc["ok"] == json!(false) || doc["valid"] == json!(false))
            .then(|| "framework snapshot verification failed".to_string())
    } else {
        None
    }
}

fn check_ux_payload(args: &Value, doc: &Value) -> Option<String> {
    match args["action"].as_str() {
        Some("report") => {
            (doc["ok"] == json!(false)).then(|| "UX report generation failed".to_string())
        }
        Some("verify_pack") => (doc["ok"] == json!(false) || doc["valid"] == json!(false))
            .then(|| "UX repro pack verification failed".to_string()),
        _ => (doc["ok"] == json!(false) || doc["passed"] == json!(false))
            .then(|| "UX exploration failed or was unverified".to_string()),
    }
}

fn check_canvas_payload(args: &Value, doc: &Value) -> Option<String> {
    if matches!(args["action"].as_str(), Some("patch" | "rewrite_modifier")) {
        (doc["succeeded"] == json!(false)).then(|| "compile failed".to_string())
    } else {
        None
    }
}

/// Single canonical registry of every MCP tool served by `xcloom mcp`.
pub(super) const TOOLS: &[McpToolSpec] = &[
    McpToolSpec::async_fn("xcloom_build", dispatch_build::handle_build)
        .with_failure(check_build_payload)
        .with_build_summary()
        .with_compact_build_failure()
        .with_device_feedback(),
    McpToolSpec::async_fn("xcloom_testflight", dispatch_build::handle_testflight)
        .with_failure(check_testflight_payload)
        .with_build_summary()
        .with_compact_build_failure(),
    McpToolSpec::async_fn("xcloom_status", dispatch_build::handle_status),
    McpToolSpec::async_fn("xcloom_provision", dispatch_build::handle_provision),
    McpToolSpec::sync("xcloom_linux_build", dispatch_build::handle_linux_build),
    McpToolSpec::sync("xcloom_xray", crate::tools_cli::run_mcp_xray),
    McpToolSpec::sync("xcloom_car", dispatch_analysis::handle_car),
    McpToolSpec::sync(
        "xcloom_order_profile",
        dispatch_analysis::handle_order_profile,
    ),
    McpToolSpec::sync("xcloom_symbolicate", dispatch_analysis::handle_symbolicate)
        .with_ok_false("an address did not resolve in the dSYM"),
    McpToolSpec::sync("xcloom_sign", dispatch_build::handle_sign),
    McpToolSpec::sync(
        "xcloom_sim_screenshot",
        crate::sim_screenshot_cli::run_mcp_sim_screenshot,
    )
    .with_legacy_alias(),
    McpToolSpec::async_fn("xcloom_sim", dispatch_sim::handle_sim).with_failure(check_sim_payload),
    McpToolSpec::sync("xcloom_device", device::run_mcp_device),
    McpToolSpec::new(
        "xcloom_test",
        ToolHandler::WithArtifacts(dispatch_build::handle_test),
    )
    .with_ok_false("tests failed")
    .with_error_code("test_failed"),
    McpToolSpec::async_fn("xcloom_hot", dispatch_build::handle_hot)
        .with_ok_false("hot reload failed")
        .with_error_code("build_failed")
        .with_device_feedback(),
    McpToolSpec::async_fn("xcloom_canvas", dispatch_build::handle_canvas)
        .with_failure(check_canvas_payload)
        .with_record_clip_action("record_clip"),
    McpToolSpec::sync("xcloom_preflight", dispatch_build::handle_preflight)
        .with_ok_false("preflight found blocking issues"),
    McpToolSpec::sync("xcloom_toolchain", crate::toolchain_cli::run_mcp_toolchain),
    McpToolSpec::sync("xcloom_ci", crate::ci_cli::run_mcp_ci).with_failure(check_ci_payload),
    McpToolSpec::sync("xcloom_cas_gc", dispatch_build::handle_cas_gc),
    McpToolSpec::async_fn("xcloom_ota", dispatch_build::handle_ota),
    McpToolSpec::async_fn("xcloom_tunnel", dispatch_build::handle_tunnel).with_device_feedback(),
    McpToolSpec::sync("xcloom_skill", dispatch_build::handle_skill),
    McpToolSpec::async_fn("xcloom_verify", dispatch_build::handle_verify)
        .with_failure(check_verify_payload),
    McpToolSpec::sync("xcloom_merge", crate::merge_cli::run_mcp_merge),
    McpToolSpec::sync("xcloom_feel", crate::feel_cli::run_mcp_feel),
    McpToolSpec::async_fn("xcloom_repro", dispatch_build::handle_repro),
    McpToolSpec::async_fn("xcloom_branch", dispatch_build::handle_branch),
    McpToolSpec::async_fn("xcloom_sandbox", dispatch_build::handle_sandbox),
    McpToolSpec::async_fn("xcloom_frameworks", dispatch_build::handle_frameworks)
        .with_failure(check_frameworks_payload),
    McpToolSpec::cancellable("xcloom_matrix", dispatch_sim::handle_matrix)
        .with_ok_false("matrix found error-severity layout findings"),
    McpToolSpec::sync("xcloom_disk", crate::disk_cli::run_mcp_disk)
        .with_failure(check_disk_payload),
    McpToolSpec::async_fn("xcloom_explain", dispatch_build::handle_explain)
        .with_ok_false(crate::explain_cli::NO_CATALOG_MATCH_MESSAGE),
    McpToolSpec::cancellable("xcloom_diff_ui", dispatch_sim::handle_diff_ui)
        .with_failure(check_diff_ui_payload),
    McpToolSpec::sync("xcloom_crash", crate::diag_cli::run_mcp_crash),
    McpToolSpec::sync("xcloom_logs", crate::diag_cli::run_mcp_logs),
    McpToolSpec::sync("xcloom_trace", crate::diag_cli::run_mcp_trace),
    McpToolSpec::async_fn("xcloom_e2e", dispatch_sim::handle_e2e)
        .with_ok_false("declarative E2E flow failed"),
    McpToolSpec::cancellable("xcloom_ux", dispatch_sim::handle_ux).with_failure(check_ux_payload),
];

pub(super) fn find_tool(name: &str) -> Option<&'static McpToolSpec> {
    TOOLS.iter().find(|spec| spec.name == name)
}

pub(super) fn is_legacy_tool_alias(name: &str) -> bool {
    find_tool(name).is_some_and(|spec| spec.legacy_alias)
}

pub(super) fn compacts_build_failure(name: &str) -> bool {
    find_tool(name).is_some_and(|spec| spec.compact_build_failure)
}

/// Reason a successful tool run still reports a failure in its payload, if it does.
#[cfg(test)]
pub fn tool_payload_failure(name: &str, args: &Value, text: &str) -> Option<String> {
    find_tool(name)?.check_payload_failure(args, text)
}

pub(super) async fn dispatch_mcp_tool_call_with_cancel(
    name: &str,
    mut args_obj: Value,
    cancel_ctx: ParallelCancelContext,
) -> Result<WithRuns<String>> {
    // `full_output` belongs to the result budget (`compact.rs` reads it from its own copy of the
    // arguments); tools that deserialize with `deny_unknown_fields` never see it.
    if let Some(m) = args_obj.as_object_mut() {
        m.remove("full_output");
    }
    let Some(spec) = find_tool(name) else {
        bail!("unknown tool: {name}");
    };
    let text = match spec.handler {
        ToolHandler::WithArtifacts(f) => return f(args_obj).await,
        ToolHandler::Sync(f) => f(&args_obj),
        ToolHandler::Async(f) => f(args_obj).await,
        ToolHandler::Cancellable(f) => f(args_obj, cancel_ctx).await,
    }?;
    Ok((text, Vec::new()))
}

pub(super) fn trimmed_str(v: &Value) -> Option<&str> {
    v.as_str().map(str::trim).filter(|s| !s.is_empty())
}

pub(super) fn non_empty_str(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| !s.is_empty())
}

pub(super) fn opt_trimmed_path(v: &Value) -> Option<PathBuf> {
    trimmed_str(v).map(PathBuf::from)
}

pub(super) fn opt_path(v: &Value) -> Option<PathBuf> {
    non_empty_str(v).map(PathBuf::from)
}

pub(crate) fn req_path_arg(args: &Value, key: &str, ctx: &str) -> Result<PathBuf> {
    let s = args[key]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("{ctx} requires `{key}`"))?;
    Ok(PathBuf::from(s))
}

pub(crate) fn opt_path_arg(args: &Value, key: &str) -> Option<PathBuf> {
    args[key]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
}

pub(super) fn str_vec(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|i| i.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}
