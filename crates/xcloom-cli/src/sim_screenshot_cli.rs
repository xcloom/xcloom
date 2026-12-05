//! `xcloom sim screenshot` and MCP `xcloom_sim` `screenshot`: thin adapters over
//! [`xcloom_sim::screenshot_flow`], which does the whole orchestration for both.

use crate::output::CliError;
use crate::sim_launch_cli::format_sim_screenshot_human;
use anyhow::{Context, Result};
use serde_json::Value;
use std::path::PathBuf;
pub(crate) use xcloom_sim::screenshot_flow::build_quoted_locale_launch_args;
use xcloom_sim::screenshot_flow::{
    build_screenshot_json_document, run_screenshot_flow, ScreenshotFlowRequest,
};

/// `xcloom sim screenshot`: `out` (positional) or `--output`, then the shared flow.
pub(crate) fn run_sim_screenshot_cmd(
    out: Option<PathBuf>,
    output_flag: Option<PathBuf>,
    mut req: ScreenshotFlowRequest,
    as_json: bool,
) -> Result<()> {
    req.out = match (out, output_flag) {
        (Some(_), Some(_)) => {
            return Err(CliError::err(
                "usage_error",
                "pass the screenshot output path either positionally or via --output, not both",
            ));
        }
        (Some(p), None) | (None, Some(p)) => p,
        (None, None) => {
            return Err(CliError::err(
                "usage_error",
                "missing output PNG path (pass `<OUT>` or `--output <PATH>`)",
            ));
        }
    };
    let outcome = run_screenshot_flow(&req)?;
    if as_json {
        let doc = build_screenshot_json_document(&outcome)?;
        crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
    } else {
        println!("{}", format_sim_screenshot_human(&outcome.report));
    }
    if let (Some(code), Some(msg)) = (outcome.failure_code, outcome.failure_message) {
        return Err(CliError::err(code, msg));
    }
    Ok(())
}

/// MCP `xcloom_sim` `screenshot`: the same flow as the CLI, the same JSON document.
pub(crate) fn run_mcp_sim_screenshot(args_obj: &Value) -> Result<String> {
    let mut req: ScreenshotFlowRequest = serde_json::from_value(args_obj.clone())
        .context("xcloom_sim screenshot: invalid arguments")?;
    if req.out.as_os_str().is_empty() {
        req.out = PathBuf::from("sim-shot.png");
    }
    let outcome = run_screenshot_flow(&req)?;
    let body = serde_json::to_string_pretty(&build_screenshot_json_document(&outcome)?)?;
    if let Some(msg) = outcome.failure_message {
        anyhow::bail!("{msg}\n{body}");
    }
    Ok(body)
}
