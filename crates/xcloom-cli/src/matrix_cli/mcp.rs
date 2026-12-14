//! MCP `xcloom_matrix` option parsing (with repository output confinement) and async entrypoints.

use super::execute::execute_standalone_matrix_with_cancel;
use super::types::{
    parse_matrix_devices, validate_matrix_states, MatrixOptions, ParallelCancelContext,
};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use xcloom_sim::{MatrixCapturePolicy, DEFAULT_MATRIX_SETTLE_MS};

fn opt_trimmed(v: &Value) -> Option<String> {
    v.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Parse and confine MCP `xcloom_matrix` options, enforcing strict repository confinement on `out`.
pub(crate) fn parse_mcp_matrix_options(args_obj: &Value) -> Result<MatrixOptions> {
    let parallel = match args_obj.get("parallel") {
        None | Some(Value::Null) => 1usize,
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| {
                anyhow::anyhow!("xcloom_matrix: argument `parallel` must be a positive integer")
            })?,
        Some(_) => bail!("xcloom_matrix: argument `parallel` must be a positive integer"),
    };
    let raw_repo = PathBuf::from(args_obj["repo_dir"].as_str().unwrap_or("."));
    let canon_repo = fs::canonicalize(&raw_repo).with_context(|| {
        format!(
            "xcloom_matrix: `repo_dir` '{}' does not exist",
            raw_repo.display()
        )
    })?;
    if !canon_repo.is_dir() {
        bail!(
            "xcloom_matrix: `repo_dir` '{}' is not a directory",
            raw_repo.display()
        );
    }
    let raw_out = opt_trimmed(&args_obj["out"]).map(PathBuf::from);
    let confined_out = match raw_out {
        Some(ref p) => Some(crate::diff_ui_cli::confine_mcp_output_path(
            &canon_repo,
            p,
            "xcloom_matrix",
            "out",
        )?),
        None => {
            let default_out = canon_repo.join(".xcloom").join("matrix");
            let _ = crate::diff_ui_cli::confine_mcp_output_path(
                &canon_repo,
                &default_out,
                "xcloom_matrix",
                "out",
            )?;
            None
        }
    };
    validate_matrix_states(args_obj["states"].as_str())?;
    let devices = match args_obj.get("devices") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => parse_matrix_devices(Some(s))
            .map_err(|e| crate::output::CliError::err("usage_error", format!("{e:#}")))?,
        Some(Value::Array(items)) => {
            let mut list = Vec::new();
            for v in items {
                let s = v.as_str().ok_or_else(|| {
                    anyhow::anyhow!("xcloom_matrix: `devices` entries must be strings")
                })?;
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err(crate::output::CliError::err(
                        "usage_error",
                        "xcloom_matrix: `devices` has an empty entry",
                    ));
                }
                list.push(trimmed.to_string());
            }
            if list.len() > 4 {
                bail!(
                    "xcloom_matrix: `devices` accepts at most 4 devices (got {})",
                    list.len()
                );
            }
            list
        }
        Some(_) => bail!("xcloom_matrix: `devices` must be a CSV string or array of strings"),
    };
    let taps = match args_obj.get("taps") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str().map(str::to_string).ok_or_else(|| {
                    anyhow::anyhow!("xcloom_matrix: `taps` must be an array of strings")
                })
            })
            .collect::<Result<Vec<_>>>()?,
        Some(_) => bail!("xcloom_matrix: `taps` must be an array of strings"),
    };
    use crate::mcp_args::{parse_flag, parse_opt_str};
    const TOOL: &str = "xcloom_matrix";
    let engine = match parse_opt_str(args_obj, TOOL, "engine")? {
        Some(raw) => {
            xcloom_worker::resolve_local_build_engine(Some(&raw))
                .map_err(|e| anyhow::anyhow!("{TOOL}: invalid `engine`: {e}"))?;
            Some(raw)
        }
        None => None,
    };
    let keep_sim = parse_flag(args_obj, TOOL, "keep_sim")?;
    let lease_token = parse_opt_str(args_obj, TOOL, "lease_token")?;
    let remote_cas = parse_opt_str(args_obj, TOOL, "remote_cas")?;
    let remote_cas_read_only = parse_flag(args_obj, TOOL, "remote_cas_read_only")?;
    Ok(MatrixOptions {
        repo: canon_repo,
        scheme: opt_trimmed(&args_obj["scheme"]),
        configuration: opt_trimmed(&args_obj["configuration"]),
        app: opt_trimmed(&args_obj["app"]).map(PathBuf::from),
        bundle_id: opt_trimmed(&args_obj["bundle_id"]),
        tap: opt_trimmed(&args_obj["tap"]),
        taps,
        open_url: opt_trimmed(&args_obj["open_url"]),
        wait_for: opt_trimmed(&args_obj["wait_for"]),
        states: opt_trimmed(&args_obj["states"]),
        launch_args: match args_obj.get("launch_args") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| {
                    v.as_str().map(str::to_string).ok_or_else(|| {
                        anyhow::anyhow!("xcloom_matrix: `launch_args` must be an array of strings")
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            Some(_) => bail!("xcloom_matrix: `launch_args` must be an array of strings"),
        },
        capture: match args_obj["capture"].as_str() {
            Some(raw) => raw
                .parse()
                .map_err(|e: anyhow::Error| anyhow::anyhow!("xcloom_matrix: {e}"))?,
            None => MatrixCapturePolicy::Auto,
        },
        settle_ms: match args_obj.get("settle_ms") {
            None | Some(Value::Null) => DEFAULT_MATRIX_SETTLE_MS,
            Some(v) => v.as_u64().ok_or_else(|| {
                anyhow::anyhow!(
                    "xcloom_matrix: argument `settle_ms` must be a non-negative integer"
                )
            })?,
        },
        include_private_views: args_obj["include_private_views"].as_bool().unwrap_or(false),
        out: confined_out,
        udid: opt_trimmed(&args_obj["udid"]),
        device_type: opt_trimmed(&args_obj["device_type"]),
        devices,
        runtime: opt_trimmed(&args_obj["runtime"]),
        min_os: opt_trimmed(&args_obj["min_os"]),
        stock: args_obj["stock"].as_bool().unwrap_or(false),
        compact_udid: opt_trimmed(&args_obj["compact_udid"]),
        keep_sim,
        lease_token,
        engine,
        remote_cas,
        remote_cas_read_only,
        remote_cas_token: None,
        seed: opt_trimmed(&args_obj["seed"]),
        parallel,
        open: false,
        upload: args_obj["upload"].as_bool().unwrap_or(false),
        pr_number: args_obj["pr_number"].as_u64(),
        build_id: opt_trimmed(&args_obj["build_id"]),
        json: true,
    })
}

/// MCP entrypoint for `xcloom_matrix`.
#[allow(dead_code)]
pub async fn run_mcp_matrix(args_obj: &Value) -> Result<String> {
    run_mcp_matrix_with_cancel(args_obj, ParallelCancelContext::new()).await
}

/// Cooperative-cancellation MCP entrypoint for `xcloom_matrix`.
pub(crate) async fn run_mcp_matrix_with_cancel(
    args_obj: &Value,
    cancel_ctx: ParallelCancelContext,
) -> Result<String> {
    let opts = parse_mcp_matrix_options(args_obj)?;
    let rep = execute_standalone_matrix_with_cancel(&opts, cancel_ctx).await?;
    Ok(serde_json::to_string_pretty(&rep)?)
}
