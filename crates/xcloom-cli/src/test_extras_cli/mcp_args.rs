//! MCP `xcloom_test` JSON argument decoder into [`TestArgs`].

use super::validate_retry_flakes;
use crate::devux::TestArgs;
use anyhow::{bail, Result};
use serde_json::Value;
use std::path::PathBuf;

/// Build `TestArgs` from MCP `xcloom_test` JSON arguments with strict type checks.
pub(crate) fn test_args_from_mcp(args_obj: &Value) -> Result<TestArgs> {
    use crate::mcp_args::{parse_flag, parse_opt_path, parse_opt_str, parse_opt_string_vec};
    const TOOL: &str = "xcloom_test";

    let filter = parse_opt_string_vec(args_obj, TOOL, "filter")?;
    let only_testing = match args_obj.get("only_testing") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    bail!("xcloom_test: argument `only_testing` array elements must be strings");
                };
                let t = s.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
            }
            out
        }
        Some(_) => bail!("xcloom_test: argument `only_testing` must be an array of strings"),
    };
    let affected = match args_obj.get("affected") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => None,
        Some(Value::Bool(true)) => Some("HEAD~1..HEAD".to_string()),
        Some(Value::String(s)) => {
            let t = s.trim();
            Some(if t.is_empty() {
                "HEAD~1..HEAD".to_string()
            } else {
                t.to_string()
            })
        }
        Some(_) => {
            bail!("xcloom_test: argument `affected` must be a boolean or git range string")
        }
    };
    let retry_flakes = match args_obj.get("retry_flakes") {
        None | Some(Value::Null) => 0u32,
        Some(Value::Number(n)) => {
            let parsed = n
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "xcloom_test: argument `retry_flakes` must be a non-negative integer"
                    )
                })?;
            validate_retry_flakes(parsed).map_err(|e| anyhow::anyhow!("xcloom_test: {e}"))?
        }
        Some(_) => bail!("xcloom_test: argument `retry_flakes` must be a non-negative integer"),
    };
    let shutdown_after = parse_flag(args_obj, TOOL, "shutdown_after")?;
    let keep_sim = parse_flag(args_obj, TOOL, "keep_sim")?;
    if shutdown_after && keep_sim {
        bail!("xcloom_test: `shutdown_after` and `keep_sim` cannot both be true");
    }

    Ok(TestArgs {
        local: parse_flag(args_obj, TOOL, "local")?,
        cloned_source_packages_dir: parse_opt_path(args_obj, TOOL, "cloned_source_packages_dir")?,
        developer_dir: parse_opt_path(args_obj, TOOL, "developer_dir")?,
        cache_dir: parse_opt_path(args_obj, TOOL, "cache_dir")?,
        work_dir: parse_opt_path(args_obj, TOOL, "work_dir")?,
        remote_cas: parse_opt_str(args_obj, TOOL, "remote_cas")?,
        remote_cas_read_only: parse_flag(args_obj, TOOL, "remote_cas_read_only")?,
        untrusted_pr: parse_flag(args_obj, TOOL, "untrusted_pr")?,
        repo: parse_opt_path(args_obj, TOOL, "repo_dir")?.unwrap_or_else(|| PathBuf::from(".")),
        scheme: parse_opt_str(args_obj, TOOL, "scheme")?.unwrap_or_default(),
        configuration: parse_opt_str(args_obj, TOOL, "configuration")?.unwrap_or_default(),
        filter,
        only_testing,
        engine: parse_opt_str(args_obj, TOOL, "engine")?,
        platform: parse_opt_str(args_obj, TOOL, "platform")?.unwrap_or_default(),
        workspace_root: parse_opt_path(args_obj, TOOL, "workspace_root")?,
        udid: parse_opt_str(args_obj, TOOL, "udid")?.unwrap_or_default(),
        device_type: parse_opt_str(args_obj, TOOL, "device_type")?,
        runtime: parse_opt_str(args_obj, TOOL, "runtime")?,
        min_os: parse_opt_str(args_obj, TOOL, "min_os")?,
        lease_token: parse_opt_str(args_obj, TOOL, "lease_token")?,
        shutdown_after,
        keep_sim,
        stock: parse_flag(args_obj, TOOL, "stock")?,
        rerun_failed_stock: parse_flag(args_obj, TOOL, "rerun_failed_stock")?,
        no_cache: parse_flag(args_obj, TOOL, "no_cache")?,
        affected,
        affected_worktree: parse_flag(args_obj, TOOL, "affected_worktree")?,
        allow_empty: parse_flag(args_obj, TOOL, "allow_empty")?,
        only_failed: parse_flag(args_obj, TOOL, "only_failed")?,
        retry_flakes,
        dry_run: parse_flag(args_obj, TOOL, "dry_run")?,
        upload: parse_flag(args_obj, TOOL, "upload")?,
        build_id: parse_opt_str(args_obj, TOOL, "build_id")?,
        url: parse_opt_str(args_obj, TOOL, "url")?,
        json: true,
        ..Default::default()
    })
}
