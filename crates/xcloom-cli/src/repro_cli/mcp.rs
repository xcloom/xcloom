//! MCP `xcloom_repro` tool entry points and argument parsing.

use super::*;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn parse_replay_sim_mcp_options(args: &Value) -> Result<ReplaySimOptions> {
    if args
        .get("key_hex")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        bail!(
            "xcloom_repro(replay_sim) forbids raw `key_hex` in MCP arguments; pass a mode-0600 `key_file` path"
        );
    }
    let capsule = req_path_arg(args, "capsule", "xcloom_repro(replay_sim)")?;
    let key_file = req_path_arg(args, "key_file", "xcloom_repro(replay_sim)")?;
    let udid = args["udid"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("xcloom_repro(replay_sim) requires explicit `udid`"))?
        .to_string();
    let bundle_id = args["bundle_id"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("xcloom_repro(replay_sim) requires `bundle_id`"))?
        .to_string();
    let shim_dylib = opt_path_arg(args, "shim_dylib");
    let timeout_secs = args["timeout_secs"]
        .as_u64()
        .unwrap_or(DEFAULT_REPLAY_TIMEOUT_SECS);
    let hydrate_container = args["hydrate_container"].as_bool().unwrap_or(true);
    let serve_http_mocks = args["serve_http_mocks"].as_bool().unwrap_or(true);
    let mut api_rewrite_hosts = Vec::new();
    match args.get("api_rewrite_hosts") {
        Some(Value::String(s)) => {
            for tok in s.split(',') {
                let t = tok.trim();
                if !t.is_empty() {
                    api_rewrite_hosts.push(t.to_string());
                }
            }
        }
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let t = s.trim();
                    if !t.is_empty() {
                        api_rewrite_hosts.push(t.to_string());
                    }
                }
            }
        }
        _ => {}
    }
    let replay_breadcrumbs = args["replay_breadcrumbs"].as_bool().unwrap_or(false);
    let terminate_existing = args["terminate_existing"].as_bool().unwrap_or(false);
    let evidence_log = opt_path_arg(args, "evidence_log");
    let restore = args["restore"].as_bool().unwrap_or(false);
    Ok(ReplaySimOptions {
        capsule,
        key_file,
        udid,
        bundle_id,
        shim_dylib,
        timeout_secs,
        hydrate_container,
        serve_http_mocks,
        api_rewrite_hosts,
        replay_breadcrumbs,
        terminate_existing,
        evidence_log,
        restore,
    })
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

pub(super) fn format_replay_sim_mcp_result(report: &Value) -> Result<String> {
    let rendered = serde_json::to_string_pretty(report)?;
    if report["ok"].as_bool() == Some(false) {
        bail!("{rendered}");
    }
    Ok(rendered)
}

/// Async MCP dispatcher for `xcloom_repro` that runs blocking `replay_sim` on Tokio's blocking
/// pool with automatic cancellation propagation on request drop.
pub async fn run_mcp_repro_async(args: &Value) -> Result<String> {
    let action = args["action"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("xcloom_repro requires `action`"))?;
    if action == "replay_sim" {
        let opts = parse_replay_sim_mcp_options(args)?;
        let cancel = Arc::new(AtomicBool::new(false));
        let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
        let report = tokio::task::spawn_blocking(move || execute_replay_sim(&opts, &cancel))
            .await
            .context("joining xcloom_repro(replay_sim) worker task")??;
        return format_replay_sim_mcp_result(&report);
    }
    run_mcp_repro(args)
}

pub fn run_mcp_repro(args: &Value) -> Result<String> {
    let action = args["action"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("xcloom_repro requires `action`"))?;
    match action {
        "keygen" => {
            let out = req_path_arg(
                args,
                "out",
                "xcloom_repro(keygen) (raw keys are never returned into MCP transcripts)",
            )?;
            let force = args["force"].as_bool().unwrap_or(false);
            let report = execute_keygen(Some(&out), force)?;
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "slice_sqlite" => {
            let source = req_path_arg(args, "source", "xcloom_repro(slice_sqlite)")?;
            let out = req_path_arg(args, "out", "xcloom_repro(slice_sqlite)")?;
            let queries: Vec<String> = args["queries"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let table_rowids: Vec<String> = args["table_rowids"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let trace_json = opt_path_arg(args, "trace_json");
            let report = execute_slice_sqlite(
                &source,
                &out,
                &queries,
                &table_rowids,
                trace_json.as_deref(),
            )?;
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "pack" => {
            let input_dir = req_path_arg(args, "input_dir", "xcloom_repro(pack)")?;
            let out = req_path_arg(args, "out", "xcloom_repro(pack)")?;
            let key_file = opt_path_arg(args, "key_file");
            let key_hex = args["key_hex"].as_str().filter(|s| !s.trim().is_empty());
            let key = resolve_key_32(key_file.as_deref(), key_hex, REPRO_KEY_ENV)?;
            let report = execute_pack(&input_dir, &out, &key)?;
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "unpack" => {
            let capsule = req_path_arg(args, "capsule", "xcloom_repro(unpack)")?;
            let out_dir = req_path_arg(args, "out_dir", "xcloom_repro(unpack)")?;
            let key_file = opt_path_arg(args, "key_file");
            let key_hex = args["key_hex"].as_str().filter(|s| !s.trim().is_empty());
            let key = resolve_key_32(key_file.as_deref(), key_hex, REPRO_KEY_ENV)?;
            let base_container = opt_path_arg(args, "base_container");
            let report = execute_unpack(&capsule, &out_dir, &key, base_container.as_deref())?;
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "build_shims" => {
            let out_dir = req_path_arg(args, "out_dir", "xcloom_repro(build_shims)")?;
            let report = execute_build_shims(&out_dir)?;
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "build_shim" => {
            let platform = args["platform"].as_str().unwrap_or("macos");
            let out = opt_path_arg(args, "out");
            let out_dir = opt_path_arg(args, "out_dir");
            let sqlite_trace_out = opt_path_arg(args, "sqlite_trace_out");
            let report = execute_build_shim(
                platform,
                out.as_deref(),
                out_dir.as_deref(),
                sqlite_trace_out.as_deref(),
            )?;
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "replay_sim" => {
            let opts = parse_replay_sim_mcp_options(args)?;
            let cancel = Arc::new(AtomicBool::new(false));
            let report = execute_replay_sim(&opts, &cancel)?;
            format_replay_sim_mcp_result(&report)
        }
        other => bail!(
            "xcloom_repro unknown action '{other}'; expected one of: keygen | slice_sqlite | pack | unpack | build_shims | build_shim | replay_sim"
        ),
    }
}

fn req_path_arg(args: &Value, key: &str, ctx: &str) -> Result<PathBuf> {
    let s = args[key]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("{ctx} requires `{key}`"))?;
    Ok(PathBuf::from(s))
}

fn opt_path_arg(args: &Value, key: &str) -> Option<PathBuf> {
    args[key]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
}
