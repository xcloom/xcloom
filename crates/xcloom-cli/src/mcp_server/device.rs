//! MCP `xcloom_device`: the same option structs and helpers as `xcloom device`.

use crate::args::{
    DeviceRunnerArgs, DeviceRunnerStartArgs, DeviceRunnerSub, ExportRunnerArgs, RunnerStartArgs,
};
use crate::device_cli::{
    attach_active_managed_runner, attach_runner_app_in_store, device_runner_report,
    device_swipe_coords, device_type_text, export_runner, parse_device_tap_target, runner_client,
};
use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_sim::physical_device::managed_runner::RunnerStore;
use xcloom_sim::{
    device_install_app, device_launch_app, device_pull_crashes, device_terminate_app,
    list_physical_devices, DeviceActRequest,
};
use xcloom_sym::DsymIndex;

fn pretty<T: serde::Serialize>(v: &T) -> Result<String> {
    Ok(serde_json::to_string_pretty(v)?)
}

fn parse<T: DeserializeOwned>(args: &Value, what: &str) -> Result<T> {
    serde_json::from_value(args.clone())
        .with_context(|| format!("xcloom_device ({what}) arguments"))
}

/// `args` as a list of strings; any other element is an error.
fn string_list(args: &Value, key: &str) -> Result<Vec<String>> {
    match &args[key] {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => items
            .iter()
            .map(|v| {
                v.as_str().map(String::from).ok_or_else(|| {
                    anyhow::anyhow!("xcloom_device `{key}` must hold only strings, got {v}")
                })
            })
            .collect(),
        other => bail!("xcloom_device `{key}` must be an array of strings, got {other}"),
    }
}

fn act_request(
    op: &str,
    args: &Value,
    return_tree: bool,
    include_screenshot: bool,
) -> DeviceActRequest {
    DeviceActRequest {
        op: op.into(),
        target: args["target"].as_str().map(String::from),
        x: args["x"].as_f64(),
        y: args["y"].as_f64(),
        to_x: args["to_x"].as_f64(),
        to_y: args["to_y"].as_f64(),
        duration_secs: args["duration_secs"].as_f64(),
        text: args["text"].as_str().map(String::from),
        button: args["button"].as_str().map(String::from),
        return_tree,
        include_screenshot,
    }
}

pub(super) fn run_mcp_device(args: &Value) -> Result<String> {
    let act = args["action"].as_str().unwrap_or("list");
    let dev = args["device"].as_str().unwrap_or("auto");
    let ret_tree = args["return_tree"].as_bool().unwrap_or(true);
    let inc_shot = args["include_screenshot"].as_bool().unwrap_or(false);
    let runner = || -> Result<_> {
        let opts: DeviceRunnerArgs = parse(args, act)?;
        runner_client(&opts)
    };
    match act {
        "list" => pretty(&list_physical_devices()?),
        "install" => pretty(&device_install_app(
            dev,
            Path::new(args["app_path"].as_str().unwrap_or("")),
        )?),
        "launch" => {
            let launch_args = string_list(args, "args")?;
            let mut rec =
                device_launch_app(dev, args["bundle_id"].as_str().unwrap_or(""), &launch_args)?;
            attach_active_managed_runner(&RunnerStore::default_location(), &mut rec, &launch_args);
            pretty(&rec)
        }
        "terminate" => device_terminate_app(dev, args["bundle_id"].as_str().unwrap_or("")),
        "crashes" => {
            let out_d = PathBuf::from(args["out_dir"].as_str().unwrap_or("./device-crashes"));
            let files = device_pull_crashes(dev, &out_d)?;
            let Some(dsym) = args["dsym"].as_str().filter(|s| !s.trim().is_empty()) else {
                return pretty(&files);
            };
            let idx = DsymIndex::load(Path::new(dsym.trim()))?;
            let mut symbolicated = Vec::new();
            for p in &files {
                if let Ok(raw) = fs::read_to_string(p)
                    && let Ok(cr) = idx.symbolicate_ips_crash(&raw)
                {
                    symbolicated.push(cr);
                }
            }
            pretty(&json!({"files": files, "symbolicated": symbolicated}))
        }
        "runner_start" => pretty(&device_runner_report(&DeviceRunnerSub::Start(Box::new(
            DeviceRunnerStartArgs {
                opts: parse::<RunnerStartArgs>(args, act)?,
                bundle_id: args["bundle_id"].as_str().map(String::from),
                json: true,
            },
        )))?),
        "runner_stop" => pretty(&device_runner_report(&DeviceRunnerSub::Stop {
            device: dev.to_string(),
            json: true,
        })?),
        "runner_status" => pretty(&device_runner_report(&DeviceRunnerSub::Status {
            device: dev.to_string(),
            json: true,
        })?),
        "runner_attach" => {
            let bid = args["bundle_id"].as_str().unwrap_or("");
            let app_args = string_list(args, "args")?;
            let opts: DeviceRunnerArgs = parse(args, act)?;
            pretty(&attach_runner_app_in_store(
                bid,
                &app_args,
                &opts,
                &RunnerStore::default_location(),
            )?)
        }
        "tree" => pretty(&runner()?.act(&act_request("tree", &Value::Null, true, inc_shot))?),
        "tap" => {
            let (target, x, y) = parse_device_tap_target(
                args["target"].as_str(),
                args["x"].as_f64(),
                args["y"].as_f64(),
            );
            let mut req = act_request("tap", &Value::Null, ret_tree, inc_shot);
            (req.target, req.x, req.y) = (target, x, y);
            pretty(&runner()?.act(&req)?)
        }
        "type" => pretty(&device_type_text(
            &runner()?,
            args["target"].as_str().map(String::from),
            args["text"].as_str().unwrap_or("").to_string(),
            ret_tree,
            inc_shot,
        )?),
        "swipe" => {
            let client = runner()?;
            let (sx, sy, ex, ey) = match (
                args["x"].as_f64(),
                args["y"].as_f64(),
                args["to_x"].as_f64(),
                args["to_y"].as_f64(),
            ) {
                (Some(x0), Some(y0), Some(x1), Some(y1)) => (x0, y0, x1, y1),
                _ => device_swipe_coords(
                    &client,
                    args["direction"].as_str().unwrap_or("up"),
                    args["distance"].as_f64().unwrap_or(300.0),
                )?,
            };
            let mut req = act_request("swipe", &Value::Null, ret_tree, inc_shot);
            (req.x, req.y, req.to_x, req.to_y) = (Some(sx), Some(sy), Some(ex), Some(ey));
            req.duration_secs = args["duration_secs"].as_f64();
            pretty(&client.act(&req)?)
        }
        "screenshot" => {
            let shot = runner()?.screenshot()?;
            let out_p = args["path"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("./device-screenshot.png"));
            if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out_p, &shot.png_bytes)?;
            pretty(&json!({
                "path": out_p,
                "bytes": shot.png_bytes.len(),
                "is_wireframe_fallback": shot.is_wireframe_fallback,
                "fallback_reason": shot.fallback_reason,
            }))
        }
        "act" => {
            let op = args["op"].as_str().unwrap_or("tree");
            pretty(&runner()?.act(&act_request(op, args, ret_tree, inc_shot))?)
        }
        "export_runner" => pretty(&export_runner(&parse::<ExportRunnerArgs>(args, act)?)?),
        "export_agent" => {
            let out_dir = args["out_dir"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("./XCLoomHotAgentExport"));
            let format = args["format"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("spm");
            let as_package = match format.to_ascii_lowercase().as_str() {
                "spm" | "package" | "swiftpm" => true,
                "file" | "swift" => false,
                other => bail!(
                    "xcloom_device(export_agent): unknown `format` '{other}' (expected spm | file)"
                ),
            };
            pretty(&xcloom_sim::export_device_hot_agent(&out_dir, as_package)?)
        }
        other => bail!("unknown xcloom_device action: {other}"),
    }
}

#[cfg(test)]
mod tests;
