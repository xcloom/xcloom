//! MCP `xcloom_canvas` dispatcher and repository-confined output directory validation.

use super::matrix_cli::{
    execute_canvas_broadcast, execute_canvas_matrix_act, CanvasBroadcastOptions,
    CanvasMatrixActOptions,
};
use super::{
    act_outcome_json, apply_or_toggle_node_duo_posture, execute_canvas_act_with_optional_live_port,
    execute_modifier_rewrite, parse_branch_axis, resolve_fork_duo_env, NO_AGENT_HINT,
};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_canvas::{
    hot_reload_host_flags, record_sim_motion_clip_with_cancel, CancelOnDrop, CanvasWorkspace,
    ModifierRewriteRequest, MotionRecordCancel,
};
use xcloom_core::config::env_var_compat;

#[cfg(test)]
pub fn run_mcp_canvas(args_obj: &Value) -> Result<String> {
    let cancel = MotionRecordCancel::new();
    run_mcp_canvas_with_cancel(args_obj, &cancel)
}

/// Async entry point for MCP `xcloom_canvas` that handles async HTTP-backed actions (`matrix_act`,
/// `broadcast`) directly and arms [`CancelOnDrop`] around blocking operations (`record_clip`).
pub async fn run_mcp_canvas_async(args_obj: Value) -> Result<String> {
    let act = args_obj["action"].as_str().unwrap_or("graph");
    match act {
        "matrix_act" | "matrix-act" => {
            let mut opts: CanvasMatrixActOptions = serde_json::from_value(args_obj.clone())?;
            if let Some(action_obj) = args_obj.get("action_spec").filter(|v| v.is_object()) {
                if opts.op.is_none() {
                    opts.op = action_obj["op"].as_str().map(String::from);
                }
                if opts.target.is_none() {
                    opts.target = action_obj["target"].as_str().map(String::from);
                }
                if opts.target_accessibility_id.is_none() {
                    opts.target_accessibility_id = action_obj["target_accessibility_id"]
                        .as_str()
                        .map(String::from);
                }
                if opts.text.is_none() {
                    opts.text = action_obj["text"].as_str().map(String::from);
                }
            }
            if let Some(raw_out) = args_obj["out_png"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
            {
                opts.out_png = Some(confine_mcp_out_dir(&opts.repo, raw_out)?);
            }
            let val = execute_canvas_matrix_act(&opts).await?;
            return Ok(serde_json::to_string_pretty(&val)?);
        }
        "broadcast" => {
            let mut opts: CanvasBroadcastOptions = serde_json::from_value(args_obj.clone())?;
            if let Some(raw_out) = args_obj["out_png"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
            {
                opts.out_png = Some(confine_mcp_out_dir(&opts.repo, raw_out)?);
            }
            let val = execute_canvas_broadcast(&opts).await?;
            return Ok(serde_json::to_string_pretty(&val)?);
        }
        _ => {}
    }

    let cancel = MotionRecordCancel::new();
    let mut guard = CancelOnDrop::new(cancel.clone());
    let res = tokio::task::spawn_blocking(move || run_mcp_canvas_with_cancel(&args_obj, &cancel))
        .await
        .context("xcloom_canvas worker task panicked")?;
    guard.disarm();
    res
}

pub fn run_mcp_canvas_with_cancel(args_obj: &Value, cancel: &MotionRecordCancel) -> Result<String> {
    let act = args_obj["action"].as_str().unwrap_or("graph");
    if act == "hot_flags" {
        return Ok(serde_json::to_string_pretty(&json!({
            "swiftc_flags": hot_reload_host_flags(),
        }))?);
    }
    if matches!(act, "matrix_act" | "matrix-act" | "broadcast") {
        let cloned = args_obj.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            return tokio::task::block_in_place(|| handle.block_on(run_mcp_canvas_async(cloned)));
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("building runtime for synchronous run_mcp_canvas")?;
        return rt.block_on(run_mcp_canvas_async(cloned));
    }
    let repo = PathBuf::from(args_obj["repo_dir"].as_str().unwrap_or("."));
    let node_id = args_obj["node_id"].as_str().unwrap_or("root");
    let mut ws = CanvasWorkspace::init_or_load(&repo, args_obj["label"].as_str())?;

    match act {
        "init" => {
            let root = ws.rescan_root(args_obj["label"].as_str())?;
            Ok(serde_json::to_string_pretty(&root)?)
        }
        "graph" => Ok(serde_json::to_string_pretty(ws.graph())?),
        "screens" => Ok(serde_json::to_string_pretty(&super::screens_doc(
            &ws.discover_app_screens()?,
        ))?),
        "populate" => {
            let (spawned, skipped) =
                ws.populate_screen_gallery_limited(xcloom_canvas::POPULATE_SCREEN_LIMIT)?;
            Ok(serde_json::to_string_pretty(&super::populate_doc(
                &spawned, skipped,
            ))?)
        }
        "fork" => {
            let axis = parse_branch_axis(args_obj["axis"].as_str().unwrap_or("variant"));
            let base_env = ws
                .get_node(node_id)
                .map(|n| n.env.clone())
                .unwrap_or_default();
            let dev_opt = args_obj["device_model"].as_str();
            let post_opt = args_obj["duo_posture"].as_str();
            let width_opt = args_obj["width_pt"].as_u64().map(|v| v as u32);
            let height_opt = args_obj["height_pt"].as_u64().map(|v| v as u32);
            let env_override =
                resolve_fork_duo_env(&base_env, dev_opt, post_opt, width_opt, height_opt)?;
            let n = ws.fork_node(
                node_id,
                args_obj["label"].as_str(),
                axis,
                env_override,
                None,
            )?;
            Ok(serde_json::to_string_pretty(&n)?)
        }
        "fanout" => {
            let inc_pseudo = args_obj["include_pseudo_2x"].as_bool().unwrap_or(false);
            let inc_duo = args_obj["include_duo"].as_bool().unwrap_or(false);
            let nodes = ws.fanout_node_with_options(node_id, inc_pseudo, inc_duo)?;
            Ok(serde_json::to_string_pretty(&super::fanout_doc(&nodes))?)
        }
        "duo_pair" | "duo-pair" => {
            let pair = ws.spawn_duo_continuity_pair(node_id)?;
            Ok(serde_json::to_string_pretty(&pair)?)
        }
        "fold_toggle" | "fold-toggle" => {
            let post_opt = args_obj["duo_posture"].as_str();
            let updated = apply_or_toggle_node_duo_posture(&mut ws, node_id, post_opt)?;
            Ok(serde_json::to_string_pretty(&updated)?)
        }
        "variants" => {
            let prompt = args_obj["prompt"].as_str().unwrap_or("");
            let count = args_obj["count"].as_u64().unwrap_or(3) as usize;
            let cmd_env = env_var_compat("XCLOOM_CANVAS_AGENT_CMD", "VELOX_CANVAS_AGENT_CMD")
                .filter(|s| !s.trim().is_empty());
            let nodes = ws.spawn_prompt_variants(node_id, prompt, count, cmd_env.as_deref())?;
            Ok(serde_json::to_string_pretty(&json!({
                "nodes": nodes,
                "agent_configured": cmd_env.is_some(),
                "hint": cmd_env.is_none().then_some(NO_AGENT_HINT),
            }))?)
        }
        "comment" => {
            let pin = ws.add_pin_comment(
                node_id,
                args_obj["x_norm"].as_f64().unwrap_or(0.5),
                args_obj["y_norm"].as_f64().unwrap_or(0.5),
                args_obj["element_id"].as_str().map(String::from),
                Some(args_obj["author"].as_str().unwrap_or("agent")),
                args_obj["text"].as_str().unwrap_or(""),
            )?;
            Ok(serde_json::to_string_pretty(&pin)?)
        }
        "patch" => {
            let rel_path = args_obj["path"].as_str().unwrap_or("");
            let content = args_obj["content"].as_str().unwrap_or("");
            let auto_compile = args_obj["auto_compile"].as_bool().unwrap_or(false);
            if auto_compile {
                let res = ws.apply_and_compile_hot_patch(
                    node_id,
                    rel_path,
                    content,
                    args_obj["module_name"].as_str(),
                    Vec::new(),
                )?;
                let diff = if res.succeeded {
                    ws.refresh_node_diff_stat(node_id)?
                } else {
                    ws.get_node(node_id)
                        .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?
                        .diff_stat
                        .clone()
                };
                Ok(serde_json::to_string_pretty(&json!({
                    "node_id": node_id,
                    "path": rel_path,
                    "succeeded": res.succeeded,
                    "compile_ms": res.compile_ms,
                    "reloaded": res.reloaded,
                    "dylib_path": res.dylib_path,
                    "diagnostics": res.diagnostics,
                    "diff_stat": diff,
                }))?)
            } else {
                ws.write_node_file(node_id, rel_path, content)?;
                let diff = ws.refresh_node_diff_stat(node_id)?;
                if let Some(n_mut) = ws.get_node_mut(node_id) {
                    n_mut.patch_gen += 1;
                }
                ws.save()?;
                let ckpt = ws.save_node_version_checkpoint(node_id, None)?;
                Ok(serde_json::to_string_pretty(&json!({
                    "node_id": node_id,
                    "path": rel_path,
                    "diff_stat": diff,
                    "checkpoint": ckpt,
                }))?)
            }
        }
        "act" => {
            let op_raw = args_obj["op"].as_str().unwrap_or("tap");
            if matches!(op_raw, "duo_pair" | "duo-pair") {
                let pair = ws.spawn_duo_continuity_pair(node_id)?;
                return Ok(serde_json::to_string_pretty(&pair)?);
            }
            if matches!(op_raw, "fold_toggle" | "fold-toggle") {
                let post_opt = args_obj["duo_posture"].as_str();
                let updated = apply_or_toggle_node_duo_posture(&mut ws, node_id, post_opt)?;
                return Ok(serde_json::to_string_pretty(&updated)?);
            }
            let branch_flow = args_obj["branch_flow"].as_bool().unwrap_or(false);
            let capture_motion = args_obj["capture_motion"].as_bool().unwrap_or(false);
            let motion_frames = args_obj["motion_frames"].as_u64().unwrap_or(6) as usize;
            let explicit_port = args_obj["control_port"].as_u64().map(|p| p as u16);
            let mut act_val = json!({
                "op": op_raw,
                "target": args_obj["target"].as_str(),
                "text": args_obj["text"].as_str(),
            });
            if let Some(dir) = args_obj["direction"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                act_val["direction"] = json!(dir);
            }
            let out = execute_canvas_act_with_optional_live_port(
                &mut ws,
                node_id,
                act_val,
                branch_flow,
                args_obj["label"].as_str(),
                capture_motion,
                motion_frames,
                explicit_port,
            )?;
            Ok(serde_json::to_string_pretty(&act_outcome_json(&out)?)?)
        }
        "audit" => {
            let rep = ws.audit_node_report(node_id)?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        "modifiers" => {
            let rel_opt = args_obj["path"].as_str().filter(|s| !s.trim().is_empty());
            let (file, mods) = ws.inspect_node_modifiers(node_id, rel_opt)?;
            Ok(serde_json::to_string_pretty(&json!({
                "node_id": node_id,
                "file": file,
                "modifiers": mods,
            }))?)
        }
        "rewrite_modifier" => {
            let rel_path = match args_obj["path"].as_str().filter(|s| !s.trim().is_empty()) {
                Some(p) => p.to_string(),
                None => {
                    let (inferred, _) = ws.inspect_node_modifiers(node_id, None)?;
                    if inferred.is_empty() {
                        bail!(
                            "no Swift source file found in node '{node_id}' for modifier rewrite"
                        );
                    }
                    inferred
                }
            };
            let req = ModifierRewriteRequest {
                index: args_obj["index"].as_u64().map(|v| v as usize),
                byte_start: args_obj["byte_start"].as_u64().map(|v| v as usize),
                byte_end: args_obj["byte_end"].as_u64().map(|v| v as usize),
                numeric_value: args_obj["numeric_value"].as_f64(),
                secondary_value: args_obj["secondary_value"].as_f64(),
                edge_or_preset: args_obj["edge_or_preset"].as_str().map(String::from),
            };
            let auto_compile = args_obj["auto_compile"].as_bool().unwrap_or(false);
            let payload = execute_modifier_rewrite(
                &mut ws,
                node_id,
                &rel_path,
                &req,
                auto_compile,
                args_obj["module_name"].as_str(),
            )?;
            Ok(serde_json::to_string_pretty(&payload)?)
        }
        "motion" => {
            let frames = if let Some(cnt) = args_obj["capture"].as_u64() {
                let port = args_obj["control_port"].as_u64().map(|p| p as u16);
                ws.capture_motion_burst_from_host(node_id, cnt as usize, port)?
            } else {
                ws.list_node_motion_frames(node_id)?
            };
            Ok(serde_json::to_string_pretty(&json!({
                "node_id": node_id,
                "frames": frames,
                "timing": "http_poll",
            }))?)
        }
        "compare" => {
            let a = args_obj["a"].as_str().unwrap_or("root");
            let b = args_obj["b"].as_str().unwrap_or(node_id);
            let cmp = ws.compare_nodes(a, b)?;
            Ok(serde_json::to_string_pretty(&json!({
                "node_a_id": cmp.node_a_id,
                "node_b_id": cmp.node_b_id,
                "changed_ratio": cmp.changed_ratio,
                "changed_bbox": cmp.changed_bbox,
                "diff_heatmap_path": cmp.diff_heatmap_path,
                "visual_unavailable_reason": cmp.visual_unavailable_reason,
                "diff_stat": cmp.diff_stat,
                "unified_diff": cmp.unified_diff,
            }))?)
        }
        "versions" => Ok(serde_json::to_string_pretty(&super::versions_doc(
            node_id,
            &ws.list_node_versions(node_id)?,
        ))?),
        "restore_version" => {
            let ver = args_obj["version"].as_u64().unwrap_or(1);
            let fork_instead = args_obj["fork_instead"].as_bool().unwrap_or(false);
            let n = ws.restore_node_version(node_id, ver, fork_instead)?;
            Ok(serde_json::to_string_pretty(&n)?)
        }
        "seed" => {
            let p = ws.save_seed_container(node_id)?;
            Ok(serde_json::to_string_pretty(&json!({ "seed_path": p }))?)
        }
        "apply_seed" => {
            let p = ws.apply_seed_container(node_id)?;
            Ok(serde_json::to_string_pretty(&json!({ "applied_to": p }))?)
        }
        "promote" => {
            let apply = args_obj["apply_to_root"].as_bool().unwrap_or(false);
            let res = ws.promote_node(node_id, args_obj["branch"].as_str(), apply)?;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        "pr_bundle" => {
            let out_d = match args_obj["out_dir"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw_out) => Some(confine_mcp_out_dir(ws.repo_root(), raw_out)?),
                None => None,
            };
            let b = ws.export_pr_bundle(node_id, out_d.as_deref())?;
            Ok(serde_json::to_string_pretty(&b)?)
        }
        "attach_clip" => {
            let raw_video = args_obj["video_path"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("xcloom_canvas attach_clip requires `video_path`")
                })?;
            let confined_video = confine_mcp_out_dir(ws.repo_root(), raw_video)?;
            let meta = ws.attach_motion_video_file(node_id, &confined_video)?;
            Ok(serde_json::to_string_pretty(&json!({
                "ok": true,
                "node_id": node_id,
                "motion_video": meta,
            }))?)
        }
        "record_clip" => {
            let raw_udid = args_obj["udid"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "xcloom_canvas record_clip requires an explicit simulator `udid` (\"booted\" is rejected)"
                    )
                })?;
            let duration_secs = args_obj["duration_secs"].as_u64().unwrap_or(3);
            let out_p = match args_obj["out"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw_out) => Some(confine_mcp_out_dir(ws.repo_root(), raw_out)?),
                None => None,
            };
            let meta = record_sim_motion_clip_with_cancel(
                &mut ws,
                node_id,
                raw_udid,
                duration_secs,
                out_p.as_deref(),
                cancel,
            )?;
            Ok(serde_json::to_string_pretty(&json!({
                "ok": true,
                "node_id": node_id,
                "motion_video": meta,
                "out": out_p,
            }))?)
        }
        other => bail!("unknown xcloom_canvas action: {other}"),
    }
}

pub fn confine_mcp_out_dir(repo_root: &Path, raw_out: &str) -> Result<PathBuf> {
    if raw_out.contains('\0') || raw_out.contains('\\') {
        bail!("invalid `out_dir` containing NUL or backslash");
    }
    let canon_root = fs::canonicalize(repo_root)
        .with_context(|| format!("canonicalizing repo root {}", repo_root.display()))?;
    let input_path = Path::new(raw_out);
    let rel_parts: Vec<std::ffi::OsString> = if input_path.is_absolute() {
        let stripped = input_path
            .strip_prefix(&canon_root)
            .or_else(|_| input_path.strip_prefix(repo_root))
            .map_err(|_| {
                anyhow::anyhow!(
                    "MCP `out_dir` '{}' must reside inside repository root '{}'",
                    raw_out,
                    canon_root.display()
                )
            })?;
        collect_clean_normal_components(stripped)?
    } else {
        collect_clean_normal_components(input_path)?
    };

    let mut cur = canon_root;
    for seg in &rel_parts {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            bail!(
                "refusing symlink component '{}' along MCP `out_dir`",
                cur.display()
            );
        }
    }
    Ok(cur)
}

fn collect_clean_normal_components(p: &Path) -> Result<Vec<std::ffi::OsString>> {
    let mut parts = Vec::new();
    for comp in p.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(s) => parts.push(s.to_os_string()),
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                bail!(
                    "parent-directory traversal (`..`) rejected in MCP `out_dir`: '{}'",
                    p.display()
                );
            }
        }
    }
    if parts.is_empty() {
        bail!("MCP `out_dir` must name a subdirectory inside the repository");
    }
    Ok(parts)
}
