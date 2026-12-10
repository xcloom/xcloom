//! Post-rebuild Canvas action replay (`01-P0-6`), pure SwiftPM / macOS layout rebuild & relaunch
//! (`01-P1-12`), `.xcassets` live reapply (`02-P1-12`), and physical-device `.ips` crash capture &
//! symbolication (`02-P1-11`) helpers for `xcloom dev` and `xcloom run`.

use super::dev_tunnel::{
    finalize_layout_rebuild_report, push_dev_resource_patch_over_tunnel,
    reset_dev_resources_over_tunnel, DevTunnel,
};
use super::keychain_sign;
use super::{
    collect_repo_xcassets, infer_swift_module_name, physical_device_selector,
    prepare_dev_hot_agent_env, snapshot_xcstrings_bytes, DevOptions,
};
use anyhow::{Context, Result};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use xcloom_canvas::{hot_reload_host_flags, CanvasWorkspace};
use xcloom_car::{compile_xcassets_multi, CompileXcassetsOptions};
use xcloom_core::config::ApplePlatform;
use xcloom_direct::{DirectResourceChangeFile, DirectResourceHotOutcome};
use xcloom_pack::resource_patch::BlockingResourceChange;
use xcloom_sim::physical_device::{DeviceActRequest, PhysicalAgentLink};
use xcloom_sim::telemetry::parse_or_symbolicate_ips_file;
use xcloom_sim::{
    device_install_app, device_launch_app_with_env, sim_install_app, SymbolicatedCrashSummary,
};
use xcloom_sym::crash::{discover_crash_reports, CrashDiscoveryOptions};
use xcloom_sym::DsymIndex;

/// Load persisted Canvas root-node replay actions when `.xcloom/canvas/canvas_graph.json` exists.
pub(crate) fn load_canvas_root_replay_actions(repo_real: &Path) -> Vec<Value> {
    if !repo_real.join(".xcloom/canvas/canvas_graph.json").is_file() {
        return Vec::new();
    }
    let Ok(ws) = CanvasWorkspace::init_or_load(repo_real, None) else {
        return Vec::new();
    };
    let root_id = ws.graph().root_node_id.clone();
    ws.get_node(&root_id)
        .map(|n| n.replay_actions.clone())
        .unwrap_or_default()
}

/// Send each recorded action to the in-app hot agent's loopback `POST /act` with an optional
/// `Authorization: Bearer <token>` header, counting only HTTP 2xx replies that confirm `"ok": true`.
pub(crate) fn replay_actions_to_hot_agent_port_with_token<T: serde::Serialize>(
    actions: &[T],
    hot_port: u16,
    runner_token: Option<&str>,
) -> usize {
    if actions.is_empty() || hot_port == 0 {
        return 0;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], hot_port));
    let token = runner_token.map(str::trim).filter(|s| !s.is_empty());
    let mut replayed = 0usize;
    for act in actions {
        let Ok(body) = serde_json::to_vec(act) else {
            continue;
        };
        let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(120)) else {
            continue;
        };
        let _ = stream.set_write_timeout(Some(Duration::from_millis(150)));
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut req = format!(
            "POST /act HTTP/1.1\r\nHost: 127.0.0.1:{hot_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(tok) = token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("Connection: close\r\n\r\n");
        if stream.write_all(req.as_bytes()).is_err() || stream.write_all(&body).is_err() {
            continue;
        }
        let mut resp = Vec::new();
        if stream.read_to_end(&mut resp).is_err() && resp.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(&resp);
        let Some((head, resp_body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let status_ok = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .is_some_and(|code| (200..300).contains(&code));
        if !status_ok {
            continue;
        }
        let confirmed = serde_json::from_str::<Value>(resp_body.trim())
            .ok()
            .and_then(|v| v.get("ok").and_then(Value::as_bool))
            == Some(true);
        if confirmed {
            replayed += 1;
        }
    }
    replayed
}

/// Convert a recorded Canvas replay action JSON value into a USB `DeviceActRequest`.
pub(crate) fn replay_action_value_to_device_act_request(act: &Value) -> Option<DeviceActRequest> {
    let obj = act.as_object()?;
    let op = obj
        .get("op")
        .or_else(|| obj.get("action"))
        .or_else(|| obj.get("kind"))
        .and_then(Value::as_str)?
        .trim()
        .to_string();
    if op.is_empty() {
        return None;
    }
    Some(DeviceActRequest {
        op,
        target: obj.get("target").and_then(Value::as_str).map(String::from),
        x: obj.get("x").and_then(Value::as_f64),
        y: obj.get("y").and_then(Value::as_f64),
        to_x: obj
            .get("to_x")
            .or_else(|| obj.get("toX"))
            .and_then(Value::as_f64),
        to_y: obj
            .get("to_y")
            .or_else(|| obj.get("toY"))
            .and_then(Value::as_f64),
        duration_secs: obj
            .get("duration_secs")
            .or_else(|| obj.get("duration"))
            .and_then(Value::as_f64),
        text: obj.get("text").and_then(Value::as_str).map(String::from),
        button: obj.get("button").and_then(Value::as_str).map(String::from),
        return_tree: false,
        include_screenshot: false,
    })
}

/// Convert a recorded Canvas replay action JSON value into an E2EE tunnel `act` control payload.
pub(crate) fn replay_action_value_to_tunnel_cmd(act: &Value) -> Value {
    let mut map = act.as_object().cloned().unwrap_or_else(Map::new);
    map.insert("cmd".to_string(), json!("act"));
    map.entry("returnTree".to_string())
        .or_insert_with(|| json!(false));
    Value::Object(map)
}

/// Replay Canvas root-node actions to the active `xcloom dev` target:
/// - Tunnel (`--device tunnel`): sends `{"cmd": "act", ...}` over the paired E2EE tunnel room.
/// - Physical USB (`--device physical`): sends `DeviceActRequest` over `PhysicalAgentLink` (with Bearer auth).
/// - Simulator / macOS / SwiftPM: sends loopback `POST /act` WITH resolved `Authorization: Bearer <token>`.
///
/// Never falls back to `127.0.0.1` when targeting a physical/tunnel device.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn replay_canvas_actions_for_dev_target(
    repo_real: &Path,
    hot_port: u16,
    is_physical_device: bool,
    active_sim_udid: Option<&str>,
    physical_link: Option<&PhysicalAgentLink>,
    dev_tunnel: Option<&DevTunnel>,
    ack_timeout: Duration,
) -> usize {
    let actions = load_canvas_root_replay_actions(repo_real);
    if actions.is_empty() {
        return 0;
    }
    if let Some(tun) = dev_tunnel {
        let paths = crate::tunnel_cli::TunnelStatePaths::home();
        let tun_opts = crate::device_cli::tunnel_ctl::TunnelDeviceOptions {
            room_id: tun.room_id.clone(),
            accept_device: None,
            ack_timeout,
        };
        let no_prompt = |_: &str, _: &str| None;
        let mut replayed = 0usize;
        for act in &actions {
            let cmd = replay_action_value_to_tunnel_cmd(act);
            if crate::device_cli::tunnel_ctl::execute_tunnel_act_at(
                &tun_opts, cmd, None, &paths, &no_prompt,
            )
            .await
            .is_ok()
            {
                replayed += 1;
            }
        }
        return replayed;
    }
    if is_physical_device {
        let Some(link) = physical_link else {
            return 0;
        };
        let mut replayed = 0usize;
        for act in &actions {
            let Some(req) = replay_action_value_to_device_act_request(act) else {
                continue;
            };
            if link.act(&req).is_ok_and(|r| r.ok) {
                replayed += 1;
            }
        }
        return replayed;
    }
    let token =
        crate::hot_reload_cli::resolve_loopback_token(hot_port, Some(repo_real), active_sim_udid);
    replay_actions_to_hot_agent_port_with_token(&actions, hot_port, token.as_deref())
}

/// Build the `swift build` command with hot-reload dynamic-dispatch flags (`hot_reload_host_flags`)
/// for both initial `xcloom dev` builds and structural layout-change rebuilds (`01-P1-12`).
pub(crate) fn build_pure_spm_hot_command(repo_real: &Path) -> Command {
    let mut cmd = Command::new("swift");
    cmd.arg("build").current_dir(repo_real);
    let host_flags = hot_reload_host_flags();
    let mut idx = 0usize;
    while idx < host_flags.len() {
        if host_flags[idx] == "-Xlinker" && idx + 1 < host_flags.len() {
            cmd.args(["-Xlinker", &host_flags[idx + 1]]);
            idx += 2;
        } else {
            cmd.args(["-Xswiftc", &host_flags[idx]]);
            idx += 1;
        }
    }
    cmd
}

/// Spawn the built pure-SwiftPM executable with `libXCLoomHotAgent.dylib` injected (`01-P1-12`).
pub(crate) fn spawn_pure_spm_dev_process(
    repo_real: &Path,
    scheme: &str,
    sdk_opt_ref: Option<&Path>,
    hot_port: u16,
) -> Result<Option<std::process::Child>> {
    let bp_out = Command::new("swift")
        .args(["build", "--show-bin-path"])
        .current_dir(repo_real)
        .output()
        .context("resolving SwiftPM binary output directory")?;
    if !bp_out.status.success() {
        return Ok(None);
    }
    let bin_dir = PathBuf::from(String::from_utf8_lossy(&bp_out.stdout).trim());
    let cand_exec = infer_swift_module_name(repo_real, scheme, None, None);
    let bin_p = bin_dir.join(&cand_exec);
    if !bin_p.is_file() {
        return Ok(None);
    }
    let agent_env = prepare_dev_hot_agent_env(ApplePlatform::MacOs, sdk_opt_ref, hot_port)?;
    let child = Command::new(&bin_p)
        .current_dir(repo_real)
        .envs(agent_env)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .with_context(|| format!("spawning SwiftPM executable {}", bin_p.display()))?;
    Ok(Some(child))
}

/// Relaunch an installed simulator app with `libXCLoomHotAgent.dylib` injected (`--terminate-running-process`).
pub(crate) fn relaunch_simulator_hot_app(
    udid: &str,
    bundle_id: &str,
    sdk_opt_ref: Option<&Path>,
    hot_port: u16,
) -> std::result::Result<(), String> {
    let agent_env = prepare_dev_hot_agent_env(ApplePlatform::IosSimulator, sdk_opt_ref, hot_port)
        .map_err(|e| format!("{e:#}"))?;
    let st = xcloom_core::simctl_runner::SimctlCommand::launch_terminating(udid, bundle_id)
        .envs(agent_env)
        .status();
    match st {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("simctl launch exited with {s}")),
        Err(e) => Err(format!("{e:#}")),
    }
}

/// Reinstall and relaunch a rebuilt or asset-updated `.app` bundle on the active `xcloom dev`
/// target (iOS Simulator, physical USB/tunnel device, or local macOS `.app`).
pub(crate) struct DevAppRelaunchContext<'a> {
    pub(crate) args: &'a DevOptions,
    pub(crate) repo_real: &'a Path,
    pub(crate) is_physical_device: bool,
    pub(crate) is_tunnel_device: bool,
    pub(crate) is_macos_target: bool,
    pub(crate) dev_lower: &'a str,
    pub(crate) active_sim_udid: Option<&'a str>,
    pub(crate) active_bundle_id: &'a str,
    pub(crate) sdk_opt_ref: Option<&'a Path>,
    pub(crate) physical_signing: Option<&'a keychain_sign::DevPhysicalSigning>,
    pub(crate) tunnel_launch_env: &'a [(String, String)],
    pub(crate) persistent_device_client: Option<&'a PhysicalAgentLink>,
    pub(crate) dev_tunnel: Option<&'a DevTunnel>,
}

pub(crate) struct DevAppRelaunchOutcome {
    pub(crate) install_res: Option<std::result::Result<(), String>>,
    pub(crate) relaunch_res: Option<std::result::Result<(), String>>,
    pub(crate) replayed_actions: usize,
}

/// Reinstall, relaunch, and replay Canvas actions onto the active `xcloom dev` target for `app_p`.
pub(crate) async fn reinstall_and_relaunch_dev_app(
    ctx: &DevAppRelaunchContext<'_>,
    app_p: &Path,
) -> DevAppRelaunchOutcome {
    let mut install_res: Option<std::result::Result<(), String>> = None;
    let mut relaunch_res: Option<std::result::Result<(), String>> = None;
    if let Some(udid) = ctx.active_sim_udid {
        install_res = Some(
            sim_install_app(udid, app_p)
                .map(|_| ())
                .map_err(|e| format!("{e:#}")),
        );
        if matches!(install_res, Some(Ok(()))) && !ctx.active_bundle_id.is_empty() {
            relaunch_res = Some(relaunch_simulator_hot_app(
                udid,
                ctx.active_bundle_id,
                ctx.sdk_opt_ref,
                ctx.args.hot_port,
            ));
        }
    } else if ctx.is_physical_device {
        let phys_sel =
            physical_device_selector(ctx.is_tunnel_device, ctx.dev_lower, &ctx.args.device);
        let resolved_udid = xcloom_sim::resolve_physical_device_id(phys_sel).ok();
        let target_dev = resolved_udid.as_deref().unwrap_or(phys_sel);
        let reb_team = ctx
            .physical_signing
            .map(keychain_sign::DevPhysicalSigning::team_id)
            .unwrap_or(&ctx.args.team_id);
        let sign_res = keychain_sign::sign_physical_app_if_needed(
            app_p,
            ctx.active_bundle_id,
            reb_team,
            resolved_udid.as_deref(),
            ctx.args.json,
        );
        install_res = Some(match sign_res {
            Ok(_) => device_install_app(target_dev, app_p)
                .map(|_| ())
                .map_err(|e| format!("{e:#}")),
            Err(e) => Err(format!("{e:#}")),
        });
        if matches!(install_res, Some(Ok(()))) && !ctx.active_bundle_id.is_empty() {
            relaunch_res = Some(
                device_launch_app_with_env(
                    target_dev,
                    ctx.active_bundle_id,
                    &[],
                    ctx.tunnel_launch_env,
                )
                .map(|_| ())
                .map_err(|e| format!("{e:#}")),
            );
        }
    } else if ctx.is_macos_target {
        install_res = Some(Ok(()));
        relaunch_res = Some(
            crate::hot_reload_cli::relaunch_macos_hot_app(app_p, ctx.args.hot_port)
                .map_err(|e| format!("{e:#}")),
        );
    }
    let replay_timeout = Duration::from_secs(ctx.args.ack_timeout_secs.clamp(1, 20));
    let replayed_actions = if matches!(relaunch_res, Some(Ok(()))) {
        replay_canvas_actions_for_dev_target(
            ctx.repo_real,
            ctx.args.hot_port,
            ctx.is_physical_device,
            ctx.active_sim_udid,
            ctx.persistent_device_client,
            ctx.dev_tunnel,
            replay_timeout,
        )
        .await
    } else {
        0
    };
    DevAppRelaunchOutcome {
        install_res,
        relaunch_res,
        replayed_actions,
    }
}

/// Outcome of attempting an incremental C-1 resource hot-patch in `xcloom dev`.
pub(crate) enum DevResourceHotOutcome {
    /// Patch was built and confirmed applied in-process by the running app (zero relaunch).
    AppliedHot,
    /// Classifier rejected one or more changed resources or stack recovery escalated; caller must
    /// run a full rebuild (`reset_sent == true` when an overlay reset was attempted).
    RequiresFullRebuild {
        reason: String,
        blocking: Vec<BlockingResourceChange>,
        reset_sent: bool,
    },
    /// Patch build or live delivery failed; app state was preserved.
    Failed,
    /// Direct hot index or baseline UUID unavailable (unmanaged or non-Direct build); caller
    /// should fall back to legacy `.xcassets` recompilation / manual rebuild notice.
    NotManagedFallback,
}

pub(crate) struct DevResourceHotContext<'a> {
    pub(crate) args: &'a DevOptions,
    pub(crate) repo_real: &'a Path,
    pub(crate) direct_plat: &'a str,
    pub(crate) preferred_variant: Option<&'a xcloom_direct::BuildVariant>,
    pub(crate) baseline_code_uuid: Option<&'a str>,
    pub(crate) relaunch_pending: bool,
    pub(crate) changes: &'a [DirectResourceChangeFile],
    pub(crate) session_modified_resources: &'a BTreeMap<PathBuf, bool>,
    pub(crate) session_tracked: bool,
    pub(crate) needs_cumulative_repush: bool,
    pub(crate) previous_xcstrings: &'a BTreeMap<PathBuf, Vec<u8>>,
    pub(crate) patch_gen: u64,
    pub(crate) is_physical_device: bool,
    pub(crate) active_sim_udid: Option<&'a str>,
    pub(crate) persistent_device_client: Option<&'a PhysicalAgentLink>,
}

enum DevResourcePushOutcome {
    Applied {
        reloaded: Option<bool>,
        push_ms: f64,
    },
    StackFull,
}

async fn push_dev_resource_bundle(
    args: &DevOptions,
    repo_real: &Path,
    is_physical_device: bool,
    active_sim_udid: Option<&str>,
    persistent_device_client: Option<&PhysicalAgentLink>,
    dev_tunnel: Option<&mut DevTunnel>,
    wire_bundle_bytes: &[u8],
) -> Result<DevResourcePushOutcome> {
    let push_t0 = Instant::now();
    if let Some(tun) = dev_tunnel {
        let pair_wait = Duration::from_secs(args.ack_timeout_secs.clamp(1, 20));
        match push_dev_resource_patch_over_tunnel(tun, wire_bundle_bytes, pair_wait).await {
            Ok(o) => Ok(DevResourcePushOutcome::Applied {
                reloaded: o.reloaded,
                push_ms: o.push_ms,
            }),
            Err(err)
                if crate::hot_resource_reload::is_resource_stack_full_error(&format!(
                    "{err:#}"
                )) =>
            {
                Ok(DevResourcePushOutcome::StackFull)
            }
            Err(err) => Err(err),
        }
    } else if is_physical_device {
        let cli = persistent_device_client
            .context("persistent_device_client unavailable for physical resource push")?;
        match cli.push_and_reload_resources(wire_bundle_bytes) {
            Ok(r) if r.ok => Ok(DevResourcePushOutcome::Applied {
                reloaded: Some(true),
                push_ms: r.push_reload_ms,
            }),
            Ok(_) => anyhow::bail!("device runner rejected resource patch (ok=false)"),
            Err(err)
                if crate::hot_resource_reload::is_resource_stack_full_error(&format!(
                    "{err:#}"
                )) =>
            {
                Ok(DevResourcePushOutcome::StackFull)
            }
            Err(err) => Err(err),
        }
    } else {
        let tok = crate::hot_reload_cli::resolve_loopback_token(
            args.hot_port,
            Some(repo_real),
            active_sim_udid,
        );
        let bytes = wire_bundle_bytes.to_vec();
        let port = args.hot_port;
        let receipt = tokio::task::spawn_blocking(move || {
            xcloom_canvas::hot_reload::send_loopback_reload_resources_request_with_token(
                port,
                &bytes,
                tok.as_deref(),
            )
        })
        .await
        .context("joining loopback resource reload task")??;
        if receipt["ok"].as_bool() == Some(true) {
            Ok(DevResourcePushOutcome::Applied {
                reloaded: Some(true),
                push_ms: push_t0.elapsed().as_secs_f64() * 1000.0,
            })
        } else if crate::hot_resource_reload::is_resource_stack_full_receipt(&receipt) {
            Ok(DevResourcePushOutcome::StackFull)
        } else {
            anyhow::bail!(
                "XCLoomHotAgent rejected resource patch ({}): {}",
                receipt["error_kind"].as_str().unwrap_or("rejected"),
                receipt["error"]
                    .as_str()
                    .or_else(|| receipt["detail"].as_str())
                    .unwrap_or("unknown error")
            )
        }
    }
}

pub(crate) async fn reset_dev_resources_on_target(
    args: &DevOptions,
    repo_real: &Path,
    is_physical_device: bool,
    active_sim_udid: Option<&str>,
    persistent_device_client: Option<&PhysicalAgentLink>,
    dev_tunnel: Option<&mut DevTunnel>,
) -> Result<()> {
    let pair_wait = Duration::from_secs(args.ack_timeout_secs.clamp(1, 20));
    reset_dev_resources_on_target_with_wait(
        args,
        repo_real,
        is_physical_device,
        active_sim_udid,
        persistent_device_client,
        dev_tunnel,
        pair_wait,
    )
    .await
}

async fn reset_dev_resources_on_target_with_wait(
    args: &DevOptions,
    repo_real: &Path,
    is_physical_device: bool,
    active_sim_udid: Option<&str>,
    persistent_device_client: Option<&PhysicalAgentLink>,
    dev_tunnel: Option<&mut DevTunnel>,
    pair_wait: Duration,
) -> Result<()> {
    if let Some(tun) = dev_tunnel {
        reset_dev_resources_over_tunnel(tun, pair_wait).await
    } else if is_physical_device {
        let cli = persistent_device_client
            .context("persistent_device_client unavailable for physical resource reset")?;
        cli.reset_resources()
    } else {
        let tok = crate::hot_reload_cli::resolve_loopback_token(
            args.hot_port,
            Some(repo_real),
            active_sim_udid,
        );
        let port = args.hot_port;
        let receipt = tokio::task::spawn_blocking(move || {
            xcloom_canvas::hot_reload::send_loopback_reset_resources_request_with_token(
                port,
                tok.as_deref(),
            )
        })
        .await
        .context("joining loopback resource reset task")??;
        crate::hot_resource_reload::verify_reset_resources_receipt(&receipt)
    }
}

/// Attempt C-1 incremental resource hot-routing in `xcloom dev` using Direct Engine's
/// `hot-index.json` and `plan_and_build_direct_resource_patch`.
pub(crate) async fn try_handle_dev_resource_changes(
    ctx: DevResourceHotContext<'_>,
    mut dev_tunnel: Option<&mut DevTunnel>,
) -> Result<DevResourceHotOutcome> {
    let DevResourceHotContext {
        args,
        repo_real,
        direct_plat,
        preferred_variant,
        baseline_code_uuid,
        relaunch_pending,
        changes,
        session_modified_resources,
        session_tracked,
        needs_cumulative_repush,
        previous_xcstrings,
        patch_gen,
        is_physical_device,
        active_sim_udid,
        persistent_device_client,
    } = ctx;
    if changes.is_empty() {
        return Ok(DevResourceHotOutcome::NotManagedFallback);
    }
    if relaunch_pending {
        return Ok(DevResourceHotOutcome::RequiresFullRebuild {
            reason: "previous rebuild did not install/relaunch onto the running host; full rebuild and relaunch required".into(),
            blocking: Vec::new(),
            reset_sent: false,
        });
    }
    let Some(baseline_uuid) = baseline_code_uuid.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(DevResourceHotOutcome::NotManagedFallback);
    };
    let work_dir = crate::hot_reload_cli::resolve_active_direct_hot_work_dir_for_platform(
        repo_real,
        preferred_variant,
        Some(direct_plat),
    );
    if !work_dir.join("hot-index.json").is_file() {
        return Ok(DevResourceHotOutcome::NotManagedFallback);
    }

    let effective_changes = if needs_cumulative_repush {
        if !session_tracked || session_modified_resources.is_empty() {
            return Ok(DevResourceHotOutcome::RequiresFullRebuild {
                reason: "previous resource overlay reset requires cumulative repush, but complete session history is unavailable; full rebuild required".into(),
                blocking: Vec::new(),
                reset_sent: true,
            });
        }
        crate::hot_resource_reload::cumulative_session_resource_changes(
            session_modified_resources,
            changes,
        )
    } else {
        changes.to_vec()
    };

    let t0 = Instant::now();
    let work_dir_owned = work_dir.clone();
    let plat_owned = direct_plat.to_string();
    let baseline_owned = baseline_uuid.to_string();
    let changes_owned = effective_changes;
    let prev_xcstrings_owned = previous_xcstrings.clone();
    let plan = tokio::task::spawn_blocking(move || {
        crate::hot_resource_reload::build_direct_resource_patch_from_work_dir(
            &work_dir_owned,
            &plat_owned,
            patch_gen,
            &baseline_owned,
            &changes_owned,
            &prev_xcstrings_owned,
            None,
        )
    })
    .await
    .context("joining direct resource hot-patch builder task")?;

    match plan {
        Ok(DirectResourceHotOutcome::RequiresFullRebuild { blocking }) => {
            let reason = crate::hot_resource_reload::format_blocking_reasons(&blocking);
            Ok(DevResourceHotOutcome::RequiresFullRebuild {
                reason,
                blocking,
                reset_sent: needs_cumulative_repush,
            })
        }
        Ok(DirectResourceHotOutcome::PatchReady {
            mut wire_bundle_bytes,
            mut updated_count,
            mut deleted_count,
            ..
        }) => {
            let build_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let first_push = push_dev_resource_bundle(
                args,
                repo_real,
                is_physical_device,
                active_sim_udid,
                persistent_device_client,
                dev_tunnel.as_deref_mut(),
                &wire_bundle_bytes,
            )
            .await;

            let push_res: Result<(Option<bool>, f64)> = match first_push {
                Ok(DevResourcePushOutcome::Applied { reloaded, push_ms }) => {
                    Ok((reloaded, push_ms))
                }
                Ok(DevResourcePushOutcome::StackFull) => {
                    struct DevTargetTransport<'a> {
                        args: &'a DevOptions,
                        repo_real: &'a Path,
                        is_physical_device: bool,
                        active_sim_udid: Option<&'a str>,
                        persistent_device_client: Option<&'a PhysicalAgentLink>,
                        dev_tunnel: Option<&'a mut DevTunnel>,
                    }
                    impl crate::hot_resource_reload::ResourceStackRecoveryTransport for DevTargetTransport<'_> {
                        type Applied = (Option<bool>, f64);
                        async fn reset_resources(&mut self) -> Result<()> {
                            reset_dev_resources_on_target(
                                self.args,
                                self.repo_real,
                                self.is_physical_device,
                                self.active_sim_udid,
                                self.persistent_device_client,
                                self.dev_tunnel.as_deref_mut(),
                            )
                            .await
                        }
                        async fn push_cumulative(
                            &mut self,
                            wire_bundle_bytes: &[u8],
                        ) -> Result<
                            crate::hot_resource_reload::StackFullPushResult<(Option<bool>, f64)>,
                        > {
                            match push_dev_resource_bundle(
                                self.args,
                                self.repo_real,
                                self.is_physical_device,
                                self.active_sim_udid,
                                self.persistent_device_client,
                                self.dev_tunnel.as_deref_mut(),
                                wire_bundle_bytes,
                            )
                            .await?
                            {
                                DevResourcePushOutcome::Applied { reloaded, push_ms } => {
                                    Ok(crate::hot_resource_reload::StackFullPushResult::Applied((
                                        reloaded, push_ms,
                                    )))
                                }
                                DevResourcePushOutcome::StackFull => {
                                    Ok(crate::hot_resource_reload::StackFullPushResult::StackFull)
                                }
                            }
                        }
                    }
                    let work_dir_c = work_dir.clone();
                    let plat_c = direct_plat.to_string();
                    let base_c = baseline_uuid.to_string();
                    let prev_x_c = previous_xcstrings.clone();
                    let recovery_gen = patch_gen.saturating_add(1);
                    let mut transport = DevTargetTransport {
                        args,
                        repo_real,
                        is_physical_device,
                        active_sim_udid,
                        persistent_device_client,
                        dev_tunnel,
                    };
                    let recovery = crate::hot_resource_reload::recover_from_resource_stack_full(
                        &mut transport,
                        session_tracked,
                        session_modified_resources,
                        changes,
                        |cumulative| async move {
                            tokio::task::spawn_blocking(move || {
                                crate::hot_resource_reload::build_direct_resource_patch_from_work_dir(
                                    &work_dir_c,
                                    &plat_c,
                                    recovery_gen,
                                    &base_c,
                                    &cumulative,
                                    &prev_x_c,
                                    None,
                                )
                            })
                            .await
                            .context("joining cumulative resource recovery builder task")?
                        },
                    )
                    .await;
                    match recovery {
                        crate::hot_resource_reload::StackFullRecoveryOutcome::Recovered {
                            applied: (reloaded, push_ms),
                            wire_bundle_bytes: cum_bytes,
                            updated_count: cum_upd,
                            deleted_count: cum_del,
                        } => {
                            wire_bundle_bytes = cum_bytes;
                            updated_count = cum_upd;
                            deleted_count = cum_del;
                            Ok((reloaded, push_ms))
                        }
                        crate::hot_resource_reload::StackFullRecoveryOutcome::EscalateFullRebuild {
                            reason,
                            blocking,
                            reset_sent,
                        } => {
                            return Ok(DevResourceHotOutcome::RequiresFullRebuild {
                                reason,
                                blocking,
                                reset_sent,
                            });
                        }
                    }
                }
                Err(err) => Err(err),
            };
            let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
            match push_res {
                Ok((reloaded, push_ms)) => {
                    if args.json {
                        crate::emit_json_line(serde_json::to_string_pretty(&json!({
                            "event": "resource_hot_patch",
                            "patch_gen": patch_gen,
                            "succeeded": true,
                            "reloaded": reloaded,
                            "updated_count": updated_count,
                            "deleted_count": deleted_count,
                            "bundle_bytes": wire_bundle_bytes.len(),
                            "build_ms": build_ms,
                            "push_ms": push_ms,
                            "total_ms": total_ms,
                        }))?);
                    } else {
                        println!(
                            "  [RESOURCE HOT-RELOAD v{patch_gen}] {updated_count} updated, {deleted_count} deleted ({} bytes) applied live in {total_ms:.1} ms",
                            wire_bundle_bytes.len()
                        );
                    }
                    Ok(DevResourceHotOutcome::AppliedHot)
                }
                Err(err) => {
                    let msg = format!("{err:#}");
                    if args.json {
                        crate::emit_json_line(serde_json::to_string_pretty(&json!({
                            "event": "resource_hot_patch",
                            "patch_gen": patch_gen,
                            "succeeded": false,
                            "reloaded": false,
                            "error": msg,
                            "total_ms": total_ms,
                        }))?);
                    } else {
                        println!(
                            "  [RESOURCE HOT-RELOAD FAILED v{patch_gen}] patch built ({build_ms:.1} ms) but NOT applied: {msg}"
                        );
                    }
                    Ok(DevResourceHotOutcome::Failed)
                }
            }
        }
        Err(err) => {
            let msg = format!("{err:#}");
            if args.json {
                crate::emit_json_line(serde_json::to_string_pretty(&json!({
                    "event": "resource_hot_patch",
                    "patch_gen": patch_gen,
                    "succeeded": false,
                    "reloaded": false,
                    "error": msg,
                }))?);
            } else {
                println!("  [RESOURCE HOT-RELOAD FAILED v{patch_gen}] {msg}");
            }
            Ok(DevResourceHotOutcome::Failed)
        }
    }
}

type ResourceChangeDigests = BTreeMap<PathBuf, Option<[u8; 32]>>;

struct ResourceRetryState {
    digests: ResourceChangeDigests,
    attempts: u32,
    next_retry_at: Instant,
}

/// Watch-loop state for C-1 incremental resource hot-routing in `xcloom dev`: tracks session-wide
/// modified resources (for `resource_stack_full` cumulative recovery), prior `.xcstrings` snapshots
/// (for fail-closed source-language change checks), and bounded retry backoff on transient errors.
pub(crate) struct DevResourceWatchState {
    pub(crate) xcstrings_contents: BTreeMap<PathBuf, Vec<u8>>,
    pub(crate) session_modified_resources: BTreeMap<PathBuf, bool>,
    pub(crate) needs_cumulative_repush: bool,
    retry_state: Option<ResourceRetryState>,
}

impl DevResourceWatchState {
    pub(crate) fn new(xcstrings_contents: BTreeMap<PathBuf, Vec<u8>>) -> Self {
        Self {
            xcstrings_contents,
            session_modified_resources: BTreeMap::new(),
            needs_cumulative_repush: false,
            retry_state: None,
        }
    }

    pub(crate) fn should_attempt(
        &mut self,
        changes: &[DirectResourceChangeFile],
        current: &BTreeMap<PathBuf, [u8; 32]>,
    ) -> bool {
        if changes.is_empty() {
            self.retry_state = None;
            return false;
        }
        let digests = Self::change_digests(changes, current);
        match &self.retry_state {
            Some(st) if st.digests == digests => {
                st.attempts < 3 && Instant::now() >= st.next_retry_at
            }
            _ => true,
        }
    }

    pub(crate) fn commit_baseline(
        changes: &[DirectResourceChangeFile],
        current: &BTreeMap<PathBuf, [u8; 32]>,
        baseline: &mut BTreeMap<PathBuf, [u8; 32]>,
    ) {
        for ch in changes {
            if let Some(d) = current.get(&ch.path) {
                baseline.insert(ch.path.clone(), *d);
            } else {
                baseline.remove(&ch.path);
            }
        }
    }

    pub(crate) fn record_applied(
        &mut self,
        repo_real: &Path,
        changes: &[DirectResourceChangeFile],
        current: &BTreeMap<PathBuf, [u8; 32]>,
        baseline: &mut BTreeMap<PathBuf, [u8; 32]>,
    ) {
        Self::commit_baseline(changes, current, baseline);
        self.retry_state = None;
        self.needs_cumulative_repush = false;
        for ch in changes {
            self.session_modified_resources
                .insert(ch.path.clone(), ch.is_deletion);
            if ch
                .path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("xcstrings"))
            {
                if ch.is_deletion {
                    self.xcstrings_contents.remove(&ch.path);
                } else if let Ok(bytes) = xcloom_core::fs_safe::read_bounded_regular_bytes(
                    &ch.path,
                    16 * 1024 * 1024,
                    Some(repo_real),
                ) {
                    self.xcstrings_contents.insert(ch.path.clone(), bytes);
                }
            }
        }
    }

    /// Record one failed attempt and return `true` when the 3-attempt retry budget is exhausted.
    pub(crate) fn record_retry(
        &mut self,
        changes: &[DirectResourceChangeFile],
        current: &BTreeMap<PathBuf, [u8; 32]>,
    ) -> bool {
        let digests = Self::change_digests(changes, current);
        let attempts = match &self.retry_state {
            Some(st) if st.digests == digests => st.attempts.saturating_add(1),
            _ => 1,
        };
        let exhausted = attempts >= 3;
        self.retry_state = Some(ResourceRetryState {
            digests,
            attempts,
            next_retry_at: Instant::now() + Duration::from_secs(2),
        });
        exhausted
    }

    /// Record that an overlay reset was attempted without a succeeding cumulative push or rebuild.
    /// Forces any subsequent resource delivery to push the full cumulative session union.
    pub(crate) fn mark_needs_cumulative_repush(&mut self, changes: &[DirectResourceChangeFile]) {
        self.needs_cumulative_repush = true;
        for ch in changes {
            self.session_modified_resources
                .insert(ch.path.clone(), ch.is_deletion);
        }
    }

    pub(crate) fn clear_after_rebuild(
        &mut self,
        changes: &[DirectResourceChangeFile],
        current: &BTreeMap<PathBuf, [u8; 32]>,
        baseline: &mut BTreeMap<PathBuf, [u8; 32]>,
        fresh_xcstrings: BTreeMap<PathBuf, Vec<u8>>,
    ) {
        Self::commit_baseline(changes, current, baseline);
        self.retry_state = None;
        self.needs_cumulative_repush = false;
        self.session_modified_resources.clear();
        self.xcstrings_contents = fresh_xcstrings;
    }

    pub(crate) fn clear_retry(&mut self) {
        self.retry_state = None;
    }

    fn change_digests(
        changes: &[DirectResourceChangeFile],
        current: &BTreeMap<PathBuf, [u8; 32]>,
    ) -> BTreeMap<PathBuf, Option<[u8; 32]>> {
        changes
            .iter()
            .map(|ch| (ch.path.clone(), current.get(&ch.path).copied()))
            .collect()
    }
}

/// Retry post-relaunch overlay clearing under ONE shared deadline across up to 3 attempts so
/// tunnel/loopback retries stay strictly bounded and report failures explicitly.
pub(crate) async fn reset_dev_resources_after_relaunch(
    args: &DevOptions,
    repo_real: &Path,
    is_physical_device: bool,
    active_sim_udid: Option<&str>,
    persistent_device_client: Option<&PhysicalAgentLink>,
    mut dev_tunnel: Option<&mut DevTunnel>,
) -> Result<()> {
    let budget = Duration::from_secs(args.ack_timeout_secs.clamp(2, 8));
    let deadline = Instant::now() + budget;
    let mut last_err = anyhow::anyhow!(
        "post-relaunch resource overlay reset exhausted {} s budget",
        budget.as_secs()
    );
    for _ in 0..3 {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        tokio::time::sleep(remaining.min(Duration::from_millis(350))).await;
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match tokio::time::timeout(
            remaining,
            reset_dev_resources_on_target_with_wait(
                args,
                repo_real,
                is_physical_device,
                active_sim_udid,
                persistent_device_client,
                dev_tunnel.as_deref_mut(),
                remaining,
            ),
        )
        .await
        {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(err)) => last_err = err,
            Err(_) => {
                last_err = anyhow::anyhow!(
                    "post-relaunch resource overlay reset timed out after {} s",
                    budget.as_secs()
                );
                break;
            }
        }
    }
    Err(last_err)
}

pub(crate) fn finalize_dev_resource_rebuild_report(
    rebuild_attempted: bool,
    rebuild_ok: bool,
    rebuild_err_detail: Option<String>,
    install_res: Option<std::result::Result<(), String>>,
    relaunch_res: Option<std::result::Result<(), String>>,
    post_reset_err: Option<String>,
) -> super::dev_tunnel::LayoutRebuildReport {
    let mut report =
        finalize_layout_rebuild_report(rebuild_attempted, rebuild_ok, install_res, relaunch_res);
    if !rebuild_ok && let Some(detail) = rebuild_err_detail {
        report.reason = Some(format!("rebuild failed: {detail}"));
    } else if report.applied
        && let Some(reset_err) = post_reset_err
    {
        report.applied = false;
        report.reason = Some(format!(
            "rebuilt and relaunched, but clearing persisted resource overlay failed ({reset_err}); stale overlays may remain until reset or reinstall"
        ));
    }
    report
}

pub(crate) fn emit_dev_resource_retry_exhausted(
    json_mode: bool,
    patch_gen: u64,
    changes: &[DirectResourceChangeFile],
) -> Result<()> {
    let paths: Vec<String> = changes
        .iter()
        .map(|c| c.path.display().to_string())
        .collect();
    if json_mode {
        crate::emit_json_line(serde_json::to_string_pretty(&json!({
            "event": "resource_hot_patch_exhausted",
            "patch_gen": patch_gen,
            "attempts": 3,
            "files": paths,
            "error": "resource hot-reload failed 3 consecutive times; save again or restart `xcloom dev` for a full rebuild",
        }))?);
    } else {
        println!(
            "  [RESOURCE HOT-RELOAD EXHAUSTED v{patch_gen}] 3 consecutive attempts failed for {}; pausing retries until the next edit (or restart `xcloom dev` for a full rebuild)",
            paths.join(", ")
        );
    }
    Ok(())
}

pub(crate) fn emit_dev_resource_rebuild_event(
    json_mode: bool,
    patch_gen: u64,
    reason: &str,
    blocking: &[BlockingResourceChange],
    report: &super::dev_tunnel::LayoutRebuildReport,
    rebuild_ms: f64,
    replayed_actions: usize,
) -> Result<()> {
    if json_mode {
        crate::emit_json_line(serde_json::to_string_pretty(&json!({
            "event": "resource_full_rebuild",
            "patch_gen": patch_gen,
            "requires_full_rebuild": true,
            "blocking": blocking,
            "reason": reason,
            "succeeded": report.applied,
            "rebuilt": report.rebuilt,
            "installed": report.installed,
            "relaunched": report.relaunched,
            "applied": report.applied,
            "rebuild_reason": report.reason,
            "rebuild_ms": rebuild_ms,
            "replayed_actions": replayed_actions,
        }))?);
    } else if report.applied {
        println!(
            "  [RESOURCE-REBUILD v{patch_gen}] full rebuild required ({reason}) -> rebuilt, reinstalled and relaunched in {rebuild_ms:.1} ms (replayed {replayed_actions} action(s))"
        );
    } else {
        println!(
            "  [RESOURCE-REBUILD v{patch_gen}] full rebuild required ({reason}) -> NOT applied: {}",
            report.reason.as_deref().unwrap_or("unknown")
        );
    }
    Ok(())
}

/// Inputs borrowed from `xcloom dev`'s watch loop to handle one batch of resource edits.
pub(crate) struct DevResourceLoopInputs<'a> {
    pub(crate) args: &'a DevOptions,
    pub(crate) repo_real: &'a Path,
    pub(crate) effective_configuration: Option<String>,
    pub(crate) has_xcode_proj: bool,
    pub(crate) is_physical_device: bool,
    pub(crate) is_tunnel_device: bool,
    pub(crate) is_macos_target: bool,
    pub(crate) dev_lower: &'a str,
    pub(crate) active_sim_udid: Option<&'a str>,
    pub(crate) active_bundle_id: &'a str,
    pub(crate) sdk_opt_ref: Option<&'a Path>,
    pub(crate) physical_signing: Option<&'a keychain_sign::DevPhysicalSigning>,
    pub(crate) tunnel_launch_env: &'a [(String, String)],
    pub(crate) persistent_device_client: Option<&'a PhysicalAgentLink>,
    pub(crate) patch_out_dir: &'a Path,
    pub(crate) changed_resources: &'a [DirectResourceChangeFile],
    pub(crate) changed_xcassets: bool,
    pub(crate) current: &'a BTreeMap<PathBuf, [u8; 32]>,
    pub(crate) patch_gen: u64,
}

/// Dispatch one batch of watched resource edits in `xcloom dev` (incremental `XCLRP1` hot push,
/// bounded retry, fail-closed full rebuild with overlay clearing, or legacy `.xcassets` fallback).
/// Returns `Ok(true)` when a watch event was emitted.
pub(crate) async fn handle_dev_resource_watch_batch(
    inp: DevResourceLoopInputs<'_>,
    resource_watch: &mut DevResourceWatchState,
    baseline: &mut BTreeMap<PathBuf, [u8; 32]>,
    host_baseline: &mut super::dev_loop::DevHostBaselineState,
    built_app_dir: &mut Option<PathBuf>,
    mut dev_tunnel: Option<&mut DevTunnel>,
) -> Result<bool> {
    let direct_plat = if inp.physical_signing.is_some() {
        "ios"
    } else if inp.is_macos_target {
        "macos"
    } else {
        "ios-simulator"
    };
    let preferred_variant = if !inp.args.skip_initial_build {
        Some(
            super::dev_loop::build_dev_local_build_options(
                inp.args,
                inp.repo_real,
                direct_plat,
                inp.effective_configuration.clone(),
                false,
            )
            .effective_build_variant(),
        )
    } else {
        crate::hot_reload_cli::load_hot_session_state(inp.repo_real).and_then(|s| s.build_variant)
    };
    let baseline_uuid_str = host_baseline
        .running_host_uuid
        .as_ref()
        .map(|u| u.as_str().to_string());
    let res_outcome = try_handle_dev_resource_changes(
        DevResourceHotContext {
            args: inp.args,
            repo_real: inp.repo_real,
            direct_plat,
            preferred_variant: preferred_variant.as_ref(),
            baseline_code_uuid: baseline_uuid_str.as_deref(),
            relaunch_pending: host_baseline.relaunch_pending,
            changes: inp.changed_resources,
            session_modified_resources: &resource_watch.session_modified_resources,
            session_tracked: !inp.args.skip_initial_build,
            needs_cumulative_repush: resource_watch.needs_cumulative_repush,
            previous_xcstrings: &resource_watch.xcstrings_contents,
            patch_gen: inp.patch_gen,
            is_physical_device: inp.is_physical_device,
            active_sim_udid: inp.active_sim_udid,
            persistent_device_client: inp.persistent_device_client,
        },
        dev_tunnel.as_deref_mut(),
    )
    .await?;

    match res_outcome {
        DevResourceHotOutcome::AppliedHot => {
            resource_watch.record_applied(
                inp.repo_real,
                inp.changed_resources,
                inp.current,
                baseline,
            );
            Ok(true)
        }
        DevResourceHotOutcome::Failed => {
            if resource_watch.record_retry(inp.changed_resources, inp.current) {
                emit_dev_resource_retry_exhausted(
                    inp.args.json,
                    inp.patch_gen,
                    inp.changed_resources,
                )?;
            }
            Ok(true)
        }
        DevResourceHotOutcome::RequiresFullRebuild {
            reason,
            blocking,
            reset_sent,
        } => {
            let t_reb = Instant::now();
            let rebuild_attempted = !inp.args.skip_initial_build
                && std::env::consts::OS == "macos"
                && inp.has_xcode_proj;
            let (mut rebuild_ok, mut rebuild_err_detail, mut post_reset_err) = (false, None, None);
            let (mut install_res, mut relaunch_res, mut replayed_actions) = (None, None, 0);
            if rebuild_attempted {
                let rebuild_kc = matches!(
                    inp.physical_signing,
                    Some(keychain_sign::DevPhysicalSigning::MacOsKeychain { .. })
                );
                let local_opts = super::dev_loop::build_dev_local_build_options(
                    inp.args,
                    inp.repo_real,
                    direct_plat,
                    inp.effective_configuration.clone(),
                    rebuild_kc,
                );
                match xcloom_worker::run_local_pipeline(local_opts).await {
                    Ok(res) => {
                        rebuild_ok = res["status"].as_str() == Some("succeeded");
                        if !rebuild_ok {
                            rebuild_err_detail = res["error"]
                                .as_str()
                                .or_else(|| res["detail"].as_str())
                                .map(str::to_string);
                        } else if let Some(ap) = res["app_path"].as_str() {
                            let pre_reset_ok = reset_dev_resources_on_target(
                                inp.args,
                                inp.repo_real,
                                inp.is_physical_device,
                                inp.active_sim_udid,
                                inp.persistent_device_client,
                                dev_tunnel.as_deref_mut(),
                            )
                            .await
                            .is_ok();
                            let app_p = PathBuf::from(ap);
                            *built_app_dir = Some(app_p.clone());
                            let outcome = {
                                let ctx = DevAppRelaunchContext {
                                    args: inp.args,
                                    repo_real: inp.repo_real,
                                    is_physical_device: inp.is_physical_device,
                                    is_tunnel_device: inp.is_tunnel_device,
                                    is_macos_target: inp.is_macos_target,
                                    dev_lower: inp.dev_lower,
                                    active_sim_udid: inp.active_sim_udid,
                                    active_bundle_id: inp.active_bundle_id,
                                    sdk_opt_ref: inp.sdk_opt_ref,
                                    physical_signing: inp.physical_signing,
                                    tunnel_launch_env: inp.tunnel_launch_env,
                                    persistent_device_client: inp.persistent_device_client,
                                    dev_tunnel: dev_tunnel.as_deref(),
                                };
                                match (inp.active_sim_udid, inp.active_bundle_id.is_empty()) {
                                    (Some(udid), false) => {
                                        super::dev_loop::delta_install_and_relaunch(
                                            &ctx, udid, &app_p,
                                        )
                                        .await
                                        .0
                                    }
                                    _ => reinstall_and_relaunch_dev_app(&ctx, &app_p).await,
                                }
                            };
                            install_res = outcome.install_res;
                            relaunch_res = outcome.relaunch_res;
                            replayed_actions = outcome.replayed_actions;
                            if !pre_reset_ok
                                && install_res.as_ref().is_some_and(Result::is_ok)
                                && relaunch_res.as_ref().is_some_and(Result::is_ok)
                                && let Err(err) = reset_dev_resources_after_relaunch(
                                    inp.args,
                                    inp.repo_real,
                                    inp.is_physical_device,
                                    inp.active_sim_udid,
                                    inp.persistent_device_client,
                                    dev_tunnel.as_deref_mut(),
                                )
                                .await
                            {
                                post_reset_err = Some(format!("{err:#}"));
                            }
                        }
                    }
                    Err(err) => rebuild_err_detail = Some(format!("{err:#}")),
                }
            }
            let rebuild_ms = t_reb.elapsed().as_secs_f64() * 1000.0;
            let report = finalize_dev_resource_rebuild_report(
                rebuild_attempted,
                rebuild_ok,
                rebuild_err_detail,
                install_res,
                relaunch_res,
                post_reset_err,
            );
            host_baseline.record_rebuild_outcome(
                &report,
                built_app_dir
                    .as_deref()
                    .and_then(crate::hot_reload_cli::resolve_app_or_exec_uuid),
            );
            if report.applied {
                let fresh_xs = snapshot_xcstrings_bytes(inp.repo_real, inp.current);
                resource_watch.clear_after_rebuild(
                    inp.changed_resources,
                    inp.current,
                    baseline,
                    fresh_xs,
                );
                super::dev_loop::refresh_hot_session(
                    inp.repo_real,
                    built_app_dir.as_deref(),
                    crate::hot_reload_cli::HotSessionState::default,
                );
            } else {
                if reset_sent {
                    resource_watch.mark_needs_cumulative_repush(inp.changed_resources);
                }
                if resource_watch.record_retry(inp.changed_resources, inp.current) {
                    emit_dev_resource_retry_exhausted(
                        inp.args.json,
                        inp.patch_gen,
                        inp.changed_resources,
                    )?;
                }
            }
            emit_dev_resource_rebuild_event(
                inp.args.json,
                inp.patch_gen,
                &reason,
                &blocking,
                &report,
                rebuild_ms,
                replayed_actions,
            )?;
            Ok(true)
        }
        DevResourceHotOutcome::NotManagedFallback => {
            DevResourceWatchState::commit_baseline(inp.changed_resources, inp.current, baseline);
            resource_watch.clear_retry();
            if inp.changed_xcassets {
                let catalogs = collect_repo_xcassets(inp.repo_real);
                let ctx = DevAppRelaunchContext {
                    args: inp.args,
                    repo_real: inp.repo_real,
                    is_physical_device: inp.is_physical_device,
                    is_tunnel_device: inp.is_tunnel_device,
                    is_macos_target: inp.is_macos_target,
                    dev_lower: inp.dev_lower,
                    active_sim_udid: inp.active_sim_udid,
                    active_bundle_id: inp.active_bundle_id,
                    sdk_opt_ref: inp.sdk_opt_ref,
                    physical_signing: inp.physical_signing,
                    tunnel_launch_env: inp.tunnel_launch_env,
                    persistent_device_client: inp.persistent_device_client,
                    dev_tunnel: dev_tunnel.as_deref(),
                };
                if handle_dev_xcassets_change(
                    &ctx,
                    &catalogs,
                    built_app_dir.as_deref(),
                    inp.patch_out_dir,
                )
                .await?
                {
                    super::dev_loop::refresh_hot_session(
                        inp.repo_real,
                        built_app_dir.as_deref(),
                        crate::hot_reload_cli::HotSessionState::default,
                    );
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

/// Recompile `.xcassets` into `Assets.car`, reinstall/relaunch on the managed dev target when
/// active (`02-P1-12`), and emit an honest live-apply or relaunch-required status event.
pub(crate) async fn handle_dev_xcassets_change(
    ctx: &DevAppRelaunchContext<'_>,
    catalogs: &[PathBuf],
    built_app_dir: Option<&Path>,
    patch_out_dir: &Path,
) -> Result<bool> {
    if catalogs.is_empty() {
        return Ok(false);
    }
    let fallback_res = patch_out_dir.join("resources");
    let dest = xcassets_car_dest_dir(built_app_dir, ctx.is_macos_target, &fallback_res);
    let Ok(car_res) = compile_xcassets_multi(catalogs, &dest, &CompileXcassetsOptions::default())
    else {
        return Ok(false);
    };
    let outcome = if let (Some(app_p), true) = (built_app_dir, std::env::consts::OS == "macos") {
        reinstall_and_relaunch_dev_app(ctx, app_p).await
    } else {
        DevAppRelaunchOutcome {
            install_res: None,
            relaunch_res: None,
            replayed_actions: 0,
        }
    };
    let report =
        finalize_layout_rebuild_report(true, true, outcome.install_res, outcome.relaunch_res);
    if ctx.args.json {
        crate::emit_json_line(serde_json::to_string_pretty(&json!({
            "event": "xcassets_recompiled",
            "car_path": car_res.car_path,
            "rendition_count": car_res.rendition_count,
            "installed": report.installed,
            "relaunched": report.relaunched,
            "applied": report.applied,
            "requires_relaunch": !report.applied,
            "replayed_actions": outcome.replayed_actions,
            "reason": report.reason,
        }))?);
    } else if report.applied {
        println!(
            "  [ASSETS.CAR] recompiled {} renditions -> {}, reinstalled and relaunched (replayed {} action(s))",
            car_res.rendition_count,
            car_res.car_path.display(),
            outcome.replayed_actions
        );
    } else {
        println!(
            "  [ASSETS.CAR] recompiled {} renditions -> {} (NOT applied live; relaunch required: {})",
            car_res.rendition_count,
            car_res.car_path.display(),
            report
                .reason
                .as_deref()
                .unwrap_or("app not managed by xcloom dev")
        );
    }
    Ok(true)
}

/// Destination directory for compiled `Assets.car` inside a `.app` bundle (macOS uses
/// `Contents/Resources`, iOS uses the `.app` root), or `fallback_dir` when unmanaged (`02-P1-12`).
pub(crate) fn xcassets_car_dest_dir(
    built_app_dir: Option<&Path>,
    is_macos_target: bool,
    fallback_dir: &Path,
) -> PathBuf {
    match built_app_dir {
        Some(app_p) if is_macos_target && app_p.join("Contents").is_dir() => {
            let res = app_p.join("Contents").join("Resources");
            let _ = fs::create_dir_all(&res);
            res
        }
        Some(app_p) => app_p.to_path_buf(),
        None => fallback_dir.to_path_buf(),
    }
}

/// Discover a matching `.dSYM` bundle next to `app_path` for physical-device crash symbolication.
fn discover_dsym_index_for_app(app_path: &Path, app_name: &str) -> Option<DsymIndex> {
    let mut dsyms: Vec<PathBuf> = Vec::new();
    let mut direct = app_path.as_os_str().to_os_string();
    direct.push(".dSYM");
    let direct_path = PathBuf::from(direct);
    if direct_path.is_dir() {
        dsyms.push(direct_path);
    } else if let Some(parent) = app_path.parent() {
        let named = parent.join(format!("{app_name}.app.dSYM"));
        if named.is_dir() {
            dsyms.push(named);
        }
    }
    if dsyms.is_empty() {
        return None;
    }
    Some(DsymIndex::load_paths(&dsyms))
}

/// Filter and symbolicate `.ips` crash reports pulled from a physical device (`02-P1-11`).
///
/// Crucially filters on each report's internal `captured_unix()` timestamp (not local filesystem
/// mtime, which `devicectl device copy` resets to `now`), so pre-existing crashes already on the
/// phone never falsely fail a healthy `xcloom run --device physical --logs` launch.
pub(crate) fn collect_physical_crashes_from_dir(
    dir: &Path,
    bundle_id: &str,
    app_name: &str,
    dsym_index: Option<&DsymIndex>,
    launch_started_unix: u64,
) -> Result<Vec<SymbolicatedCrashSummary>> {
    let headers = discover_crash_reports(&CrashDiscoveryOptions {
        search_dirs: vec![dir.to_path_buf()],
        include_retired: false,
        since_unix: None,
        ..Default::default()
    })?;
    let bid_low = bundle_id.trim().to_ascii_lowercase();
    let app_low = app_name.trim().to_ascii_lowercase();
    // Allow 2s of device/host clock skew while rejecting stale historical reports.
    let cutoff = launch_started_unix.saturating_sub(2);
    let mut out = Vec::new();
    for hdr in headers {
        let report_ts = hdr.captured_unix().unwrap_or(hdr.modified_unix);
        if report_ts < cutoff {
            continue;
        }
        let matches_bid = !bid_low.is_empty()
            && hdr
                .bundle_id
                .as_deref()
                .is_some_and(|b| b.to_ascii_lowercase().contains(&bid_low));
        let matches_app = !app_low.is_empty()
            && (hdr.app_name.to_ascii_lowercase().contains(&app_low)
                || hdr
                    .file_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.to_ascii_lowercase().contains(&app_low)));
        if !matches_bid && !matches_app {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&hdr.file_path) else {
            continue;
        };
        if let Ok(summary) = parse_or_symbolicate_ips_file(&hdr.file_path, &raw, dsym_index) {
            out.push(summary);
        }
    }
    Ok(out)
}

/// Pull `.ips` crash reports from physical device `dev_id` via `devicectl` and return any new
/// crashes matching `bundle_id`/`app_name` captured since `launch_started_unix` (`02-P1-11`).
pub(crate) fn collect_physical_device_crashes(
    dev_id: &str,
    bundle_id: &str,
    app_name: &str,
    app_path: &Path,
    launch_started_unix: u64,
) -> Result<Vec<SymbolicatedCrashSummary>> {
    let tmp = tempfile::tempdir().context("creating temp dir for physical device crash pull")?;
    let _pulled = xcloom_sim::device_pull_crashes(dev_id, tmp.path())
        .with_context(|| format!("pulling crash reports from physical device '{dev_id}'"))?;
    let dsym_idx = discover_dsym_index_for_app(app_path, app_name);
    collect_physical_crashes_from_dir(
        tmp.path(),
        bundle_id,
        app_name,
        dsym_idx.as_ref(),
        launch_started_unix,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn replay_actions_sends_bearer_token_and_rejects_401() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_tok = "dev-replay-secret-99";
        let actions = vec![json!({"op": "tap", "target": "Continue"})];

        // Server enforces fail-closed Bearer auth just like `XCLoomHotAgent`.
        let srv = std::thread::spawn(move || {
            let mut seen_headers = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let authorized = req.contains(&format!("Authorization: Bearer {expected_tok}\r\n"));
                seen_headers.push(req);
                let resp = if authorized {
                    let body = r#"{"ok":true}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    let body = r#"{"ok":false,"error":"unauthorized"}"#;
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = sock.write_all(resp.as_bytes());
            }
            seen_headers
        });

        let unauth_count = replay_actions_to_hot_agent_port_with_token(&actions, port, None);
        assert_eq!(
            unauth_count, 0,
            "401 unauthorized must not count as replayed"
        );

        let auth_count =
            replay_actions_to_hot_agent_port_with_token(&actions, port, Some(expected_tok));
        assert_eq!(auth_count, 1, "authenticated 200 ok must count as replayed");

        let seen = srv.join().unwrap();
        assert!(!seen[0].contains("Authorization: Bearer"));
        assert!(seen[1].contains(&format!("Authorization: Bearer {expected_tok}\r\n")));
    }

    #[test]
    fn build_pure_spm_hot_command_includes_hot_reload_host_flags() {
        let cmd = build_pure_spm_hot_command(Path::new("/tmp/pkg"));
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args.first().map(String::as_str), Some("build"));
        assert!(
            args.iter().any(|a| a == "-enable-implicit-dynamic"),
            "pure SwiftPM rebuild must pass -enable-implicit-dynamic: {args:?}"
        );
        assert!(
            args.iter().any(|a| a == "-enable-private-imports"),
            "pure SwiftPM rebuild must pass -enable-private-imports: {args:?}"
        );
    }

    #[test]
    fn xcassets_dest_dir_uses_contents_resources_for_macos_bundle() {
        let td = tempfile::tempdir().unwrap();
        let mac_app = td.path().join("Demo.app");
        fs::create_dir_all(mac_app.join("Contents/MacOS")).unwrap();
        let ios_app = td.path().join("IosDemo.app");
        fs::create_dir_all(&ios_app).unwrap();
        let fallback = td.path().join("fallback");

        assert_eq!(
            xcassets_car_dest_dir(Some(&mac_app), true, &fallback),
            mac_app.join("Contents/Resources")
        );
        assert_eq!(
            xcassets_car_dest_dir(Some(&ios_app), false, &fallback),
            ios_app
        );
        assert_eq!(xcassets_car_dest_dir(None, false, &fallback), fallback);
    }

    #[test]
    fn physical_crash_collection_filters_stale_ips_by_captured_timestamp_not_mtime() {
        let td = tempfile::tempdir().unwrap();
        let stale_ips = concat!(
            r#"{"app_name":"DemoApp","timestamp":"2020-01-01 00:00:00.00 +0000","app_version":"1.0","bundleID":"com.example.demo"}"#,
            "\n",
            r#"{"procName":"DemoApp","captureTime":"2020-01-01 00:00:00.0000 +0000","exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"},"faultingThread":0,"threads":[{"triggered":true,"frames":[]}]}"#
        );
        let fresh_ips = concat!(
            r#"{"app_name":"DemoApp","timestamp":"2030-06-15 12:00:10.00 +0000","app_version":"1.0","bundleID":"com.example.demo"}"#,
            "\n",
            r#"{"procName":"DemoApp","captureTime":"2030-06-15 12:00:10.0000 +0000","exception":{"type":"EXC_BREAKPOINT","signal":"SIGTRAP"},"faultingThread":0,"threads":[{"triggered":true,"frames":[]}]}"#
        );
        let other_app_ips = concat!(
            r#"{"app_name":"OtherApp","timestamp":"2030-06-15 12:00:12.00 +0000","app_version":"1.0","bundleID":"com.example.other"}"#,
            "\n",
            r#"{"procName":"OtherApp","captureTime":"2030-06-15 12:00:12.0000 +0000","exception":{"type":"EXC_CRASH","signal":"SIGABRT"},"faultingThread":0,"threads":[{"triggered":true,"frames":[]}]}"#
        );
        // All three files have brand-new filesystem mtimes (simulating `devicectl device copy`).
        fs::write(td.path().join("DemoApp-stale.ips"), stale_ips).unwrap();
        fs::write(td.path().join("DemoApp-fresh.ips"), fresh_ips).unwrap();
        fs::write(td.path().join("OtherApp-fresh.ips"), other_app_ips).unwrap();

        // 2030-06-15 12:00:05 UTC = 1907755205
        let launch_started_unix = 1_907_755_205u64;
        let found = collect_physical_crashes_from_dir(
            td.path(),
            "com.example.demo",
            "DemoApp",
            None,
            launch_started_unix,
        )
        .unwrap();
        assert_eq!(
            found.len(),
            1,
            "must ignore stale & other-app crashes: {found:?}"
        );
        assert!(
            found[0].ips_path.ends_with("DemoApp-fresh.ips"),
            "unexpected ips path: {}",
            found[0].ips_path.display()
        );
    }

    #[test]
    fn replay_action_converters_preserve_fields_for_usb_and_tunnel() {
        let act = json!({
            "op": "tap",
            "target": "Sign In",
            "x": 120.5,
            "y": 340.0
        });
        let usb = replay_action_value_to_device_act_request(&act).unwrap();
        assert_eq!(usb.op, "tap");
        assert_eq!(usb.target.as_deref(), Some("Sign In"));
        assert_eq!(usb.x, Some(120.5));
        assert_eq!(usb.y, Some(340.0));
        assert!(!usb.return_tree);

        let tun = replay_action_value_to_tunnel_cmd(&act);
        assert_eq!(tun["cmd"], "act");
        assert_eq!(tun["op"], "tap");
        assert_eq!(tun["target"], "Sign In");
        assert_eq!(tun["returnTree"], false);
    }
}
