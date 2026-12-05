//! Post-rebuild Canvas action replay (`01-P0-6`), pure SwiftPM / macOS layout rebuild & relaunch
//! (`01-P1-12`), `.xcassets` live reapply (`02-P1-12`), and physical-device `.ips` crash capture &
//! symbolication (`02-P1-11`) helpers for `xcloom dev` and `xcloom run`.

use super::dev_tunnel::{finalize_layout_rebuild_report, DevTunnel};
use super::keychain_sign;
use super::{
    infer_swift_module_name, physical_device_selector, prepare_dev_hot_agent_env, DevOptions,
};
use anyhow::{Context, Result};
use serde_json::{json, Map, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use xcloom_canvas::{hot_reload_host_flags, CanvasWorkspace};
use xcloom_car::{compile_xcassets_multi, CompileXcassetsOptions};
use xcloom_core::config::ApplePlatform;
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
