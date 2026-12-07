//! Physical iOS device (`xcloom device`) and macOS accessibility (`xcloom macos-ui`) handlers.

use crate::args::{
    DeviceActArgs, DeviceRunnerArgs, DeviceRunnerAttachArgs, DeviceRunnerSub, DeviceScreenshotArgs,
    DeviceSub, DeviceSwipeArgs, DeviceTapArgs, DeviceTreeArgs, DeviceTypeArgs, ExportRunnerArgs,
    MacosUiScreenshotArgs, MacosUiSub, MacosUiTapArgs, MacosUiTreeArgs, MacosUiTypeArgs,
};
use crate::output::Output;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::fs;
use xcloom_sim::physical_device::managed_runner::{
    ensure_runner_client, runner_status, running_runner_client, serve_runner, start_runner,
    stop_runner, RunnerReport, RunnerStore, SupervisorLauncher,
};
use xcloom_sim::physical_device::swipe_coords_in_viewport;
use xcloom_sim::{
    device_install_app, device_launch_app, device_pull_crashes, device_terminate_app,
    export_xctest_runner_project, list_physical_devices, macos_capture_ui_tree,
    macos_screenshot_window, macos_tap, macos_type_text, render_compact_ui_tree, DeviceActRequest,
    DeviceLaunchReceipt, DeviceRunnerClient, ExportedRunnerProject, MacOsTarget,
};
use xcloom_sym::DsymIndex;

pub(crate) mod tunnel_ctl;

pub(crate) fn resolve_macos_target_arg(
    bundle: &str,
    pid: Option<i32>,
    fallback: &str,
) -> Result<MacOsTarget> {
    if let Some(p) = pid {
        return Ok(MacOsTarget::from_pid(p));
    }
    if !bundle.trim().is_empty() {
        return MacOsTarget::parse(bundle.trim());
    }
    if !fallback.trim().is_empty() {
        return MacOsTarget::parse(fallback.trim());
    }
    bail!("pass --bundle <bundle_id> or --pid <pid>")
}

pub(crate) fn run_macos_ui_sub(sub: MacosUiSub, out: Output) -> Result<()> {
    match sub {
        MacosUiSub::Tree(a) => {
            let MacosUiTreeArgs {
                bundle,
                pid,
                target_app,
                json: as_json,
            } = *a;
            let as_json = out.json_with(as_json);
            let tgt = resolve_macos_target_arg(&bundle, pid, &target_app)?;
            let snap = macos_capture_ui_tree(&tgt)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&snap)?);
            } else {
                print!("{}", render_compact_ui_tree(&snap));
            }
        }
        MacosUiSub::Tap(a) => {
            let MacosUiTapArgs {
                selector,
                bundle,
                pid,
                app,
                json: as_json,
            } = *a;
            let tgt = resolve_macos_target_arg(&bundle, pid, &app)?;
            let detail = macos_tap(&tgt, &selector)?;
            out.emit_or(
                as_json,
                &json!({
                    "ok": true,
                    "op": "tap",
                    "selector": selector,
                    "detail": detail,
                }),
                || println!("{detail}"),
            )?;
        }
        MacosUiSub::Type(a) => {
            let MacosUiTypeArgs {
                text,
                selector,
                confirm,
                bundle,
                pid,
                app,
                json: as_json,
            } = *a;
            let tgt = resolve_macos_target_arg(&bundle, pid, &app)?;
            let detail = macos_type_text(&tgt, selector.as_deref(), &text, confirm)?;
            out.emit_or(
                as_json,
                &json!({
                    "ok": true,
                    "op": "type",
                    "selector": selector,
                    "confirm": confirm,
                    "detail": detail,
                }),
                || println!("{detail}"),
            )?;
        }
        MacosUiSub::Screenshot(a) => {
            let MacosUiScreenshotArgs {
                out: out_path,
                bundle,
                pid,
                app,
                json: as_json,
            } = *a;
            let tgt = resolve_macos_target_arg(&bundle, pid, &app)?;
            let bytes = macos_screenshot_window(&tgt, &out_path)?;
            out.emit_or(
                as_json,
                &json!({
                    "ok": true,
                    "path": out_path,
                    "bytes": bytes,
                }),
                || {
                    println!(
                        "xcloom macos-ui screenshot: {} ({:.1} KB)",
                        out_path.display(),
                        bytes as f64 / 1024.0
                    );
                },
            )?;
        }
    }
    Ok(())
}

pub(crate) async fn run_device_sub(sub: DeviceSub, out: Output) -> Result<()> {
    match sub {
        DeviceSub::List { json: as_json } => {
            let as_json = out.json_with(as_json);
            let devs = list_physical_devices()?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&devs)?);
            } else if devs.is_empty() {
                println!("xcloom device list: 0 physical devices connected");
            } else {
                for d in devs {
                    println!(
                        "{:<24}  {:<18}  iOS {:<8}  {:<8}  {} ({})",
                        d.name, d.model, d.os_version, d.transport, d.udid, d.pairing_state
                    );
                }
            }
        }
        DeviceSub::Install {
            app_path,
            device,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let rec = device_install_app(&device, &app_path)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&rec)?);
            } else {
                println!(
                    "xcloom device install: installed {} on {}",
                    rec.bundle_id, rec.device
                );
            }
        }
        DeviceSub::Launch {
            bundle_id,
            device,
            json: as_json,
            args,
        } => {
            let as_json = out.json_with(as_json);
            let mut rec = device_launch_app(&device, &bundle_id, &args)?;
            attach_active_managed_runner(&RunnerStore::default_location(), &mut rec, &args);
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&rec)?);
            } else {
                let runner_note = if rec.runner_attached == Some(true) {
                    " (runner attached)"
                } else {
                    ""
                };
                println!(
                    "xcloom device launch: {} running on {} (pid={:?}){runner_note}",
                    rec.bundle_id, rec.device, rec.pid
                );
                if let Some(ref err) = rec.runner_attach_error {
                    eprintln!(
                        "xcloom device launch: note: could not attach running XCLoomDeviceRunner to {}: {err}",
                        rec.bundle_id
                    );
                }
            }
        }
        DeviceSub::Terminate {
            bundle_id,
            device,
            json: as_json,
        } => {
            let detail = device_terminate_app(&device, &bundle_id)?;
            out.emit_or(
                as_json,
                &json!({
                    "ok": true,
                    "device": device,
                    "bundle_id": bundle_id,
                    "detail": detail,
                }),
                || println!("{detail}"),
            )?;
        }
        DeviceSub::Crashes {
            out_dir,
            device,
            dsym,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let pulled = device_pull_crashes(&device, &out_dir)?;
            if let Some(ref dsym_p) = dsym {
                let idx = DsymIndex::load(dsym_p)?;
                let mut symbolicated = Vec::new();
                for p in &pulled {
                    if let Ok(raw) = fs::read_to_string(p)
                        && let Ok(cr) = idx.symbolicate_ips_crash(&raw)
                    {
                        symbolicated.push(cr);
                    }
                }
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&json!({
                        "files": pulled,
                        "symbolicated": symbolicated,
                    }))?);
                } else {
                    println!(
                        "xcloom device crashes: pulled {} file(s), symbolicated {}",
                        pulled.len(),
                        symbolicated.len()
                    );
                }
            } else if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&pulled)?);
            } else {
                println!(
                    "xcloom device crashes: pulled {} crash file(s) into {}",
                    pulled.len(),
                    out_dir.display()
                );
            }
        }
        DeviceSub::Runner { sub } => run_device_runner_sub(sub, out)?,
        DeviceSub::Tree(a) => {
            let DeviceTreeArgs {
                runner,
                json: as_json,
            } = *a;
            let as_json = out.json_with(as_json);
            if let Some(topts) = tunnel_ctl::TunnelDeviceOptions::from_runner_args(&runner) {
                tunnel_ctl::run_tunnel_tree(&topts, as_json).await?;
                return Ok(());
            }
            let client = runner_client(&runner)?;
            let resp = client.act(&DeviceActRequest {
                op: "tree".into(),
                target: None,
                x: None,
                y: None,
                to_x: None,
                to_y: None,
                duration_secs: None,
                text: None,
                button: None,
                return_tree: true,
                include_screenshot: false,
            })?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&resp)?);
            } else if let Some(ref ct) = resp.compact_tree {
                print!("{ct}");
            } else {
                println!("{}", resp.detail);
            }
        }
        DeviceSub::Tap(a) => {
            let DeviceTapArgs {
                target,
                runner,
                no_tree,
                json: as_json,
            } = *a;
            let as_json = out.json_with(as_json);
            if let Some(topts) = tunnel_ctl::TunnelDeviceOptions::from_runner_args(&runner) {
                let cmd = tunnel_ctl::build_tunnel_tap_cmd(&target, no_tree);
                tunnel_ctl::run_tunnel_act(&topts, "tap", cmd, None, as_json).await?;
                return Ok(());
            }
            let client = runner_client(&runner)?;
            let (tgt, px, py) = parse_device_tap_target(Some(&target), None, None);
            let resp = client.act(&DeviceActRequest {
                op: "tap".into(),
                target: tgt,
                x: px,
                y: py,
                to_x: None,
                to_y: None,
                duration_secs: None,
                text: None,
                button: None,
                return_tree: !no_tree,
                include_screenshot: false,
            })?;
            print_device_act_response(&resp, as_json)?;
        }
        DeviceSub::Type(a) => {
            let DeviceTypeArgs {
                text,
                target,
                runner,
                no_tree,
                json: as_json,
            } = *a;
            let as_json = out.json_with(as_json);
            if let Some(topts) = tunnel_ctl::TunnelDeviceOptions::from_runner_args(&runner) {
                let cmd = tunnel_ctl::build_tunnel_type_cmd(&text, target.as_deref(), no_tree);
                tunnel_ctl::run_tunnel_act(&topts, "type", cmd, None, as_json).await?;
                return Ok(());
            }
            let client = runner_client(&runner)?;
            let resp = device_type_text(&client, target, text, !no_tree, false)?;
            print_device_act_response(&resp, as_json)?;
        }
        DeviceSub::Swipe(a) => {
            let DeviceSwipeArgs {
                direction,
                distance,
                runner,
                no_tree,
                json: as_json,
            } = *a;
            let as_json = out.json_with(as_json);
            if let Some(topts) = tunnel_ctl::TunnelDeviceOptions::from_runner_args(&runner) {
                let cmd = tunnel_ctl::build_tunnel_swipe_cmd(&direction, distance, no_tree);
                tunnel_ctl::run_tunnel_act(&topts, "swipe", cmd, None, as_json).await?;
                return Ok(());
            }
            let client = runner_client(&runner)?;
            let (sx, sy, ex, ey) = device_swipe_coords(&client, &direction, distance)?;
            let resp = client.act(&DeviceActRequest {
                op: "swipe".into(),
                target: None,
                x: Some(sx),
                y: Some(sy),
                to_x: Some(ex),
                to_y: Some(ey),
                duration_secs: None,
                text: None,
                button: None,
                return_tree: !no_tree,
                include_screenshot: false,
            })?;
            print_device_act_response(&resp, as_json)?;
        }
        DeviceSub::Screenshot(a) => {
            let DeviceScreenshotArgs {
                out: out_path,
                runner,
                json: as_json,
            } = *a;
            let as_json = out.json_with(as_json);
            if let Some(topts) = tunnel_ctl::TunnelDeviceOptions::from_runner_args(&runner) {
                tunnel_ctl::run_tunnel_screenshot(&topts, &out_path, as_json).await?;
                return Ok(());
            }
            let client = runner_client(&runner)?;
            let shot = client.screenshot()?;
            if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out_path, &shot.png_bytes)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&json!({
                    "path": out_path,
                    "bytes": shot.png_bytes.len(),
                    "is_wireframe_fallback": shot.is_wireframe_fallback,
                    "fallback_reason": shot.fallback_reason,
                }))?);
            } else {
                let wf = if shot.is_wireframe_fallback {
                    " [wireframe fallback]"
                } else {
                    ""
                };
                println!(
                    "xcloom device screenshot: wrote {} ({} bytes){wf}",
                    out_path.display(),
                    shot.png_bytes.len()
                );
            }
        }
        DeviceSub::Act(a) => {
            let as_json = out.json_with(a.json);
            if let Some(topts) = tunnel_ctl::TunnelDeviceOptions::from_runner_args(&a.runner) {
                let cmd = tunnel_ctl::build_tunnel_act_cmd(&a);
                tunnel_ctl::run_tunnel_act(
                    &topts,
                    &a.op,
                    cmd,
                    a.screenshot_out.as_deref(),
                    as_json,
                )
                .await?;
                return Ok(());
            }
            let DeviceActArgs {
                op,
                runner,
                target,
                x,
                y,
                to_x,
                to_y,
                duration_secs,
                text,
                button,
                no_tree,
                screenshot_out,
                json: _,
            } = *a;
            let client = runner_client(&runner)?;
            let resp = client.act(&DeviceActRequest {
                op,
                target,
                x,
                y,
                to_x,
                to_y,
                duration_secs,
                text,
                button,
                return_tree: !no_tree,
                include_screenshot: screenshot_out.is_some(),
            })?;
            if let Some(ref out_p) = screenshot_out {
                resp.write_screenshot(out_p)?;
            }
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&resp)?);
            } else {
                print_device_act_response(&resp, false)?;
            }
        }
        DeviceSub::ExportAgent {
            out_dir,
            format,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let as_package = match format.trim().to_ascii_lowercase().as_str() {
                "spm" | "package" | "swiftpm" => true,
                "file" | "swift" => false,
                other => anyhow::bail!("unknown --format '{other}' (expected spm | file)"),
            };
            let exp = xcloom_sim::export_device_hot_agent(&out_dir, as_package)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&exp)?);
            } else {
                println!(
                    "xcloom device export-agent: wrote {}",
                    exp.swift_path.display()
                );
                if as_package {
                    println!(
                        "  1. Xcode > File > Add Package Dependencies > Add Local... > {} ; link `XCLoomHotAgent` to the app target",
                        exp.root_dir.display()
                    );
                } else {
                    println!("  1. Add {} to the app target", exp.swift_path.display());
                }
                println!("  2. In the app (Debug only):");
                println!("       #if DEBUG");
                if as_package {
                    println!("       import XCLoomHotAgent");
                }
                println!("       // at launch:   XCLoomHotAgent.shared.start()");
                println!("       // deep links:  .onOpenURL {{ XCLoomHotAgent.shared.handlePairingURL($0) }}");
                println!("       #endif");
                println!("  3. Build Debug with an Apple Development certificate for a registered device, then run");
                println!("     `xcloom dev --device tunnel` (it launches the app with the pairing environment).");
            }
        }
        DeviceSub::ExportRunner {
            opts,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let exp = export_runner(&opts)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&exp)?);
            } else {
                println!(
                    "xcloom device export-runner: wrote {}",
                    exp.xcodeproj_path.display()
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn print_device_act_response(
    resp: &xcloom_sim::DeviceActResponse,
    as_json: bool,
) -> Result<()> {
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(resp)?);
    } else {
        let settled = resp
            .layout_ms
            .map(|ms| format!(", layout {ms:.1} ms"))
            .unwrap_or_default();
        println!(
            "xcloom device {}: {} in {:.1} ms{settled} (pipelined={})",
            resp.op, resp.detail, resp.roundtrip_ms, resp.used_pipelined_endpoint
        );
        if let Some(ref ct) = resp.compact_tree {
            print!("{ct}");
        }
    }
    Ok(())
}

/// The supervisor `device runner start` launches: this executable's hidden
/// `device runner serve --state <file>`.
fn supervisor_launcher() -> Result<SupervisorLauncher> {
    Ok(SupervisorLauncher {
        program: std::env::current_exe()?,
        args: ["device", "runner", "serve", "--state"]
            .map(String::from)
            .to_vec(),
    })
}

/// The runner the device UI commands talk to: the one at `--port` when given, otherwise the
/// managed runner for `--device` (started when none is running). When `--bundle-id` is set,
/// ensures the runner is attached to that target app via `POST /wda/apps/launch`.
pub(crate) fn runner_client(args: &DeviceRunnerArgs) -> Result<DeviceRunnerClient> {
    runner_client_in_store(args, &RunnerStore::default_location())
}

pub(crate) fn runner_client_in_store(
    args: &DeviceRunnerArgs,
    store: &RunnerStore,
) -> Result<DeviceRunnerClient> {
    if let Some(port) = args.port {
        let host = args.host.as_deref().unwrap_or("127.0.0.1");
        let mut client = DeviceRunnerClient::new(host, port);
        if let Some(ledger) = store.kill_ledger() {
            // A runner the user started: which device it drives is not known here, so its app
            // launches are recorded without a device and match any device.
            client = client.with_kill_ledger(ledger, "");
        }
        if let Some(raw_bid) = args.bundle_id.as_deref() {
            client.ensure_app_attached(raw_bid)?;
        }
        return Ok(client);
    }
    if args.host.is_some() {
        bail!("--host needs --port: it names a runner you started yourself");
    }
    ensure_runner_client(store, &args.to_start_options(), &supervisor_launcher()?)
}

/// Launch and attach the runner to `bundle_id` via `POST /wda/apps/launch`.
pub(crate) fn attach_runner_app_in_store(
    bundle_id: &str,
    app_args: &[String],
    runner: &DeviceRunnerArgs,
    store: &RunnerStore,
) -> Result<Value> {
    let bid = bundle_id.trim();
    if bid.is_empty() {
        return Err(crate::output::CliError::err(
            "usage_error",
            "bundle_id must not be empty",
        ));
    }
    let mut base_runner = runner.clone();
    base_runner.bundle_id = None;
    let client = runner_client_in_store(&base_runner, store)?;
    let detail = client.launch_app(bid, app_args)?;
    Ok(json!({
        "ok": true,
        "bundle_id": bid,
        "arguments": app_args,
        "detail": detail,
    }))
}

/// When a managed runner is already running for `rec.device`, notify it via `POST /wda/apps/launch`
/// so subsequent `device tree`/`tap`/`type`/`swipe`/`screenshot`/`act` commands inspect the
/// launched app instead of SpringBoard. Never starts a new runner when none is running.
pub(crate) fn attach_active_managed_runner(
    store: &RunnerStore,
    rec: &mut DeviceLaunchReceipt,
    app_args: &[String],
) {
    let Ok(Some(client)) = running_runner_client(store, &rec.device) else {
        return;
    };
    match client.launch_app(&rec.bundle_id, app_args) {
        Ok(_) => {
            rec.runner_attached = Some(true);
        }
        Err(err) => {
            rec.runner_attached = Some(false);
            rec.runner_attach_error = Some(format!("{err:#}"));
        }
    }
}

/// `device runner start|stop|status` as a report (shared with MCP `runner_*` actions).
pub(crate) fn device_runner_report(sub: &DeviceRunnerSub) -> Result<RunnerReport> {
    let store = RunnerStore::default_location();
    match sub {
        DeviceRunnerSub::Start(a) => start_runner(
            &store,
            &a.opts.to_options_with_bundle_id(a.bundle_id.clone()),
            &supervisor_launcher()?,
        ),
        DeviceRunnerSub::Stop { device, .. } => stop_runner(&store, device),
        DeviceRunnerSub::Status { device, .. } => runner_status(&store, device),
        DeviceRunnerSub::Attach(_) => {
            bail!("`device runner attach` uses `attach_runner_app_in_store`")
        }
        DeviceRunnerSub::Serve { .. } => bail!("`device runner serve` is not a report"),
    }
}

fn run_device_runner_sub(sub: DeviceRunnerSub, out: Output) -> Result<()> {
    match sub {
        DeviceRunnerSub::Serve { state } => {
            let code = serve_runner(&state)?;
            std::process::exit(code);
        }
        DeviceRunnerSub::Attach(a) => {
            let DeviceRunnerAttachArgs {
                bundle_id,
                start,
                host,
                port,
                json: as_json,
                args,
            } = *a;
            let runner = DeviceRunnerArgs {
                start,
                bundle_id: None,
                host,
                port,
                ..Default::default()
            };
            let val = attach_runner_app_in_store(
                &bundle_id,
                &args,
                &runner,
                &RunnerStore::default_location(),
            )?;
            out.emit_or(as_json, &val, || {
                println!(
                    "xcloom device runner attach: {}",
                    val["detail"].as_str().unwrap_or("ok")
                );
            })?;
            return Ok(());
        }
        other => {
            let sub_json = match &other {
                DeviceRunnerSub::Start(a) => a.json,
                DeviceRunnerSub::Stop { json, .. } | DeviceRunnerSub::Status { json, .. } => *json,
                DeviceRunnerSub::Attach(_) | DeviceRunnerSub::Serve { .. } => false,
            };
            let as_json = out.json_with(sub_json);
            let report = device_runner_report(&other)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                let mut line = format!("xcloom device runner: {}", report.state);
                if let (Some(udid), Some(port)) = (&report.udid, report.local_port) {
                    line.push_str(&format!(" on {udid}, forwarded at 127.0.0.1:{port}"));
                }
                if let Some(bid) = report
                    .runner
                    .as_ref()
                    .and_then(|r| r.active_bundle_id.as_deref())
                {
                    line.push_str(&format!(" (app: {bid})"));
                }
                if report.reused {
                    line.push_str(" (already running)");
                }
                if let Some(reason) = &report.reason {
                    line.push_str(&format!(": {reason}"));
                }
                println!("{line}");
            }
            if matches!(other, DeviceRunnerSub::Status { .. }) && !report.is_running() {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

/// `device export-runner` / MCP `export_runner`.
pub(crate) fn export_runner(opts: &ExportRunnerArgs) -> Result<ExportedRunnerProject> {
    export_xctest_runner_project(&opts.out_dir, &opts.bundle_id_prefix, &opts.team_id)
}

/// Taps `target` first when given (failing if that tap was not performed), then types `text`.
pub(crate) fn device_type_text(
    client: &DeviceRunnerClient,
    target: Option<String>,
    text: String,
    return_tree: bool,
    include_screenshot: bool,
) -> Result<xcloom_sim::DeviceActResponse> {
    if let Some(sel) = target.as_deref().filter(|s| !s.is_empty()) {
        let (tgt, px, py) = parse_device_tap_target(Some(sel), None, None);
        client
            .act(&DeviceActRequest {
                op: "tap".into(),
                target: tgt,
                x: px,
                y: py,
                to_x: None,
                to_y: None,
                duration_secs: None,
                text: None,
                button: None,
                return_tree: false,
                include_screenshot: false,
            })?
            .require_ok("focusing the text field before typing")?;
    }
    client.act(&DeviceActRequest {
        op: "type".into(),
        target,
        x: None,
        y: None,
        to_x: None,
        to_y: None,
        duration_secs: None,
        text: Some(text),
        button: None,
        return_tree,
        include_screenshot,
    })
}

pub(crate) fn parse_device_tap_target(
    target: Option<&str>,
    explicit_x: Option<f64>,
    explicit_y: Option<f64>,
) -> (Option<String>, Option<f64>, Option<f64>) {
    if explicit_x.is_some() && explicit_y.is_some() {
        return (target.map(String::from), explicit_x, explicit_y);
    }
    if let Some(raw) = target {
        if let Some((lx, ly)) = raw.split_once(',')
            && let (Ok(px), Ok(py)) = (lx.trim().parse::<f64>(), ly.trim().parse::<f64>())
            && px.is_finite()
            && py.is_finite()
        {
            return (None, Some(px), Some(py));
        }
        return (Some(raw.to_string()), None, None);
    }
    (None, explicit_x, explicit_y)
}

/// Swipe points through the center of the screen size reported by the last UI tree read from
/// this runner. Without one the screen size is unknown and the swipe is refused.
pub(crate) fn device_swipe_coords(
    client: &DeviceRunnerClient,
    direction: &str,
    distance: f64,
) -> Result<(f64, f64, f64, f64)> {
    let (w, h) = client.last_viewport().ok_or_else(|| {
        anyhow::anyhow!(
            "the device screen size is unknown because no UI tree has been read from this runner \
             yet; run `xcloom device tree` first or pass start and end coordinates"
        )
    })?;
    swipe_coords_in_viewport(direction, distance, w, h)
}

#[cfg(test)]
mod tests;
