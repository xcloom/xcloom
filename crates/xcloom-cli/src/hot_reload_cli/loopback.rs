//! Loopback control protocol for `libXCLoomHotAgent.dylib`, simulator/macOS/device
//! relaunch helpers, and post-reload screenshot + accessibility tree capture.

use super::hot_session::load_hot_session_token;
use super::{HOT_SCREENSHOT_REL_PATH, NO_RUNNING_APP, NO_RUNNING_APP_NEXT_STEP};
use crate::devux;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use xcloom_core::config::ApplePlatform;

/// `simctl launch` environment that inserts `libXCLoomHotAgent.dylib` (compiled and cached for
/// the simulator SDK) into a simulator app, listening on `hot_port`.
pub(crate) fn simulator_hot_agent_env(hot_port: u16) -> Result<Vec<(String, String)>> {
    let (sdk_p, _) = devux::resolve_sdk_and_triple_for_target(false);
    let sdk_ref = (!sdk_p.is_empty()).then(|| Path::new(sdk_p.as_str()));
    devux::prepare_dev_hot_agent_env(ApplePlatform::IosSimulator, sdk_ref, hot_port)
}

/// The simulator a fallback rebuild installs into: `requested` (`--udid` or the session `xcloom
/// run` saved) when it is booted, else the only booted simulator. `Err` is the reason there is no
/// running app to reload, ending with the next step.
pub(crate) fn pick_reload_simulator(
    requested: Option<&str>,
    booted: &[String],
) -> std::result::Result<String, String> {
    let why = match requested.map(str::trim).filter(|u| !u.is_empty()) {
        Some(u) if booted.iter().any(|b| b.eq_ignore_ascii_case(u)) => return Ok(u.to_string()),
        Some(u) => format!("simulator {u} is not booted"),
        None => match booted {
            [only] => return Ok(only.clone()),
            [] => "no simulator is booted".to_string(),
            many => format!(
                "{} simulators are booted and none was started by `xcloom run` here",
                many.len()
            ),
        },
    };
    Err(format!(
        "{NO_RUNNING_APP}{why}\n  {NO_RUNNING_APP_NEXT_STEP}"
    ))
}

pub(super) fn booted_simulator_udids() -> Vec<String> {
    xcloom_sim::boot::list_simulators(false)
        .map(|devs| {
            devs.into_iter()
                .filter(|d| d.is_available && d.state.eq_ignore_ascii_case("Booted"))
                .map(|d| d.udid)
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn resolve_loopback_token(
    port: u16,
    repo_real: Option<&Path>,
    udid: Option<&str>,
) -> Option<String> {
    // An agent this process started has the token it registered: that one is current even when
    // the session file still names the previous launch's.
    if let Some(tok) = xcloom_canvas::lookup_hot_agent_token(port) {
        return Some(tok);
    }
    if let Some(tok) = repo_real.and_then(load_hot_session_token) {
        return Some(tok);
    }
    if let Some(tok) = xcloom_canvas::resolve_hot_agent_token(port) {
        return Some(tok);
    }
    if let Some(sim_udid) = udid.map(str::trim).filter(|s| !s.is_empty())
        && let Ok((_, Some(tok))) =
            xcloom_sim::view_inspector::discover_hot_agent_endpoint(sim_udid, None)
        && !tok.trim().is_empty()
    {
        return Some(tok);
    }
    None
}

/// Parsed receipt returned by `libXCLoomHotAgent.dylib` on `POST /reload`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct LoopbackReloadReceipt {
    pub(crate) ok: bool,
    pub(crate) reload_ms: f64,
    pub(crate) rebound_swift: usize,
    pub(crate) rebound_objc: usize,
    pub(crate) rebound_symbols: usize,
    pub(crate) invalidated_hosting_views: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

/// Deliver a compiled hot-patch `.dylib` to a running `libXCLoomHotAgent.dylib` loopback HTTP server.
#[allow(dead_code)]
pub(crate) fn send_loopback_reload(port: u16, dylib_path: &Path) -> Result<LoopbackReloadReceipt> {
    let tok = resolve_loopback_token(port, None, None);
    send_loopback_reload_with_token(port, dylib_path, tok.as_deref())
}

pub(crate) fn send_loopback_reload_with_token(
    port: u16,
    dylib_path: &Path,
    runner_token: Option<&str>,
) -> Result<LoopbackReloadReceipt> {
    let t0 = Instant::now();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .with_context(|| format!("connecting to XCLoomHotAgent at 127.0.0.1:{port}"))?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;

    let body = serde_json::to_vec(&json!({
        "dylib": dylib_path.to_string_lossy()
    }))?;
    let mut req_head = format!(
        "POST /reload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(tok) = runner_token.map(str::trim).filter(|s| !s.is_empty()) {
        req_head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req_head.push_str("Connection: close\r\n\r\n");
    let mut packet = Vec::with_capacity(req_head.len() + body.len());
    packet.extend_from_slice(req_head.as_bytes());
    packet.extend_from_slice(&body);
    stream.write_all(&packet)?;
    stream.flush()?;

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp)?;
    let val = parse_http_json_body(&resp, "POST /reload")?;
    let ok = val
        .get("ok")
        .and_then(Value::as_bool)
        .ok_or_else(|| anyhow::anyhow!("POST /reload reply missing boolean `ok`: {val}"))?;
    let rebound_swift = val
        .get("rebound_swift")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let rebound_objc = val.get("rebound_objc").and_then(Value::as_u64).unwrap_or(0) as usize;
    let rebound_symbols = val
        .get("rebound_symbols")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(rebound_swift + rebound_objc);
    let invalidated_hosting_views = val
        .get("invalidated_hosting_views")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let error = val.get("error").and_then(Value::as_str).map(String::from);
    Ok(LoopbackReloadReceipt {
        ok,
        reload_ms: val
            .get("reload_ms")
            .and_then(Value::as_f64)
            .unwrap_or_else(|| t0.elapsed().as_secs_f64() * 1000.0),
        rebound_swift,
        rebound_objc,
        rebound_symbols,
        invalidated_hosting_views,
        error,
    })
}

fn parse_http_json_body(resp: &[u8], label: &str) -> Result<Value> {
    let text = String::from_utf8_lossy(resp);
    let Some((_, body)) = text.split_once("\r\n\r\n") else {
        bail!(
            "host reply to {label} has no HTTP body ({} bytes received)",
            resp.len()
        );
    };
    serde_json::from_str(body.trim()).map_err(|e| {
        let snippet: String = body.chars().take(120).collect();
        anyhow::anyhow!("host reply to {label} is not JSON ({e}): {snippet:?}")
    })
}

fn fetch_hot_agent_get_with_token(
    port: u16,
    path: &str,
    runner_token: Option<&str>,
) -> Option<Vec<u8>> {
    if port == 0 {
        return None;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(600)).ok()?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    if let Some(tok) = runner_token.map(str::trim).filter(|s| !s.is_empty()) {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    stream.flush().ok()?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).ok()?;
    let sep = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&resp[..sep]).ok()?;
    if !head.lines().next().unwrap_or("").contains(" 200") {
        return None;
    }
    Some(resp[sep + 4..].to_vec())
}

pub(super) fn extract_visible_text_from_value(val: &Value, out: &mut Vec<String>) {
    if out.len() >= 120 {
        return;
    }
    match val {
        Value::Object(map) => {
            for key in [
                "label", "title", "text", "value", "AXLabel", "AXTitle", "AXValue",
            ] {
                if let Some(s) = map.get(key).and_then(Value::as_str) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty()
                        && trimmed.len() <= 240
                        && !out.iter().any(|existing| existing == trimmed)
                    {
                        out.push(trimmed.to_string());
                        if out.len() >= 120 {
                            return;
                        }
                    }
                }
            }
            for child_key in ["children", "subviews", "elements", "nodes"] {
                if let Some(child) = map.get(child_key) {
                    extract_visible_text_from_value(child, out);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                extract_visible_text_from_value(item, out);
                if out.len() >= 120 {
                    return;
                }
            }
        }
        _ => {}
    }
}

/// Fetch visible UI text from the running `libXCLoomHotAgent.dylib` (`GET /tree`).
#[allow(dead_code)]
pub(crate) fn fetch_hot_agent_visible_text(port: u16) -> Option<Vec<String>> {
    let tok = resolve_loopback_token(port, None, None);
    fetch_hot_agent_visible_text_with_token(port, tok.as_deref())
}

fn fetch_hot_agent_visible_text_with_token(
    port: u16,
    runner_token: Option<&str>,
) -> Option<Vec<String>> {
    let body = fetch_hot_agent_get_with_token(port, "/tree", runner_token)?;
    let val: Value = serde_json::from_slice(&body).ok()?;
    let mut texts = Vec::new();
    extract_visible_text_from_value(&val, &mut texts);
    Some(texts)
}

pub(super) fn resolve_single_booted_sim_udid() -> Option<String> {
    if std::env::consts::OS != "macos" {
        return None;
    }
    let devs = xcloom_sim::boot::list_simulators(false).ok()?;
    let booted: Vec<String> = devs
        .into_iter()
        .filter(|d| d.is_available && d.state.eq_ignore_ascii_case("Booted"))
        .map(|d| d.udid)
        .collect();
    (booted.len() == 1).then(|| booted[0].clone())
}

/// The simulator a capture reads: the given one, else the only booted one, and none at all when
/// the app does not run on a simulator.
pub(crate) fn capture_simulator_udid(
    simulator: bool,
    udid: Option<&str>,
    single_booted: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if !simulator {
        return None;
    }
    udid.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(single_booted)
}

/// The simulator a fallback rebuild installs on and captures: the requested one, else the only
/// booted one, and only when the build is for the simulator.
pub(crate) fn fallback_simulator_udid(
    build_plat: &str,
    requested: Option<&str>,
    single_booted: impl FnOnce() -> Option<String>,
) -> Option<String> {
    capture_simulator_udid(
        build_plat.eq_ignore_ascii_case("ios-simulator"),
        requested,
        single_booted,
    )
}

/// `simulator`: the app runs on a simulator. Otherwise (a local macOS app) only its agent is
/// asked, and no simulator is looked up or captured.
pub(crate) fn capture_screenshot_and_visible_text(
    repo_real: &Path,
    udid: Option<&str>,
    simulator: bool,
    hot_port: u16,
    want_screenshot: bool,
) -> (Option<PathBuf>, Vec<String>) {
    let tok = resolve_loopback_token(hot_port, Some(repo_real), udid);
    let mut visible_text =
        fetch_hot_agent_visible_text_with_token(hot_port, tok.as_deref()).unwrap_or_default();
    let effective_udid = capture_simulator_udid(simulator, udid, resolve_single_booted_sim_udid);

    let mut screenshot_path = None;
    if want_screenshot {
        let out_path = repo_real.join(HOT_SCREENSHOT_REL_PATH);
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Some(ref sim_udid) = effective_udid
            && std::env::consts::OS == "macos"
        {
            let ok = xcloom_core::simctl_runner::SimctlCommand::io_screenshot(sim_udid, &out_path)
                .output()
                .is_ok_and(|o| o.status.success() && out_path.is_file());
            if ok {
                screenshot_path = Some(out_path.clone());
            }
        }
        if screenshot_path.is_none()
            && let Some(png_bytes) =
                fetch_hot_agent_get_with_token(hot_port, "/frame", tok.as_deref())
            && png_bytes.starts_with(b"\x89PNG")
            && fs::write(&out_path, png_bytes).is_ok()
        {
            screenshot_path = Some(out_path);
        }
    }

    if visible_text.is_empty()
        && let Some(ref sim_udid) = effective_udid
        && let Ok(nodes) = xcloom_sim::capture_ui_tree(sim_udid)
        && let Ok(val) = serde_json::to_value(&nodes)
    {
        extract_visible_text_from_value(&val, &mut visible_text);
    }

    (screenshot_path, visible_text)
}

/// Install `app_p` on the physical device (`udid`, else the one connected device) with
/// `devicectl` and launch it; returns the device's identifier.
pub(super) fn install_and_relaunch_on_device(
    udid: Option<&str>,
    app_p: &Path,
    bundle_id: &str,
) -> Result<String> {
    let selector = udid
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .unwrap_or("auto");
    let device = xcloom_sim::resolve_physical_device_id(selector)?;
    xcloom_sim::device_install_app(&device, app_p)?;
    xcloom_sim::device_launch_app_with_env(&device, bundle_id, &[], &[])?;
    Ok(device)
}

/// Terminate any running instance of the macOS `.app` bundle at `app_p` (strictly scoped to its
/// own `Contents/MacOS/` executable path) and relaunch it in the background (`open -g`) with the
/// `libXCLoomHotAgent.dylib` injection environment.
pub(crate) fn relaunch_macos_hot_app(app_p: &Path, hot_port: u16) -> Result<()> {
    let (sdk_p, _) = devux::resolve_sdk_and_triple_for_target(true);
    let sdk_ref = (!sdk_p.is_empty()).then(|| Path::new(sdk_p.as_str()));
    let agent_env = devux::prepare_dev_hot_agent_env(ApplePlatform::MacOs, sdk_ref, hot_port)?;
    let canon_app = fs::canonicalize(app_p).unwrap_or_else(|_| app_p.to_path_buf());
    let macos_bin_dir = canon_app.join("Contents").join("MacOS");
    let pattern = format!("{}/", macos_bin_dir.to_string_lossy());
    if macos_bin_dir.is_dir() && Path::new("/usr/bin/pkill").is_file() {
        let stopped = Command::new("/usr/bin/pkill")
            .args(["-f", &pattern])
            .status()
            .is_ok_and(|s| s.success());
        if stopped {
            std::thread::sleep(Duration::from_millis(120));
        }
    }
    let mut open_cmd = Command::new("/usr/bin/open");
    open_cmd.arg("-g");
    for (k, v) in &agent_env {
        open_cmd.args(["--env", &format!("{k}={v}")]);
    }
    let st = open_cmd
        .arg(&canon_app)
        .status()
        .context("relaunching macOS host .app with libXCLoomHotAgent.dylib")?;
    if !st.success() {
        bail!(
            "/usr/bin/open failed relaunching macOS app {} (exit {st})",
            canon_app.display()
        );
    }
    Ok(())
}
