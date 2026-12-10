//! macOS on-demand compiler cache, app container discovery, and detached `--inspect` launcher
//! for `libxcloom_view_inspector.dylib`.

use super::{
    ViewInspectorDiscovery, ViewInspectorEndpoint, ViewInspectorLaunchReceipt,
    HOT_AGENT_DISCOVERY_FILENAME, VIEW_INSPECTOR_DISCOVERY_FILENAME, XCLOOM_VIEW_INSPECTOR_OBJC,
};
use crate::lease::is_pid_alive;
use crate::runtime_launch::{
    build_simctl_launch_env, ensure_cached_ios_simulator_objc_dylib,
    get_simulator_app_data_container, parse_simctl_launched_pid, CompiledSimDylib,
    SimInstrumentedLaunchSpec,
};
use crate::tree::invalidate_tree_cache;
use crate::udid::SimUdid;
use anyhow::{bail, Result};
use rand::TryRng;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};
use xcloom_core::config::home_dir;

const VIEW_INSPECTOR_FRAMEWORKS: &[&str] = &["Foundation", "CoreGraphics", "UIKit"];

static CACHED_VIEW_INSPECTOR: OnceLock<CompiledSimDylib> = OnceLock::new();

pub(super) fn default_view_inspector_cache_dir() -> PathBuf {
    xcloom_core::cache_root::home_state_dir().join("sim-inspector")
}

pub(super) fn ensure_view_inspector_dylib_in_dir(cache_dir: &Path) -> Result<CompiledSimDylib> {
    ensure_cached_ios_simulator_objc_dylib(
        cache_dir,
        "xcloom_view_inspector",
        XCLOOM_VIEW_INSPECTOR_OBJC,
        VIEW_INSPECTOR_FRAMEWORKS,
    )
}

pub(super) fn ensure_view_inspector_dylib() -> Result<CompiledSimDylib> {
    if let Some(existing) = CACHED_VIEW_INSPECTOR.get()
        && existing.path.is_file()
    {
        return Ok(existing.clone());
    }
    let compiled = ensure_view_inspector_dylib_in_dir(&default_view_inspector_cache_dir())?;
    let _ = CACHED_VIEW_INSPECTOR.set(compiled.clone());
    Ok(compiled)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ActiveInspectorState {
    udid: String,
    bundle_id: String,
    pid: u32,
    port: u16,
    socket_path: String,
    token: String,
}

fn active_state_path(udid: &SimUdid) -> PathBuf {
    default_view_inspector_cache_dir().join(format!("active-{}.json", udid.as_str()))
}

fn generate_inspector_token() -> String {
    let mut bytes = [0u8; 24];
    rand::rngs::SysRng
        .try_fill_bytes(&mut bytes)
        .expect("OS CSPRNG failed");
    hex::encode(bytes)
}

fn save_active_state(udid: &SimUdid, state: &ActiveInspectorState) -> Result<()> {
    let path = active_state_path(udid);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let payload = serde_json::to_vec(state)?;
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(&payload)?;
    f.sync_all()?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, &path)?;
    Ok(())
}

pub(super) fn clear_active_inspector_state(raw_udid: &str) {
    if let Ok(udid) = SimUdid::parse(raw_udid) {
        let _ = fs::remove_file(active_state_path(&udid));
    }
}

pub(super) fn discover_view_inspector_endpoint(
    raw_udid: &str,
    bundle_id: Option<&str>,
) -> Result<(ViewInspectorEndpoint, Option<String>)> {
    let udid = SimUdid::parse(raw_udid)?;

    // Fast path: check cached per-UDID active inspector state (carries auth token too).
    if let Ok(raw) = fs::read(active_state_path(&udid))
        && let Ok(st) = serde_json::from_slice::<ActiveInspectorState>(&raw)
    {
        let bundle_ok = bundle_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none_or(|b| st.bundle_id.eq_ignore_ascii_case(b));
        if bundle_ok && st.pid > 0 && is_pid_alive(st.pid) {
            let disc = ViewInspectorDiscovery {
                pid: st.pid,
                port: st.port,
                socket_path: st.socket_path,
                bundle_id: st.bundle_id,
                token: (!st.token.is_empty()).then(|| st.token.clone()),
            };
            if let Ok(ep) = disc.to_endpoint() {
                return Ok((ep, (!st.token.is_empty()).then_some(st.token)));
            }
        }
    }

    if let Some(bid) = bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
        let data_dir = get_simulator_app_data_container(udid.as_str(), bid)?;
        let disc_path = data_dir.join("tmp").join(VIEW_INSPECTOR_DISCOVERY_FILENAME);
        let disc = ViewInspectorDiscovery::from_json_file(&disc_path)?;
        if disc.pid > 0 && !is_pid_alive(disc.pid) {
            bail!(
                "view inspector record for '{bid}' on {udid} references exited pid {}",
                disc.pid
            );
        }
        return Ok((disc.to_endpoint()?, None));
    }

    // Only scan app containers when no explicit active-state record exists for an uninspected launch.
    if active_state_path(&udid).exists() {
        bail!("active view inspector for {udid} is no longer running");
    }

    let apps_root = home_dir()
        .join("Library/Developer/CoreSimulator/Devices")
        .join(udid.as_str())
        .join("data/Containers/Data/Application");
    if !apps_root.is_dir() {
        bail!("no simulator Application data containers found for {udid}");
    }
    let mut best: Option<(std::time::SystemTime, ViewInspectorDiscovery)> = None;
    for entry in fs::read_dir(&apps_root)?.flatten() {
        let candidate = entry
            .path()
            .join("tmp")
            .join(VIEW_INSPECTOR_DISCOVERY_FILENAME);
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        let Ok(mtime) = meta.modified() else {
            continue;
        };
        let Ok(disc) = ViewInspectorDiscovery::from_json_file(&candidate) else {
            continue;
        };
        if disc.pid == 0 || !is_pid_alive(disc.pid) {
            continue;
        }
        if best.as_ref().is_none_or(|(prev_t, _)| mtime > *prev_t) {
            best = Some((mtime, disc));
        }
    }
    let Some((_, disc)) = best else {
        bail!(
            "no active view inspector found on {udid} (launch app with `xcloom sim launch --inspect`)"
        );
    };
    Ok((disc.to_endpoint()?, None))
}

/// Discover an active `libXCLoomHotAgent.dylib` endpoint inside any running app container on `udid`
/// (or via an explicit `XCLOOM_HOT_PORT` environment variable).
pub(super) fn discover_hot_agent_endpoint(
    raw_udid: &str,
    bundle_id: Option<&str>,
) -> Result<(ViewInspectorEndpoint, Option<String>)> {
    let udid = SimUdid::parse(raw_udid)?;
    let runner_tok = std::env::var("XCLOOM_RUNNER_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(bid) = bundle_id.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(data_dir) = get_simulator_app_data_container(udid.as_str(), bid)
    {
        let p = data_dir.join("tmp").join(HOT_AGENT_DISCOVERY_FILENAME);
        if let Ok(disc) = ViewInspectorDiscovery::from_json_file(&p)
            && disc.pid > 0
            && is_pid_alive(disc.pid)
            && let Ok(ep) = disc.to_endpoint()
        {
            let tok = disc
                .token
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or(runner_tok);
            return Ok((ep, tok));
        }
    }

    let apps_root = home_dir()
        .join("Library/Developer/CoreSimulator/Devices")
        .join(udid.as_str())
        .join("data/Containers/Data/Application");
    if apps_root.is_dir() {
        let mut best: Option<(std::time::SystemTime, ViewInspectorDiscovery)> = None;
        if let Ok(rd) = fs::read_dir(&apps_root) {
            for entry in rd.flatten() {
                let candidate = entry.path().join("tmp").join(HOT_AGENT_DISCOVERY_FILENAME);
                let Ok(meta) = fs::metadata(&candidate) else {
                    continue;
                };
                let Ok(mtime) = meta.modified() else {
                    continue;
                };
                let Ok(disc) = ViewInspectorDiscovery::from_json_file(&candidate) else {
                    continue;
                };
                if disc.pid == 0 || !is_pid_alive(disc.pid) {
                    continue;
                }
                if let Some(bid) = bundle_id.map(str::trim).filter(|s| !s.is_empty())
                    && !disc.bundle_id.is_empty()
                    && !disc.bundle_id.eq_ignore_ascii_case(bid)
                {
                    continue;
                }
                if best.as_ref().is_none_or(|(prev_t, _)| mtime > *prev_t) {
                    best = Some((mtime, disc));
                }
            }
        }
        if let Some((_, disc)) = best {
            let tok = disc
                .token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or(runner_tok);
            return Ok((disc.to_endpoint()?, tok));
        }
    }

    if let Ok(raw_port) = std::env::var("XCLOOM_HOT_PORT")
        && let Ok(port) = raw_port.trim().parse::<u16>()
        && port > 0
    {
        return Ok((ViewInspectorEndpoint::TcpLoopback(port), runner_tok));
    }

    bail!("no active XCLoomHotAgent endpoint found on {udid}")
}

pub(super) fn launch_app_with_view_inspector(
    raw_udid: &str,
    bundle_id: &str,
    args: &[String],
    terminate_existing: bool,
    requested_port: Option<u16>,
) -> Result<ViewInspectorLaunchReceipt> {
    let udid = SimUdid::parse(raw_udid)?;
    let bid = bundle_id.trim();
    if bid.is_empty() {
        bail!("bundle_id must not be empty for --inspect launch");
    }

    let compiled = ensure_view_inspector_dylib()?;
    let token = generate_inspector_token();
    let ready_dir = default_view_inspector_cache_dir();
    fs::create_dir_all(&ready_dir)?;
    let ready_file = ready_dir.join(format!(
        "ready-{}-{}.json",
        udid.as_str(),
        std::process::id()
    ));
    let _ = fs::remove_file(&ready_file);

    // Keep Unix socket path short (< 100 bytes) inside temp_dir so `sun_path` never overflows.
    let sock_path = std::env::temp_dir().join(format!(
        "xcloom-insp-{}.sock",
        udid.as_str()[..8].to_ascii_lowercase()
    ));
    let _ = fs::remove_file(&sock_path);

    let mut spec = SimInstrumentedLaunchSpec {
        dylib_paths: vec![compiled.path.clone()],
        ..Default::default()
    };
    spec.extra_env
        .insert("XCLOOM_INSPECTOR_TOKEN".to_string(), token.clone());
    spec.extra_env.insert(
        "XCLOOM_INSPECTOR_READY_FILE".to_string(),
        ready_file.to_string_lossy().into_owned(),
    );
    spec.extra_env.insert(
        "XCLOOM_INSPECTOR_SOCK".to_string(),
        sock_path.to_string_lossy().into_owned(),
    );
    if let Some(p) = requested_port {
        spec.extra_env
            .insert("XCLOOM_INSPECTOR_PORT".to_string(), p.to_string());
    }
    let simctl_env = build_simctl_launch_env(&spec)?;

    if terminate_existing
        && crate::terminate_sim_app_if_running(udid.as_str(), bid).unwrap_or(false)
    {
        thread::sleep(Duration::from_millis(crate::TERMINATE_SETTLE_MS));
    }

    // Same bounded retry as plain launches: only the transient ESRCH race right after a
    // terminate is retried; hard failures (not installed, bad args) fail on the first attempt.
    let launch_res = crate::retry_transient_simctl_launch(
        crate::TRANSIENT_LAUNCH_ESRCH_BACKOFF_MS,
        |_attempt| {
            let out = Command::new("/usr/bin/xcrun")
                .args(["simctl", "launch", udid.as_str(), bid])
                .args(args)
                .envs(&simctl_env)
                .output()
                .map_err(|e| format!("launching {bid} with view inspector on {udid}: {e}"))?;
            if out.status.success() {
                Ok(String::from_utf8_lossy(&out.stdout).into_owned())
            } else {
                Err(format!(
                    "simctl launch {bid} (--inspect) failed on {udid}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        },
        thread::sleep,
    );
    let stdout_text = match launch_res {
        Ok(text) => text,
        Err(err) => {
            let _ = fs::remove_file(&ready_file);
            return Err(err);
        }
    };
    invalidate_tree_cache(udid.as_str());

    let launched_pid = parse_simctl_launched_pid(&stdout_text, bid);

    // Wait up to 4s for the in-process inspector constructor to publish its bound endpoint.
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut discovery: Option<ViewInspectorDiscovery> = None;
    while Instant::now() < deadline {
        if let Ok(d) = ViewInspectorDiscovery::from_json_file(&ready_file) {
            discovery = Some(d);
            break;
        }
        if let Ok(data_dir) = get_simulator_app_data_container(udid.as_str(), bid) {
            let p = data_dir.join("tmp").join(VIEW_INSPECTOR_DISCOVERY_FILENAME);
            if let Ok(d) = ViewInspectorDiscovery::from_json_file(&p)
                && launched_pid.is_none_or(|lp| d.pid == lp)
                && d.pid > 0
                && is_pid_alive(d.pid)
            {
                discovery = Some(d);
                break;
            }
        }
        thread::sleep(Duration::from_millis(35));
    }
    let _ = fs::remove_file(&ready_file);

    let (inspector_ready, pid, port, socket_path_str) = match discovery {
        Some(d) => {
            let _ = save_active_state(
                &udid,
                &ActiveInspectorState {
                    udid: udid.to_string(),
                    bundle_id: bid.to_string(),
                    pid: d.pid,
                    port: d.port,
                    socket_path: d.socket_path.clone(),
                    token: token.clone(),
                },
            );
            (
                true,
                Some(d.pid),
                Some(d.port).filter(|&p| p > 0),
                d.socket_path,
            )
        }
        None => (false, launched_pid, None, String::new()),
    };

    Ok(ViewInspectorLaunchReceipt {
        udid: udid.to_string(),
        bundle_id: bid.to_string(),
        pid,
        dylib_path: compiled.path,
        inspector_ready,
        port,
        socket_path: (!socket_path_str.is_empty()).then_some(socket_path_str),
        note: if inspector_ready {
            "view inspector dylib active (localhost/Unix socket, per-launch token)".to_string()
        } else {
            "app launched, but DYLD_INSERT_LIBRARIES did not initialize inspector (system/Apple-signed apps ignore DYLD_INSERT_LIBRARIES; use on Simulator Debug builds)".to_string()
        },
    })
}
