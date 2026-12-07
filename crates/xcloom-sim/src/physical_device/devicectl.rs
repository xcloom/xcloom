//! `xcrun devicectl` device listing, install, launch, terminate and crash-log copy.
//!
//! Every `devicectl` run goes through [`Devicectl`], which runs it in its own process group with
//! a time limit ([`xcloom_core::process_guard::output_within`]): a device that stops answering
//! fails the call instead of hanging it, and the whole `devicectl` process tree is killed.
//!
//! Every app process this host ends on a device (`device process terminate`, and a launch with
//! `--terminate-existing`) is written to the device kill ledger
//! ([`xcloom_core::device_kill_ledger`]), so the app's next launch does not report it as a crash.

use super::{DeviceInstallReceipt, DeviceLaunchReceipt, PhysicalDevice};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};
use xcloom_core::device_kill_ledger;
use xcloom_core::process_guard::output_within;

/// Limit for `devicectl` queries (list devices, processes, apps, files) and process control.
const QUERY_TIMEOUT: Duration = Duration::from_secs(60);
/// Limit for `devicectl device install app`, which copies the whole bundle to the device.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(600);
/// Limit for one `devicectl device copy from`.
const COPY_TIMEOUT: Duration = Duration::from_secs(120);

/// How `devicectl` is run: the `xcrun` binary, an optional cap on every time limit, and the
/// device kill ledger app terminations are written to (none: not recorded).
pub(crate) struct Devicectl {
    xcrun: PathBuf,
    cap: Option<Duration>,
    kill_ledger: Option<PathBuf>,
}

impl Devicectl {
    /// `/usr/bin/xcrun devicectl`, which needs macOS with Xcode 15 or later.
    pub(crate) fn system() -> Result<Self> {
        if !cfg!(target_os = "macos") {
            bail!(
                "Apple physical device control (`xcrun devicectl`) requires macOS with Xcode 15+"
            );
        }
        Ok(Self {
            xcrun: PathBuf::from("/usr/bin/xcrun"),
            cap: None,
            kill_ledger: device_kill_ledger::default_path_if_enabled(),
        })
    }

    /// A stand-in `xcrun` and a cap on every limit, recording no kills (tests).
    #[cfg(test)]
    pub(crate) fn with_program(xcrun: impl Into<PathBuf>, cap: Duration) -> Self {
        Self {
            xcrun: xcrun.into(),
            cap: Some(cap),
            kill_ledger: None,
        }
    }

    /// Record app terminations in the ledger at `path` (tests).
    #[cfg(test)]
    pub(crate) fn with_kill_ledger(mut self, path: impl Into<PathBuf>) -> Self {
        self.kill_ledger = Some(path.into());
        self
    }

    /// Note that this host ended `bundle_id` on `dev_id` at `at_ms`; never fails.
    fn record_kill(&self, dev_id: &str, bundle_id: &str, at_ms: u64) {
        if let Some(path) = &self.kill_ledger {
            device_kill_ledger::record_or_warn(path, dev_id, bundle_id, at_ms);
        }
    }

    fn limit(&self, default: Duration) -> Duration {
        self.cap.map_or(default, |c| c.min(default))
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.xcrun);
        cmd.arg("devicectl");
        cmd
    }

    /// Runs `cmd` (built from [`Self::command`]) within `limit`, killing its process group on
    /// timeout.
    fn run(&self, cmd: Command, limit: Duration, what: &str) -> Result<Output> {
        output_within(cmd, self.limit(limit), true, what)
    }

    /// `xcrun devicectl <args> --json-output -`, decoded; a non-zero exit is an error carrying
    /// devicectl's own message.
    fn json(&self, args: &[&str], limit: Duration) -> Result<Value> {
        let mut cmd = self.command();
        cmd.args(args).args(["--json-output", "-"]);
        let label = format!(
            "xcrun devicectl {}",
            args.iter().take(3).copied().collect::<Vec<_>>().join(" ")
        );
        let out = self.run(cmd, limit, &label)?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if let Ok(err_json) = serde_json::from_slice::<Value>(&out.stdout)
                && let Some(msg) = err_json
                    .pointer("/error/userInfo/NSLocalizedDescription/string")
                    .or_else(|| err_json.pointer("/error/localizedDescription"))
                    .and_then(|v| v.as_str())
            {
                bail!("devicectl failed: {msg}");
            }
            bail!("devicectl failed: {}", stderr.trim());
        }
        serde_json::from_slice(&out.stdout).context("decoding devicectl JSON stdout")
    }

    fn list_devices(&self) -> Result<Vec<PhysicalDevice>> {
        self.list_devices_within(QUERY_TIMEOUT)
    }

    fn list_devices_within(&self, limit: Duration) -> Result<Vec<PhysicalDevice>> {
        let v = self.json(&["list", "devices"], limit)?;
        parse_devicectl_devices_json(&v.to_string())
    }

    fn resolve_device(&self, device_query: &str) -> Result<String> {
        let devs = self.list_devices()?;
        select_physical_device_id_from_list(&devs, device_query)
    }
}

fn str_or<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for &seg in path {
        cur = cur.get(seg)?;
    }
    cur.as_str().filter(|s| !s.trim().is_empty())
}

fn str_or_int_string(v: &Value, path: &[&str]) -> Option<String> {
    let mut cur = v;
    for &seg in path {
        cur = cur.get(seg)?;
    }
    if let Some(s) = cur.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        return Some(s.to_string());
    }
    cur.as_u64().map(|n| n.to_string())
}

fn normalize_devicectl_transport(raw_transport: Option<&str>, raw_tunnel: Option<&str>) -> String {
    let tun_low = raw_tunnel.unwrap_or("").trim().to_ascii_lowercase();
    let tr_low = raw_transport.unwrap_or("").trim().to_ascii_lowercase();

    if matches!(tun_low.as_str(), "unavailable" | "unpaired") {
        return "unavailable".to_string();
    }
    match tr_low.as_str() {
        "wired" | "usb" => return "wired".to_string(),
        "localnetwork" | "wifi" | "wi-fi" | "wireless" | "network" => {
            return "localNetwork".to_string();
        }
        "unavailable" => return "unavailable".to_string(),
        _ => {}
    }
    match tun_low.as_str() {
        "connected" | "connecting" => "connected".to_string(),
        "disconnected" => "unavailable".to_string(),
        "" => {
            if tr_low.is_empty() {
                "unknown".to_string()
            } else {
                raw_transport.unwrap().trim().to_string()
            }
        }
        _ => raw_tunnel.unwrap().trim().to_string(),
    }
}

/// Parse `xcrun devicectl list devices --json-output -` across Xcode 15, 16, 26, and 27+ schemas
/// (`hardwareProperties` / `deviceProperties` / `connectionProperties` AND nested `properties.{hardware,software,connection,state}`),
/// normalizing USB (`wired`) vs Wi-Fi (`localNetwork`) vs offline (`unavailable`) transport states and strictly filtering to physical devices!
pub fn parse_devicectl_devices_json(raw_json: &str) -> Result<Vec<PhysicalDevice>> {
    let cleaned = raw_json.trim_start_matches('\u{feff}').trim();
    let root: Value =
        serde_json::from_str(cleaned).context("parsing xcrun devicectl JSON output")?;
    let arr = root
        .pointer("/result/devices")
        .and_then(|d| d.as_array())
        .or_else(|| root.get("devices").and_then(|d| d.as_array()))
        .or_else(|| root.as_array())
        .ok_or_else(|| anyhow::anyhow!("devicectl JSON missing result.devices array"))?;

    let mut out = Vec::new();
    for item in arr {
        if item
            .pointer("/hardwareProperties/isSimulator")
            .or_else(|| item.pointer("/properties/hardware/isSimulator"))
            .and_then(|v| v.as_bool())
            == Some(true)
        {
            continue;
        }
        let reality = str_or(item, &["properties", "hardware", "reality"])
            .or_else(|| str_or(item, &["hardwareProperties", "reality"]))
            .or_else(|| str_or(item, &["reality"]))
            .unwrap_or("physical");
        if !reality.eq_ignore_ascii_case("physical") {
            continue;
        }

        let coredevice_id = str_or(item, &["identifier"])
            .or_else(|| str_or(item, &["coreDeviceIdentifier"]))
            .unwrap_or("")
            .to_string();
        let udid = str_or(item, &["properties", "hardware", "udid"])
            .or_else(|| str_or(item, &["hardwareProperties", "udid"]))
            .or_else(|| str_or(item, &["udid"]))
            .map(str::to_string)
            .or_else(|| str_or_int_string(item, &["properties", "hardware", "ecid"]))
            .or_else(|| str_or_int_string(item, &["hardwareProperties", "ecid"]))
            .unwrap_or_else(|| coredevice_id.clone());
        if udid.is_empty() && coredevice_id.is_empty() {
            continue;
        }

        let name = str_or(item, &["properties", "state", "name"])
            .or_else(|| str_or(item, &["deviceProperties", "name"]))
            .or_else(|| str_or(item, &["properties", "device", "name"]))
            .or_else(|| str_or(item, &["name"]))
            .unwrap_or("Apple Device")
            .to_string();

        let model = str_or(item, &["properties", "hardware", "marketingName"])
            .or_else(|| str_or(item, &["hardwareProperties", "marketingName"]))
            .or_else(|| str_or(item, &["properties", "hardware", "productType"]))
            .or_else(|| str_or(item, &["hardwareProperties", "productType"]))
            .or_else(|| str_or(item, &["properties", "hardware", "deviceType"]))
            .or_else(|| str_or(item, &["hardwareProperties", "deviceType"]))
            .unwrap_or("Unknown")
            .to_string();

        let os_version = str_or(item, &["properties", "software", "osVersionNumber"])
            .or_else(|| str_or(item, &["deviceProperties", "osVersionNumber"]))
            .or_else(|| str_or(item, &["properties", "device", "osVersionNumber"]))
            .or_else(|| str_or(item, &["osVersion"]))
            .unwrap_or("")
            .to_string();

        let raw_transport = str_or(item, &["connectionProperties", "transportType"])
            .or_else(|| str_or(item, &["properties", "connection", "transportType"]))
            .or_else(|| str_or(item, &["connectionProperties", "localHostConnectionType"]));
        let raw_tunnel = str_or(item, &["connectionProperties", "tunnelState"])
            .or_else(|| str_or(item, &["properties", "connection", "tunnelState"]))
            .or_else(|| str_or(item, &["properties", "connection", "state"]));
        let transport = normalize_devicectl_transport(raw_transport, raw_tunnel);

        let pairing_state = str_or(item, &["properties", "connection", "pairingState"])
            .or_else(|| str_or(item, &["connectionProperties", "pairingState"]))
            .or_else(|| str_or(item, &["pairingState"]))
            .unwrap_or("unknown")
            .to_string();

        out.push(PhysicalDevice {
            udid,
            coredevice_id,
            name,
            model,
            os_version,
            transport,
            pairing_state,
        });
    }

    out.sort_by(|a, b| {
        let rank = |t: &str| match t {
            "wired" => 0,
            "localNetwork" | "connected" => 1,
            "unavailable" => 3,
            _ => 2,
        };
        rank(&a.transport)
            .cmp(&rank(&b.transport))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(out)
}

/// Pure, deterministic physical-device selector over an already-parsed `PhysicalDevice` list.
/// Treats `""`, `"auto"`, `"connected"`, `"first"`, `"any"`, `"default"`, and `"physical"`
/// (case-insensitive) identically via paired/reachable discovery rather than passing `--device auto`!
pub fn select_physical_device_id_from_list(
    devs: &[PhysicalDevice],
    device_query: &str,
) -> Result<String> {
    let q = device_query.trim();
    if q.is_empty()
        || q.eq_ignore_ascii_case("auto")
        || q.eq_ignore_ascii_case("connected")
        || q.eq_ignore_ascii_case("first")
        || q.eq_ignore_ascii_case("any")
        || q.eq_ignore_ascii_case("default")
        || q.eq_ignore_ascii_case("physical")
    {
        if let Some(d) = devs
            .iter()
            .find(|d| d.pairing_state == "paired" && d.transport != "unavailable")
            .or_else(|| devs.iter().find(|d| d.transport != "unavailable"))
            .or_else(|| devs.first())
        {
            return Ok(d.udid.clone());
        }
        bail!("no physical Apple devices detected via `xcrun devicectl list devices`");
    }
    if let Some(exact) = devs.iter().find(|d| {
        d.udid.eq_ignore_ascii_case(q)
            || d.coredevice_id.eq_ignore_ascii_case(q)
            || d.name.eq_ignore_ascii_case(q)
    }) {
        return Ok(exact.udid.clone());
    }
    let q_low = q.to_ascii_lowercase();
    if let Some(sub) = devs
        .iter()
        .find(|d| d.name.to_ascii_lowercase().contains(&q_low))
    {
        return Ok(sub.udid.clone());
    }
    // Allow raw ECID / serial / DNS identifier supported natively by `devicectl --device`
    Ok(q.to_string())
}

pub fn list_physical_devices() -> Result<Vec<PhysicalDevice>> {
    Devicectl::system()?.list_devices()
}

/// [`list_physical_devices`], with `devicectl` killed after `limit`.
pub fn list_physical_devices_within(limit: Duration) -> Result<Vec<PhysicalDevice>> {
    Devicectl::system()?.list_devices_within(limit)
}

pub fn resolve_physical_device_id(device_query: &str) -> Result<String> {
    Devicectl::system()?.resolve_device(device_query)
}

pub fn device_install_app(device: &str, app_path: &Path) -> Result<DeviceInstallReceipt> {
    let dc = Devicectl::system()?;
    let dev_id = dc.resolve_device(device)?;
    let app_str = app_path.to_string_lossy();
    let v = dc.json(
        &["device", "install", "app", "--device", &dev_id, &app_str],
        INSTALL_TIMEOUT,
    )?;
    let first = v
        .pointer("/result/installedApplications/0")
        .unwrap_or(&Value::Null);
    Ok(DeviceInstallReceipt {
        device: dev_id,
        bundle_id: first["bundleID"].as_str().unwrap_or("").to_string(),
        installation_url: first["installationURL"].as_str().unwrap_or("").to_string(),
        launch_services_id: first["launchServicesIdentifier"]
            .as_str()
            .unwrap_or("")
            .to_string(),
    })
}

pub fn device_launch_app(
    device: &str,
    bundle_id: &str,
    args: &[String],
) -> Result<DeviceLaunchReceipt> {
    device_launch_app_with_env(device, bundle_id, args, &[])
}

/// Build `xcrun devicectl device process launch ...` passing `env` to the launched app.
///
/// `devicectl` forwards caller variables prefixed with `DEVICECTL_CHILD_` to the app (see
/// `xcrun devicectl device process launch --help`); using that instead of
/// `--environment-variables '<json>'` keeps secrets (room token, pair secret, runner token) out
/// of the process argument list visible to other local users via `ps`.
///
/// The command adds nothing the caller did not pass: an agent token must come from the caller,
/// which also uses it to talk to the agent (see [`super::agent_launch_env`]).
pub fn build_devicectl_launch_command(
    dev_id: &str,
    bundle_id: &str,
    args: &[String],
    env: &[(String, String)],
) -> Command {
    let mut cmd = Command::new("/usr/bin/xcrun");
    add_launch_args(&mut cmd, dev_id, bundle_id, args, env);
    cmd
}

fn add_launch_args(
    cmd: &mut Command,
    dev_id: &str,
    bundle_id: &str,
    args: &[String],
    env: &[(String, String)],
) {
    cmd.args([
        "devicectl",
        "device",
        "process",
        "launch",
        "--terminate-existing",
        "--activate",
        "--device",
        dev_id,
        "--json-output",
        "-",
        bundle_id,
    ]);
    if !args.is_empty() {
        cmd.arg("--");
        cmd.args(args);
    }
    for (k, v) in env {
        let key = k.strip_prefix("DEVICECTL_CHILD_").unwrap_or(k);
        cmd.env(format!("DEVICECTL_CHILD_{key}"), v);
    }
}

/// Launch an installed app on a physical device with extra environment variables (e.g. the
/// `XCLOOM_*` tunnel pairing configuration consumed by `XCLoomHotAgent.shared.start()`).
pub fn device_launch_app_with_env(
    device: &str,
    bundle_id: &str,
    args: &[String],
    env: &[(String, String)],
) -> Result<DeviceLaunchReceipt> {
    launch_with(&Devicectl::system()?, device, bundle_id, args, env)
}

pub(crate) fn launch_with(
    dc: &Devicectl,
    device: &str,
    bundle_id: &str,
    args: &[String],
    env: &[(String, String)],
) -> Result<DeviceLaunchReceipt> {
    let dev_id = dc.resolve_device(device)?;
    // `--terminate-existing` ends a running instance first. Whether one runs is not checked (that
    // would cost two more devicectl round trips per launch), so the kill is recorded every time.
    // Because the classifier matches a kill only near the previous process's last heartbeat (or
    // across the launch window if it never became active), a relaunch after an older silent exit
    // still reports that exit; only one that died right before this launch is suppressed.
    let started = Instant::now();
    dc.record_kill(&dev_id, bundle_id, device_kill_ledger::now_ms());
    let mut cmd = Command::new(&dc.xcrun);
    add_launch_args(&mut cmd, &dev_id, bundle_id, args, env);
    let out = dc.run(cmd, QUERY_TIMEOUT, "xcrun devicectl device process launch")?;
    if !out.status.success() {
        bail!(
            "devicectl launch {bundle_id} on {dev_id} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    if started.elapsed() >= Duration::from_secs(2) {
        // CoreDevice tunnel setup can take several seconds while the old instance keeps ticking;
        // record the post-tunnel completion time too so it stays inside the classifier window.
        dc.record_kill(&dev_id, bundle_id, device_kill_ledger::now_ms());
    }
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    let proc_obj = v.pointer("/result/process").unwrap_or(&Value::Null);
    Ok(DeviceLaunchReceipt {
        device: dev_id,
        bundle_id: bundle_id.to_string(),
        pid: proc_obj["processIdentifier"].as_u64().map(|p| p as u32),
        executable: proc_obj["executable"].as_str().unwrap_or("").to_string(),
        runner_attached: None,
        runner_attach_error: None,
    })
}

fn file_url_path(raw: &str) -> &str {
    raw.strip_prefix("file://").unwrap_or(raw)
}

/// `(bundle identifier, bundle directory with a trailing '/')` of each installed app in
/// `devicectl device info apps` output.
fn installed_app_dirs(apps_json: Option<&str>) -> Vec<(String, String)> {
    let Some(av) = apps_json.and_then(|aj| serde_json::from_str::<Value>(aj).ok()) else {
        return Vec::new();
    };
    av.pointer("/result/apps")
        .and_then(|a| a.as_array())
        .into_iter()
        .flatten()
        .filter_map(|app| {
            let bid = app["bundleIdentifier"].as_str()?.trim();
            let dir = file_url_path(app["url"].as_str()?).trim_end_matches('/');
            (!bid.is_empty() && !dir.is_empty()).then(|| (bid.to_string(), format!("{dir}/")))
        })
        .collect()
}

/// A running process in `devicectl device info processes` output.
struct DeviceProcess<'a> {
    pid: u32,
    bundle_id: Option<&'a str>,
    executable: &'a str,
}

fn running_processes(pv: &Value) -> Vec<DeviceProcess<'_>> {
    pv.pointer("/result/runningProcesses")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
        .filter_map(|p| {
            Some(DeviceProcess {
                pid: u32::try_from(p["processIdentifier"].as_u64()?).ok()?,
                bundle_id: p["bundleIdentifier"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                executable: p["executable"].as_str().map(file_url_path).unwrap_or(""),
            })
        })
        .collect()
}

/// The bundle identifier of `p`: the one devicectl reports, else the installed app whose bundle
/// directory holds its executable (longest matching prefix, so nested extensions beat host apps).
fn process_bundle_id<'a>(p: &DeviceProcess<'a>, apps: &'a [(String, String)]) -> Option<&'a str> {
    p.bundle_id.or_else(|| {
        (!p.executable.is_empty())
            .then(|| {
                apps.iter()
                    .filter(|(_, dir)| p.executable.starts_with(dir.as_str()))
                    .max_by_key(|(_, dir)| dir.len())
                    .map(|(bid, _)| bid.as_str())
            })
            .flatten()
    })
}

/// Running device PIDs of the app whose bundle identifier is exactly `bundle_id`.
///
/// A process matches when devicectl reports that bundle identifier for it, or when its
/// executable lies inside the installed bundle directory of that app (from
/// `devicectl device info apps`). Executable names are never compared, so another app whose
/// binary shares the last component of the bundle identifier is left alone.
pub fn find_matching_device_pids(
    processes_json: &str,
    apps_json: Option<&str>,
    bundle_id: &str,
) -> Vec<u32> {
    let mut apps = installed_app_dirs(apps_json);
    apps.retain(|(bid, _)| bid == bundle_id);
    let Ok(pv) = serde_json::from_str::<Value>(processes_json) else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for p in running_processes(&pv) {
        let matched = p.bundle_id == Some(bundle_id)
            || (!p.executable.is_empty()
                && apps
                    .iter()
                    .any(|(_, dir)| p.executable.starts_with(dir.as_str())));
        if matched && !pids.contains(&p.pid) {
            pids.push(p.pid);
        }
    }
    pids
}

/// The bundle identifier of device process `pid`, matched the same way as
/// [`find_matching_device_pids`]; `None` when the process is not listed or belongs to no
/// installed app.
#[cfg(test)]
pub(crate) fn device_pid_bundle_id(
    processes_json: &str,
    apps_json: Option<&str>,
    pid: u32,
) -> Option<String> {
    let apps = installed_app_dirs(apps_json);
    let pv = serde_json::from_str::<Value>(processes_json).ok()?;
    let procs = running_processes(&pv);
    let p = procs.iter().find(|p| p.pid == pid)?;
    process_bundle_id(p, &apps).map(str::to_string)
}

pub fn device_terminate_app(device: &str, bundle_id_or_pid: &str) -> Result<String> {
    terminate_with(&Devicectl::system()?, device, bundle_id_or_pid)
}

pub(crate) fn terminate_with(
    dc: &Devicectl,
    device: &str,
    bundle_id_or_pid: &str,
) -> Result<String> {
    let dev_id = dc.resolve_device(device)?;
    let kill_pid = |pid: u32| -> Result<()> {
        let pid_s = pid.to_string();
        dc.json(
            &[
                "device",
                "process",
                "terminate",
                "--device",
                &dev_id,
                "--pid",
                &pid_s,
                "--kill",
            ],
            QUERY_TIMEOUT,
        )
        .map(|_| ())
    };
    let wanted = bundle_id_or_pid.trim();
    if let Ok(pid) = wanted.parse::<u32>() {
        // The ledger is keyed by bundle id, which has to be read before the process is gone.
        let lookup = dc
            .kill_ledger
            .is_some()
            .then(|| pid_bundle_id_best_effort(dc, &dev_id, pid));
        kill_pid(pid)?;
        // Capture the timestamp after `kill_pid` finishes: acquiring a Wi-Fi tunnel can take
        // several seconds while the app is still alive and sending heartbeats.
        if let Some(lookup) = lookup {
            match lookup {
                PidBundleLookup::Found(bid) => {
                    dc.record_kill(&dev_id, &bid, device_kill_ledger::now_ms());
                }
                PidBundleLookup::NotAnApp => {
                    eprintln!(
                        "xcloom: warning: PID {pid} on {dev_id} belongs to no installed app this \
                         host can name; its termination is not recorded, so a .dev app may report \
                         it as a crash"
                    );
                }
                PidBundleLookup::Failed(e) => {
                    eprintln!(
                        "xcloom: warning: could not identify the app of PID {pid} on {dev_id}: \
                         {e:#}; its termination is not recorded, so a .dev app may report it as \
                         a crash"
                    );
                }
            }
        }
        return Ok(format!("terminated PID {pid} on {dev_id}"));
    }

    let procs_val = dc.json(
        &["device", "info", "processes", "--device", &dev_id],
        QUERY_TIMEOUT,
    )?;
    let apps_val = dc
        .json(
            &["device", "info", "apps", "--device", &dev_id],
            QUERY_TIMEOUT,
        )
        .context("listing installed apps to find the bundle directory of the app to stop")?;
    let pids =
        find_matching_device_pids(&procs_val.to_string(), Some(&apps_val.to_string()), wanted);
    if pids.is_empty() {
        bail!("no running process of the app with bundle identifier '{wanted}' found on device {dev_id}");
    }
    let mut last_killed_at = None;
    let mut failed = None;
    for &pid in &pids {
        match kill_pid(pid) {
            Ok(()) => last_killed_at = Some(device_kill_ledger::now_ms()),
            Err(e) => {
                failed = Some(e);
                break;
            }
        }
    }
    if let Some(at_ms) = last_killed_at {
        dc.record_kill(&dev_id, wanted, at_ms);
    }
    if let Some(e) = failed {
        return Err(e);
    }
    Ok(format!(
        "terminated {} process(es) {:?} for {} on {}",
        pids.len(),
        pids,
        wanted,
        dev_id
    ))
}

enum PidBundleLookup {
    Found(String),
    NotAnApp,
    Failed(anyhow::Error),
}

/// The bundle id of `pid` on `dev_id`, for the kill ledger. A listing that fails only costs the
/// ledger entry (warned once after the kill succeeds); the termination itself goes ahead.
fn pid_bundle_id_best_effort(dc: &Devicectl, dev_id: &str, pid: u32) -> PidBundleLookup {
    let procs_val = match dc.json(
        &["device", "info", "processes", "--device", dev_id],
        QUERY_TIMEOUT,
    ) {
        Ok(v) => v,
        Err(e) => return PidBundleLookup::Failed(e),
    };
    let procs = running_processes(&procs_val);
    let Some(proc_entry) = procs.iter().find(|p| p.pid == pid) else {
        return PidBundleLookup::NotAnApp;
    };
    if let Some(bid) = proc_entry.bundle_id {
        return PidBundleLookup::Found(bid.to_string());
    }
    if proc_entry.executable.is_empty() {
        return PidBundleLookup::NotAnApp;
    }
    let apps_val = match dc.json(
        &["device", "info", "apps", "--device", dev_id],
        QUERY_TIMEOUT,
    ) {
        Ok(v) => v,
        Err(e) => return PidBundleLookup::Failed(e),
    };
    let apps = installed_app_dirs(Some(&apps_val.to_string()));
    match process_bundle_id(proc_entry, &apps) {
        Some(bid) => PidBundleLookup::Found(bid.to_string()),
        None => PidBundleLookup::NotAnApp,
    }
}

pub fn device_pull_crashes(device: &str, out_dir: &Path) -> Result<Vec<PathBuf>> {
    pull_crashes_with(&Devicectl::system()?, device, out_dir)
}

/// Copies every `.ips` crash report from the device into `out_dir`. Any failed listing or copy
/// fails the whole call: an empty result means the device has no crash reports.
pub(crate) fn pull_crashes_with(
    dc: &Devicectl,
    device: &str,
    out_dir: &Path,
) -> Result<Vec<PathBuf>> {
    let dev_id = dc.resolve_device(device)?;
    fs::create_dir_all(out_dir)?;

    let listing = dc
        .json(
            &[
                "device",
                "info",
                "files",
                "--device",
                &dev_id,
                "--domain-type",
                "systemCrashLogs",
            ],
            QUERY_TIMEOUT,
        )
        .context("listing crash reports on the device")?;
    let copy = |source: &str, dest: &Path| -> Result<()> {
        let dest_s = dest.to_string_lossy();
        dc.json(
            &[
                "device",
                "copy",
                "from",
                "--device",
                &dev_id,
                "--domain-type",
                "systemCrashLogs",
                "--source",
                source,
                "--destination",
                &dest_s,
            ],
            COPY_TIMEOUT,
        )
        .map(|_| ())
        .with_context(|| format!("copying crash report '{source}' from device {dev_id}"))
    };

    let mut pulled = Vec::new();
    if let Some(files) = listing.pointer("/result/files").and_then(|f| f.as_array()) {
        for item in files {
            let rel = item["relativePath"]
                .as_str()
                .or_else(|| item["name"].as_str())
                .unwrap_or("");
            if !rel.ends_with(".ips") {
                continue;
            }
            let raw_fname = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
            let safe_fname: String = raw_fname
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                .collect();
            if safe_fname.is_empty()
                || safe_fname.starts_with('.')
                || safe_fname.contains("..")
                || !safe_fname.ends_with(".ips")
            {
                continue;
            }
            let dst = out_dir.join(&safe_fname);
            copy(rel, &dst)?;
            if !dst.is_file() {
                bail!(
                    "devicectl reported copying crash report '{rel}' but {} was not written",
                    dst.display()
                );
            }
            pulled.push(dst);
        }
    } else {
        copy(".", out_dir)?;
        for entry in fs::read_dir(out_dir)? {
            let p = entry?.path();
            if p.extension().and_then(|s| s.to_str()) == Some("ips") {
                pulled.push(p);
            }
        }
    }
    pulled.sort();
    Ok(pulled)
}

#[cfg(test)]
mod tests;
