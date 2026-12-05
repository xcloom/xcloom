//! CoreSimulator device/devicetype inventory parsing, platform/display target classification,
//! and live `launchd_sim` boot-instance token probing.

use super::backend::{simctl_args, CommandRunner, SystemCommandRunner, XCRUN};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SimPlatformFamily {
    #[default]
    Ios,
    WatchOs,
    TvOs,
    VisionOs,
}

/// Returns `true` when `device_type_id` (or simulator model/name string) identifies Apple's
/// `iPhone Duo` foldable simulator (`iPhone19,4` / `V68` / `com.apple.CoreSimulator.SimDeviceType.iPhone-Duo`).
pub fn is_iphone_duo_device_type(device_type_id: &str) -> bool {
    let low = device_type_id.trim().to_ascii_lowercase();
    low.contains("iphone-duo")
        || low.contains("iphone duo")
        || low.contains("iphone_duo")
        || low.contains("simdevicetype.v68")
        || low.contains("iphone19,4")
}

pub use crate::display::SimDisplayTarget;

impl SimPlatformFamily {
    pub fn from_runtime_and_device(runtime_key: &str, device_type_id: &str) -> Self {
        let rt_low = runtime_key.to_ascii_lowercase();
        let dt_low = device_type_id.to_ascii_lowercase();
        if rt_low.contains("watchos") || dt_low.contains("apple-watch") {
            Self::WatchOs
        } else if rt_low.contains("tvos") || dt_low.contains("apple-tv") {
            Self::TvOs
        } else if rt_low.contains("xros")
            || rt_low.contains("visionos")
            || dt_low.contains("apple-vision")
        {
            Self::VisionOs
        } else {
            Self::Ios
        }
    }

    /// `xcrun simctl status_bar <udid> override` is supported ONLY on iOS/iPadOS runtimes;
    /// calling it on `watchOS`, `tvOS`, or `visionOS` (`xrOS`) fails in CoreSimulator!
    pub fn supports_status_bar_override(self) -> bool {
        matches!(self, Self::Ios)
    }

    pub fn default_viewport(self, device_type_id: &str) -> (f64, f64) {
        match self {
            Self::Ios => {
                if is_iphone_duo_device_type(device_type_id) {
                    (466.0, 678.0)
                } else if device_type_id.to_ascii_lowercase().contains("ipad") {
                    (1024.0, 1366.0)
                } else {
                    (393.0, 852.0)
                }
            }
            Self::WatchOs => (198.0, 242.0),
            Self::TvOs => (1920.0, 1080.0),
            Self::VisionOs => (1280.0, 720.0),
        }
    }

    pub fn default_viewport_for_display(
        self,
        device_type_id: &str,
        display: Option<SimDisplayTarget>,
    ) -> (f64, f64) {
        if self == Self::Ios
            && is_iphone_duo_device_type(device_type_id)
            && display.is_some_and(SimDisplayTarget::is_inner_unfolded)
        {
            return (951.0, 669.0);
        }
        self.default_viewport(device_type_id)
    }
}

impl fmt::Display for SimPlatformFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ios => write!(f, "iOS"),
            Self::WatchOs => write!(f, "watchOS"),
            Self::TvOs => write!(f, "tvOS"),
            Self::VisionOs => write!(f, "visionOS"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulatorDevice {
    pub udid: String,
    pub name: String,
    pub runtime: String,
    pub state: String,
    pub is_available: bool,
    #[serde(default)]
    pub platform_family: SimPlatformFamily,
    #[serde(default)]
    pub device_type_id: String,
}

impl SimulatorDevice {
    pub fn is_iphone_duo(&self) -> bool {
        is_iphone_duo_device_type(&self.device_type_id) || is_iphone_duo_device_type(&self.name)
    }
}

pub(crate) fn normalize_simctl_runtime_key(rt_key: &str) -> String {
    let trimmed = rt_key.trim();
    let stripped = trimmed
        .strip_prefix("com.apple.CoreSimulator.SimRuntime.")
        .unwrap_or(trimmed);
    let mut out = String::with_capacity(stripped.len());
    let mut prev_dot = false;
    for ch in stripped.chars() {
        if matches!(ch, '-' | ' ' | '_' | '.') {
            if !prev_dot && !out.is_empty() {
                out.push('.');
                prev_dot = true;
            }
        } else {
            out.push(ch);
            prev_dot = false;
        }
    }
    out.trim_matches('.').to_string()
}

pub(crate) fn runtime_sort_version(short_rt: &str) -> xcloom_core::toolchain::SemanticVersion {
    let digits_part = short_rt
        .find(|c: char| c.is_ascii_digit())
        .map(|idx| &short_rt[idx..])
        .unwrap_or("0.0.0");
    xcloom_core::toolchain::SemanticVersion::parse(digits_part)
        .unwrap_or(xcloom_core::toolchain::SemanticVersion::new(0, 0, 0))
}

pub fn parse_simctl_devices_json(raw: &[u8], only_booted: bool) -> Result<Vec<SimulatorDevice>> {
    let raw_str = std::str::from_utf8(raw)
        .context("simctl devices JSON is not valid UTF-8")?
        .trim_start_matches('\u{feff}')
        .trim();
    let val: Value = serde_json::from_str(raw_str).context("parsing simctl list devices JSON")?;
    let mut list = Vec::new();
    if let Some(devs_by_rt) = val.get("devices").and_then(|d| d.as_object()) {
        for (rt_key, arr_val) in devs_by_rt {
            let short_rt = normalize_simctl_runtime_key(rt_key);
            let Some(arr) = arr_val.as_array() else {
                continue;
            };
            for item in arr {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let udid = obj
                    .get("udid")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("")
                    .to_string();
                if udid.is_empty() {
                    continue;
                }
                let state = obj
                    .get("state")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Shutdown")
                    .to_string();
                if only_booted && !state.eq_ignore_ascii_case("Booted") {
                    continue;
                }
                let is_avail = if let Some(b) = obj.get("isAvailable").and_then(|v| v.as_bool()) {
                    b
                } else if let Some(avail_str) = obj.get("availability").and_then(|v| v.as_str()) {
                    !avail_str.to_ascii_lowercase().contains("unavailable")
                } else {
                    obj.get("availabilityError")
                        .and_then(|v| v.as_str())
                        .is_none_or(|s| s.trim().is_empty())
                };
                if !is_avail {
                    continue;
                }
                let normalized_state = if state.eq_ignore_ascii_case("booted") {
                    "Booted".to_string()
                } else {
                    state
                };
                let name = obj
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Apple Simulator")
                    .to_string();
                let device_type_id = obj
                    .get("deviceTypeIdentifier")
                    .or_else(|| obj.get("deviceType"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let platform_family =
                    SimPlatformFamily::from_runtime_and_device(rt_key, &device_type_id);
                list.push(SimulatorDevice {
                    udid,
                    name,
                    runtime: short_rt.clone(),
                    state: normalized_state,
                    is_available: is_avail,
                    platform_family,
                    device_type_id,
                });
            }
        }
    }
    list.sort_by(|a, b| {
        (b.state == "Booted")
            .cmp(&(a.state == "Booted"))
            .then_with(|| runtime_sort_version(&b.runtime).cmp(&runtime_sort_version(&a.runtime)))
            .then_with(|| b.runtime.cmp(&a.runtime))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(list)
}

pub fn list_simulators_with(
    runner: &mut dyn CommandRunner,
    only_booted: bool,
) -> Result<Vec<SimulatorDevice>> {
    let out = runner
        .run(XCRUN, &simctl_args(&["list", "devices", "available", "-j"]))
        .context("running xcrun simctl list devices")?;
    if !out.success {
        bail!("xcrun simctl list failed: {}", out.stderr_text());
    }
    parse_simctl_devices_json(&out.stdout, only_booted)
}

pub fn list_simulators(only_booted: bool) -> Result<Vec<SimulatorDevice>> {
    if !cfg!(target_os = "macos") {
        bail!("Apple Simulator management (`xcrun simctl`) requires macOS");
    }
    list_simulators_with(&mut SystemCommandRunner, only_booted)
}

/// Parsed entry from `xcrun simctl list devicetypes -j`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimDeviceTypeInfo {
    pub identifier: String,
    pub name: String,
    pub product_family: String,
}

/// Parse `xcrun simctl list devicetypes -j` into a map keyed by `deviceTypeIdentifier`.
pub fn parse_sim_devicetypes_map(json_bytes: &[u8]) -> Result<BTreeMap<String, SimDeviceTypeInfo>> {
    let parsed: Value =
        serde_json::from_slice(json_bytes).context("parsing simctl list devicetypes -j")?;
    let arr = parsed["devicetypes"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("simctl list devicetypes -j missing 'devicetypes' array"))?;
    let mut map = BTreeMap::new();
    for item in arr {
        let Some(identifier) = item["identifier"].as_str().map(str::trim) else {
            continue;
        };
        let Some(name) = item["name"].as_str().map(str::trim) else {
            continue;
        };
        if identifier.is_empty() || name.is_empty() {
            continue;
        }
        let product_family = item["productFamily"]
            .as_str()
            .unwrap_or("")
            .trim()
            .to_string();
        map.insert(
            identifier.to_string(),
            SimDeviceTypeInfo {
                identifier: identifier.to_string(),
                name: name.to_string(),
                product_family,
            },
        );
    }
    Ok(map)
}

/// Query `xcrun simctl list devicetypes -j` through `runner`.
pub fn list_sim_devicetypes_map_with(
    runner: &mut dyn CommandRunner,
) -> Result<BTreeMap<String, SimDeviceTypeInfo>> {
    let out = runner
        .run(XCRUN, &simctl_args(&["list", "devicetypes", "-j"]))
        .context("running xcrun simctl list devicetypes -j")?;
    if !out.success {
        bail!(
            "xcrun simctl list devicetypes -j failed: {}",
            out.stderr_text()
        );
    }
    parse_sim_devicetypes_map(&out.stdout)
}

/// Query `xcrun simctl list devicetypes -j` on macOS.
pub fn list_sim_devicetypes_map() -> Result<BTreeMap<String, SimDeviceTypeInfo>> {
    if !cfg!(target_os = "macos") {
        bail!("listing CoreSimulator devicetypes requires macOS with xcrun simctl");
    }
    list_sim_devicetypes_map_with(&mut SystemCommandRunner)
}

/// Returns `true` strictly when `device` is a stock native iPhone whose `device.name` EXACTLY
/// equals its `devicetype.name` from `xcrun simctl list devicetypes -j` (zero regexes),
/// automatically excluding custom/renamed simulators and foldable `iPhone Duo`.
pub fn is_native_devicetype_iphone(
    device: &SimulatorDevice,
    devicetypes: &BTreeMap<String, SimDeviceTypeInfo>,
) -> bool {
    if device.is_iphone_duo() {
        return false;
    }
    let Some(dt) = devicetypes.get(&device.device_type_id) else {
        return false;
    };
    let is_iphone_family = dt.product_family.eq_ignore_ascii_case("iPhone")
        || (dt.product_family.is_empty() && dt.name.starts_with("iPhone"));
    is_iphone_family && device.name.trim() == dt.name.as_str()
}

/// Enumerate all available stock native `Shutdown` iPhone simulators sorted newest runtime first,
/// matching `device.name == devicetype.name` from `simctl list devicetypes -j` (zero regexes).
pub fn select_shutdown_native_iphone_candidates(
    devices: &[SimulatorDevice],
    devicetypes: &BTreeMap<String, SimDeviceTypeInfo>,
) -> Vec<SimulatorDevice> {
    let mut candidates: Vec<SimulatorDevice> = devices
        .iter()
        .filter(|d| {
            d.is_available
                && d.platform_family == SimPlatformFamily::Ios
                && d.state.eq_ignore_ascii_case("Shutdown")
                && is_native_devicetype_iphone(d, devicetypes)
        })
        .cloned()
        .collect();
    candidates.sort_by(|a, b| {
        runtime_sort_version(&b.runtime)
            .cmp(&runtime_sort_version(&a.runtime))
            .then_with(|| b.runtime.cmp(&a.runtime))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.udid.cmp(&b.udid))
    });
    candidates
}

/// Parsed `launchd_sim` boot-instance metadata for one simulator UDID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimBootInstanceInfo {
    /// Canonical `<pid>:<lstart>` boot-instance token.
    pub token: String,
    /// Live `launchd_sim` process ID.
    pub pid: u32,
    /// Boot start timestamp in Unix epoch seconds (`pbi_start_tvsec` on macOS or parsed `lstart`).
    pub start_unix_sec: Option<u64>,
}

/// Query a process's start timestamp in Unix epoch seconds from the macOS kernel via
/// `proc_pidinfo(PROC_PIDTBSDINFO)` (immune to timezone/locale differences).
#[cfg(target_os = "macos")]
pub fn process_start_unix_sec(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            size,
        )
    };
    if rc == size && info.pbi_start_tvsec > 0 {
        Some(info.pbi_start_tvsec)
    } else {
        None
    }
}

#[cfg(not(target_os = "macos"))]
pub fn process_start_unix_sec(_pid: u32) -> Option<u64> {
    None
}

/// Parse a POSIX `ps lstart` timestamp (`"Fri Nov 20 04:21:30 2026"`) into Unix epoch seconds
/// in the local timezone (matching how `/bin/ps -axo lstart=` formats process start times).
pub fn parse_lstart_to_unix_sec(lstart: &str) -> Option<u64> {
    let parts: Vec<&str> = lstart.split_whitespace().collect();
    if parts.len() != 5 {
        return None;
    }
    let mon: libc::c_int = match parts[1] {
        "Jan" => 0,
        "Feb" => 1,
        "Mar" => 2,
        "Apr" => 3,
        "May" => 4,
        "Jun" => 5,
        "Jul" => 6,
        "Aug" => 7,
        "Sep" => 8,
        "Oct" => 9,
        "Nov" => 10,
        "Dec" => 11,
        _ => return None,
    };
    let mday: libc::c_int = parts[2].parse().ok()?;
    let mut hms = parts[3].split(':');
    let hour: libc::c_int = hms.next()?.parse().ok()?;
    let min: libc::c_int = hms.next()?.parse().ok()?;
    let sec: libc::c_int = hms.next()?.parse().ok()?;
    if hms.next().is_some() {
        return None;
    }
    let year: libc::c_int = parts[4].parse().ok()?;
    if year < 1970 {
        return None;
    }
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = year - 1900;
    tm.tm_mon = mon;
    tm.tm_mday = mday;
    tm.tm_hour = hour;
    tm.tm_min = min;
    tm.tm_sec = sec;
    tm.tm_isdst = -1;
    let epoch = unsafe { libc::mktime(&mut tm) };
    if epoch < 0 {
        None
    } else {
        Some(epoch as u64)
    }
}

/// Parse a boot-instance token line (`"<pid>:<lstart>"` or `"<pid>:<lstart>|<unix_sec>"`) into
/// [`SimBootInstanceInfo`].
pub fn parse_sim_boot_instance_token_line(raw: &str) -> Option<SimBootInstanceInfo> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (token_part, explicit_epoch) = match trimmed.rsplit_once('|') {
        Some((tok, ep)) => match ep.trim().parse::<u64>() {
            Ok(secs) => (tok.trim(), Some(secs)),
            Err(_) => (trimmed, None),
        },
        None => (trimmed, None),
    };
    let (pid_str, lstart_str) = token_part.split_once(':')?;
    let pid = pid_str.trim().parse::<u32>().ok()?;
    let lstart_norm = lstart_str.split_whitespace().collect::<Vec<_>>().join(" ");
    if lstart_norm.is_empty() {
        return None;
    }
    let token = format!("{pid}:{lstart_norm}");
    let start_unix_sec = explicit_epoch.or_else(|| parse_lstart_to_unix_sec(&lstart_norm));
    Some(SimBootInstanceInfo {
        token,
        pid,
        start_unix_sec,
    })
}

/// Parse [`SimBootInstanceInfo`] for simulator `udid` from `/bin/ps -axo pid=,lstart=,args=` output.
pub fn parse_sim_boot_instance_info_from_ps(
    ps_stdout: &str,
    udid: &str,
) -> Option<SimBootInstanceInfo> {
    let needle = format!(
        "coresimulator/devices/{}/data/var/run/launchd_bootstrap.plist",
        udid.trim().to_ascii_lowercase()
    );
    for line in ps_stdout.lines() {
        let low = line.to_ascii_lowercase();
        if !low.contains("launchd_sim") || !low.contains(&needle) {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 6
            && let Ok(pid) = cols[0].parse::<u32>()
        {
            let lstart = cols[1..6].join(" ");
            let token = format!("{pid}:{lstart}");
            let start_unix_sec = parse_lstart_to_unix_sec(&lstart);
            return Some(SimBootInstanceInfo {
                token,
                pid,
                start_unix_sec,
            });
        }
    }
    None
}

/// Parse the unique `launchd_sim` boot-instance token (`<pid>:<lstart>`) for simulator `udid` from
/// `/bin/ps -axo pid=,lstart=,args=` output.
pub fn parse_sim_boot_instance_token_from_ps(ps_stdout: &str, udid: &str) -> Option<String> {
    parse_sim_boot_instance_info_from_ps(ps_stdout, udid).map(|info| info.token)
}

/// Query live [`SimBootInstanceInfo`] (`<pid>:<lstart>` + kernel `pbi_start_tvsec`) for `udid`.
pub fn query_sim_boot_instance_info(udid: &str) -> Option<SimBootInstanceInfo> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let out = Command::new("/bin/ps")
        .env("LC_ALL", "C")
        .args(["-axo", "pid=,lstart=,args="])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut info =
        parse_sim_boot_instance_info_from_ps(&String::from_utf8_lossy(&out.stdout), udid)?;
    if let Some(kernel_start) = process_start_unix_sec(info.pid) {
        info.start_unix_sec = Some(kernel_start);
    }
    Some(info)
}

/// Query the live `launchd_sim` boot-instance token (`<pid>:<lstart>`) for `udid` on macOS.
pub fn query_sim_boot_instance_token(udid: &str) -> Option<String> {
    query_sim_boot_instance_info(udid).map(|info| info.token)
}

/// Query the current CoreSimulator state string (e.g. `"Shutdown"`, `"Booting"`, `"Booted"`) for
/// `udid` on macOS.
pub fn query_sim_device_state(udid: &str) -> Option<String> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    list_simulators(false)
        .ok()?
        .into_iter()
        .find(|d| d.udid.eq_ignore_ascii_case(udid))
        .map(|d| d.state)
}

/// `buildversion` of the runtime whose normalized key is `short_runtime`, from
/// `xcrun simctl list runtimes -j` output.
pub fn parse_runtime_build(json: &[u8], short_runtime: &str) -> Option<String> {
    let v: Value = serde_json::from_slice(json).ok()?;
    v["runtimes"]
        .as_array()?
        .iter()
        .find(|r| {
            r["identifier"]
                .as_str()
                .is_some_and(|id| normalize_simctl_runtime_key(id) == short_runtime)
        })
        .and_then(|r| r["buildversion"].as_str())
        .map(str::to_string)
}

/// Build of the installed runtime `short_runtime` (`iOS.27.3`), or `None` when simctl does not
/// list it.
pub fn runtime_build_for(short_runtime: &str) -> Result<Option<String>> {
    let out = SystemCommandRunner
        .run(XCRUN, &simctl_args(&["list", "runtimes", "-j"]))
        .context("running xcrun simctl list runtimes -j")?;
    if !out.success {
        bail!(
            "xcrun simctl list runtimes -j failed: {}",
            out.stderr_text()
        );
    }
    Ok(parse_runtime_build(&out.stdout, short_runtime))
}
