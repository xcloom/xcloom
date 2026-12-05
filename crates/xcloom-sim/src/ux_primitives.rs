//! Real-world simulator sandbox primitives (Pass 1) and declarative batch capture (`sim capture`).
//!
//! Covers GPS single-point and GPX/JSON route playback (`sim location`), CoreSimulator privacy
//! matrix (`sim privacy`), global simulator locale/region overrides (`sim locale`), deep links
//! (`sim open-url`), validated APNs pushes (`sim push`), declarative multi-shot batch capture
//! (`sim capture`), and filtered/lease-enriched simulator inventory (`sim list`).

use crate::boot::{
    default_sim_devices_root, list_simulators, normalize_simctl_runtime_key, resolve_target_device,
    SimulatorDevice,
};
use crate::capture::{capture_sim_screenshot, resolve_app_bundle_id, SimScreenshotRequest};
use crate::device_state::{DeviceField, DeviceOps, DeviceUiState, FieldValue, ScopedDeviceState};
use crate::display::SimDisplayTarget;
use crate::lease::{
    default_lease_owner_pid, list_lease_views, release_lease_report, Caller, LeaseRequest,
    LeaseState,
};
use crate::runtime_launch::{
    clear_stale_sim_location_if_dirty, mark_sim_location_dirty_with_pid,
    remove_dirty_sim_location_marker, simctl_location_clear, simctl_location_set_cancellable,
    simctl_privacy_cancellable, simctl_push_apns_cancellable, SimLocationGuard,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

/// Maximum APNs payload file size allowed by `xcrun simctl push` (4 KiB).
pub const MAX_APNS_PAYLOAD_BYTES: usize = 4096;

/// Maximum interpolated route steps to prevent accidental unbounded playback.
pub const MAX_ROUTE_STEPS: usize = 10_000;

/// Canonical privacy service names accepted by Apple's `xcrun simctl privacy`.
pub const SIM_PRIVACY_SERVICES: &[&str] = &[
    "all",
    "calendar",
    "contacts-limited",
    "contacts",
    "location",
    "location-always",
    "photos-add",
    "photos",
    "media-library",
    "microphone",
    "motion",
    "reminders",
    "siri",
];

/// Geographic coordinate waypoint.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LocationWaypoint {
    #[serde(alias = "latitude")]
    pub lat: f64,
    #[serde(alias = "longitude")]
    pub lon: f64,
}

impl LocationWaypoint {
    pub fn validate(self) -> Result<Self> {
        if !self.lat.is_finite() || !(-90.0..=90.0).contains(&self.lat) {
            bail!(
                "invalid latitude {} (must be finite and within -90..=90)",
                self.lat
            );
        }
        if !self.lon.is_finite() || !(-180.0..=180.0).contains(&self.lon) {
            bail!(
                "invalid longitude {} (must be finite and within -180..=180)",
                self.lon
            );
        }
        Ok(self)
    }
}

/// Parse a `"lat,lon"` coordinate pair.
pub fn parse_lat_lon(raw: &str) -> Result<LocationWaypoint> {
    let trimmed = raw.trim();
    let (lat_s, lon_s) = trimmed
        .split_once(',')
        .ok_or_else(|| anyhow::anyhow!("expected '<lat>,<lon>' coordinates, got '{raw}'"))?;
    let lat: f64 = lat_s
        .trim()
        .parse()
        .with_context(|| format!("invalid latitude in '{raw}'"))?;
    let lon: f64 = lon_s
        .trim()
        .parse()
        .with_context(|| format!("invalid longitude in '{raw}'"))?;
    LocationWaypoint { lat, lon }.validate()
}

fn extract_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let needle_dq = format!("{attr}=\"");
    if let Some(idx) = tag.find(&needle_dq) {
        let rest = &tag[idx + needle_dq.len()..];
        if let Some(end) = rest.find('"') {
            return Some(&rest[..end]);
        }
    }
    let needle_sq = format!("{attr}='");
    if let Some(idx) = tag.find(&needle_sq) {
        let rest = &tag[idx + needle_sq.len()..];
        if let Some(end) = rest.find('\'') {
            return Some(&rest[..end]);
        }
    }
    None
}

/// Parse GPX (`<trkpt>`, `<rtept>`, `<wpt>`) or JSON (`[{"lat","lon"}]`, `{"points":[...]}`,
/// or `[[lat,lon],...]`) route content into validated waypoints.
pub fn parse_route_str(content: &str, hint_ext: Option<&str>) -> Result<Vec<LocationWaypoint>> {
    let trimmed = content.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        bail!("route file is empty");
    }
    let looks_xml =
        trimmed.starts_with('<') || hint_ext.is_some_and(|e| e.eq_ignore_ascii_case("gpx"));
    if looks_xml {
        let mut pts = Vec::new();
        for tag_prefix in ["<trkpt", "<rtept", "<wpt"] {
            let mut cursor = trimmed;
            while let Some(pos) = cursor.find(tag_prefix) {
                let after = &cursor[pos..];
                let Some(end) = after.find('>') else {
                    break;
                };
                let tag = &after[..=end];
                if let (Some(lat_s), Some(lon_s)) =
                    (extract_xml_attr(tag, "lat"), extract_xml_attr(tag, "lon"))
                {
                    let lat: f64 = lat_s
                        .trim()
                        .parse()
                        .with_context(|| format!("invalid GPX latitude '{lat_s}'"))?;
                    let lon: f64 = lon_s
                        .trim()
                        .parse()
                        .with_context(|| format!("invalid GPX longitude '{lon_s}'"))?;
                    pts.push(LocationWaypoint { lat, lon }.validate()?);
                }
                cursor = &after[end + 1..];
            }
            if !pts.is_empty() {
                break;
            }
        }
        if pts.is_empty() {
            bail!("GPX route contains no <trkpt>, <rtept>, or <wpt> coordinates");
        }
        return Ok(pts);
    }

    let val: Value = serde_json::from_str(trimmed).context("parsing route JSON")?;
    let arr = if let Some(a) = val.as_array() {
        a
    } else if let Some(a) = val
        .get("points")
        .or_else(|| val.get("waypoints"))
        .and_then(|v| v.as_array())
    {
        a
    } else {
        bail!(
            "route JSON must be an array of waypoints or an object with a 'points' / 'waypoints' array"
        );
    };
    let mut pts = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        if let Some(pair) = item.as_array() {
            if pair.len() < 2 {
                bail!("route waypoint #{idx} array must have [lat, lon]");
            }
            let lat = pair[0]
                .as_f64()
                .ok_or_else(|| anyhow::anyhow!("route waypoint #{idx} lat must be a number"))?;
            let lon = pair[1]
                .as_f64()
                .ok_or_else(|| anyhow::anyhow!("route waypoint #{idx} lon must be a number"))?;
            pts.push(LocationWaypoint { lat, lon }.validate()?);
        } else {
            let wp: LocationWaypoint = serde_json::from_value(item.clone())
                .with_context(|| format!("invalid route waypoint #{idx}"))?;
            pts.push(wp.validate()?);
        }
    }
    if pts.is_empty() {
        bail!("route file contains zero waypoints");
    }
    Ok(pts)
}

/// Read and parse a GPX or JSON route file from disk.
pub fn parse_route_file(path: &Path) -> Result<Vec<LocationWaypoint>> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("reading route {}", path.display()))?;
    let ext = path.extension().and_then(|s| s.to_str());
    parse_route_str(&raw, ext)
}

/// Great-circle distance in meters between two WGS-84 coordinates.
pub fn haversine_meters(a: LocationWaypoint, b: LocationWaypoint) -> f64 {
    const EARTH_RADIUS_M: f64 = 6_371_000.0;
    let dlat = (b.lat - a.lat).to_radians();
    let dlon = (b.lon - a.lon).to_radians();
    let lat1 = a.lat.to_radians();
    let lat2 = b.lat.to_radians();
    let h = (dlat * 0.5).sin().powi(2) + lat1.cos() * lat2.cos() * (dlon * 0.5).sin().powi(2);
    2.0 * EARTH_RADIUS_M * h.clamp(0.0, 1.0).sqrt().asin()
}

/// Expand `points` into playback steps. When `speed_mps` is `Some(v)` (`v > 0`), linearly
/// interpolates segments according to `speed_mps * (interval_ms / 1000.0)` meters per tick.
pub fn interpolate_route_steps(
    points: &[LocationWaypoint],
    speed_mps: Option<f64>,
    interval_ms: u64,
) -> Result<Vec<LocationWaypoint>> {
    if points.is_empty() {
        bail!("route must contain at least one waypoint");
    }
    let Some(speed) = speed_mps else {
        return Ok(points.to_vec());
    };
    if !speed.is_finite() || speed <= 0.0 {
        bail!("--speed-mps must be a positive finite number, got {speed}");
    }
    if points.len() == 1 {
        return Ok(points.to_vec());
    }
    let step_meters = (speed * (interval_ms.max(50) as f64 / 1000.0)).max(0.05);
    let mut out = vec![points[0]];
    for pair in points.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        let dist = haversine_meters(a, b);
        let seg_steps = (dist / step_meters).ceil().max(1.0) as usize;
        for i in 1..=seg_steps {
            if out.len() >= MAX_ROUTE_STEPS {
                bail!(
                    "interpolated route exceeds {MAX_ROUTE_STEPS} steps (increase --speed-mps or --interval-ms)"
                );
            }
            let frac = i as f64 / seg_steps as f64;
            out.push(LocationWaypoint {
                lat: a.lat + (b.lat - a.lat) * frac,
                lon: a.lon + (b.lon - a.lon) * frac,
            });
        }
    }
    Ok(out)
}

/// Result of `xcloom sim location set|route|clear`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimLocationReport {
    pub ok: bool,
    pub udid: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    pub waypoints_sent: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_distance_m: Option<f64>,
    pub cleared_on_exit: bool,
    pub elapsed_ms: u64,
}

/// Pin a booted simulator's CoreLocation coordinates (`xcrun simctl location <udid> set`) and
/// record a host dirty-location marker keyed to the parent session PID.
pub fn sim_location_set(udid_or_name: &str, wp: LocationWaypoint) -> Result<SimLocationReport> {
    let wp = wp.validate()?;
    let t0 = Instant::now();
    let dev = resolve_target_device(udid_or_name, true)?;
    let udid = dev.udid;
    let _ = clear_stale_sim_location_if_dirty(&udid);
    let owner_pid = default_lease_owner_pid().unwrap_or_else(std::process::id);
    mark_sim_location_dirty_with_pid(&udid, owner_pid)?;
    if let Err(err) =
        simctl_location_set_cancellable(&udid, wp.lat, wp.lon, Duration::from_secs(15), None)
    {
        let _ = remove_dirty_sim_location_marker(&udid);
        return Err(err);
    }
    Ok(SimLocationReport {
        ok: true,
        udid,
        action: "set".to_string(),
        lat: Some(wp.lat),
        lon: Some(wp.lon),
        waypoints_sent: 1,
        total_distance_m: None,
        cleared_on_exit: false,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Replay a GPX or JSON GPS route onto a booted simulator, interpolating when `speed_mps` is set.
///
/// Clears simulated location automatically via [`SimLocationGuard`] when `keep_on_exit` is `false`
/// (even on error or abrupt termination).
pub fn sim_location_route(
    udid_or_name: &str,
    route_path: &Path,
    speed_mps: Option<f64>,
    interval_ms: u64,
    keep_on_exit: bool,
) -> Result<SimLocationReport> {
    let raw_pts = parse_route_file(route_path)?;
    let steps = interpolate_route_steps(&raw_pts, speed_mps, interval_ms)?;
    let total_distance_m: f64 = raw_pts
        .windows(2)
        .map(|w| haversine_meters(w[0], w[1]))
        .sum();
    let t0 = Instant::now();
    let dev = resolve_target_device(udid_or_name, true)?;
    let udid = dev.udid;
    let _ = clear_stale_sim_location_if_dirty(&udid);

    let first = steps[0];
    let guard = if keep_on_exit {
        let owner_pid = default_lease_owner_pid().unwrap_or_else(std::process::id);
        mark_sim_location_dirty_with_pid(&udid, owner_pid)?;
        simctl_location_set_cancellable(
            &udid,
            first.lat,
            first.lon,
            Duration::from_secs(15),
            None,
        )?;
        None
    } else {
        Some(SimLocationGuard::set(
            &udid,
            first.lat,
            first.lon,
            Duration::from_secs(15),
            None,
        )?)
    };

    let sleep_dur = Duration::from_millis(interval_ms);
    for wp in steps.iter().skip(1) {
        if !sleep_dur.is_zero() {
            thread::sleep(sleep_dur);
        }
        simctl_location_set_cancellable(&udid, wp.lat, wp.lon, Duration::from_secs(15), None)?;
    }

    let cleared_on_exit = if let Some(g) = guard {
        g.clear()?;
        true
    } else {
        false
    };
    let last = *steps.last().unwrap_or(&first);
    Ok(SimLocationReport {
        ok: true,
        udid,
        action: "route".to_string(),
        lat: Some(last.lat),
        lon: Some(last.lon),
        waypoints_sent: steps.len(),
        total_distance_m: Some((total_distance_m * 100.0).round() / 100.0),
        cleared_on_exit,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Clear any simulated CoreLocation state and remove the host dirty-location marker.
pub fn sim_location_clear(udid_or_name: &str) -> Result<SimLocationReport> {
    let t0 = Instant::now();
    let dev = resolve_target_device(udid_or_name, true)?;
    let udid = dev.udid;
    simctl_location_clear(&udid)?;
    remove_dirty_sim_location_marker(&udid)?;
    Ok(SimLocationReport {
        ok: true,
        udid,
        action: "clear".to_string(),
        lat: None,
        lon: None,
        waypoints_sent: 0,
        total_distance_m: None,
        cleared_on_exit: true,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Validate a `simctl privacy` action (`grant`, `revoke`, `reset`).
pub fn validate_privacy_action(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "grant" => Ok("grant"),
        "revoke" => Ok("revoke"),
        "reset" => Ok("reset"),
        other => bail!("invalid privacy action '{other}' (expected grant, revoke, or reset)"),
    }
}

/// Validate a `simctl privacy` service name against Apple CoreSimulator's supported services.
pub fn validate_privacy_service(raw: &str) -> Result<&'static str> {
    let norm = raw.trim().to_ascii_lowercase();
    if let Some(&canon) = SIM_PRIVACY_SERVICES.iter().find(|&&s| s == norm) {
        return Ok(canon);
    }
    bail!(
        "unsupported simulator privacy service '{raw}'; Apple `simctl privacy` supports: {}",
        SIM_PRIVACY_SERVICES.join(", ")
    )
}

/// Result of `xcloom sim privacy grant|revoke|reset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimPrivacyReport {
    pub ok: bool,
    pub udid: String,
    pub action: String,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    pub elapsed_ms: u64,
}

/// Grant, revoke, or reset a CoreSimulator TCC privacy permission on a booted simulator.
pub fn sim_privacy(
    udid_or_name: &str,
    action: &str,
    service: &str,
    bundle_id: Option<&str>,
) -> Result<SimPrivacyReport> {
    let act = validate_privacy_action(action)?;
    let svc = validate_privacy_service(service)?;
    let bid = bundle_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if act != "reset" && bid.is_none() {
        bail!("`sim privacy {act} {svc}` requires --bundle-id <BUNDLE_ID>");
    }
    let t0 = Instant::now();
    let dev = resolve_target_device(udid_or_name, true)?;
    let udid = dev.udid;
    simctl_privacy_cancellable(
        &udid,
        act,
        svc,
        bid.as_deref(),
        Duration::from_secs(15),
        None,
    )?;
    Ok(SimPrivacyReport {
        ok: true,
        udid,
        action: act.to_string(),
        service: svc.to_string(),
        bundle_id: bid,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Normalize `--locale` (e.g. `en_US`, `zh_CN`, `ja_JP`, `en-GB`) and optional `--region` (e.g.
/// `US`, `GB`, `JP`) into `(apple_locale, apple_language, resolved_region)`.
pub fn normalize_locale_and_region(
    locale_raw: &str,
    region_raw: Option<&str>,
) -> Result<(String, String, Option<String>)> {
    let loc = locale_raw.trim();
    if loc.is_empty()
        || !loc
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        bail!("invalid locale '{locale_raw}' (expected e.g. en_US, zh_CN, ja_JP, en_GB)");
    }
    let normalized_underscore = loc.replace('-', "_");
    let explicit_region = region_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|r| {
            if r.len() < 2 || r.len() > 3 || !r.chars().all(|c| c.is_ascii_alphanumeric()) {
                bail!(
                    "invalid region code '{r}' (expected 2-letter ISO region like US, GB, JP, DE)"
                );
            }
            Ok(r.to_ascii_uppercase())
        })
        .transpose()?;

    let mut parts: Vec<String> = normalized_underscore
        .split('_')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if parts.is_empty() {
        bail!("invalid locale '{locale_raw}'");
    }

    let resolved_region = if let Some(reg) = explicit_region {
        let last_is_region = parts.last().is_some_and(|p| {
            p.len() == 2 && p.chars().all(|c| c.is_ascii_alphabetic()) && parts.len() >= 2
        });
        if last_is_region {
            if let Some(last) = parts.last_mut() {
                *last = reg.clone();
            }
        } else {
            parts.push(reg.clone());
        }
        Some(reg)
    } else if parts.len() >= 2 {
        let last = parts.last().unwrap();
        if last.len() == 2 && last.chars().all(|c| c.is_ascii_alphabetic()) {
            let up = last.to_ascii_uppercase();
            *parts.last_mut().unwrap() = up.clone();
            Some(up)
        } else {
            None
        }
    } else {
        None
    };

    let apple_locale = parts.join("_");
    let apple_language = parts.join("-");
    Ok((apple_locale, apple_language, resolved_region))
}

/// Result of `xcloom sim locale`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimLocaleReport {
    pub ok: bool,
    pub udid: String,
    pub locale: String,
    pub language: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    pub apple_locale_readback: String,
    pub apple_languages_readback: String,
    pub note: String,
    pub elapsed_ms: u64,
}

/// Set global simulator `AppleLanguages` and `AppleLocale` in `.GlobalPreferences` and read them
/// back for verification.
pub fn sim_set_locale(
    udid_or_name: &str,
    locale_raw: &str,
    region_raw: Option<&str>,
) -> Result<SimLocaleReport> {
    if !cfg!(target_os = "macos") {
        bail!("setting simulator locale requires macOS");
    }
    let (apple_locale, apple_language, region) =
        normalize_locale_and_region(locale_raw, region_raw)?;
    let t0 = Instant::now();
    let dev = resolve_target_device(udid_or_name, true)?;
    let udid = dev.udid;

    let run_defaults = |args: &[&str]| -> Result<String> {
        let mut full = vec!["simctl", "spawn", &udid, "defaults"];
        full.extend_from_slice(args);
        let out = Command::new("/usr/bin/xcrun")
            .args(&full)
            .output()
            .context("running xcrun simctl spawn defaults")?;
        if !out.status.success() {
            bail!(
                "xcrun simctl spawn defaults {:?} failed on {udid}: {}",
                args,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };

    let before = crate::device_state::ledger::needs_original(
        &udid,
        crate::device_state::DeviceField::Locale,
    )
    .then(|| run_defaults(&["read", ".GlobalPreferences", "AppleLocale"]).ok())
    .flatten()
    .filter(|l| !l.is_empty())
    .map(crate::device_state::FieldValue::Locale);
    run_defaults(&[
        "write",
        ".GlobalPreferences",
        "AppleLanguages",
        "-array",
        &apple_language,
    ])?;
    run_defaults(&[
        "write",
        ".GlobalPreferences",
        "AppleLocale",
        "-string",
        &apple_locale,
    ])?;

    let apple_locale_readback = run_defaults(&["read", ".GlobalPreferences", "AppleLocale"])?;
    let apple_languages_readback = run_defaults(&["read", ".GlobalPreferences", "AppleLanguages"])?;
    crate::device_state::record_change(
        &udid,
        before,
        crate::device_state::FieldValue::Locale(apple_locale_readback.clone()),
        "sim locale",
    );

    Ok(SimLocaleReport {
        ok: true,
        udid,
        locale: apple_locale,
        language: apple_language,
        region,
        apple_locale_readback,
        apple_languages_readback,
        note: "Relaunch running apps (or pass --locale to `sim screenshot`) to apply the updated locale.".to_string(),
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Result of `xcloom sim open-url`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimOpenUrlReport {
    pub ok: bool,
    pub udid: String,
    pub url: String,
    pub elapsed_ms: u64,
}

/// Open a URL / deep link on a booted simulator and return a structured receipt.
pub fn sim_open_url_report(udid_or_name: &str, url: &str) -> Result<SimOpenUrlReport> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        bail!("URL must not be empty");
    }
    let t0 = Instant::now();
    let dev = resolve_target_device(udid_or_name, true)?;
    let udid = dev.udid;
    crate::sim_open_url(&udid, trimmed)?;
    Ok(SimOpenUrlReport {
        ok: true,
        udid,
        url: trimmed.to_string(),
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Validate an APNs JSON payload file (regular file, no symlinks/FIFOs, `<= 4096` bytes, JSON
/// object with top-level `"aps"` key) and return its byte length.
pub fn validate_apns_payload_file(path: &Path) -> Result<usize> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting APNs payload {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        bail!(
            "refusing non-regular APNs payload path '{}' (symlinks and FIFOs are not allowed)",
            path.display()
        );
    }
    let raw = fs::read(path).with_context(|| format!("reading APNs payload {}", path.display()))?;
    if raw.is_empty() {
        bail!("APNs payload file '{}' is empty", path.display());
    }
    if raw.len() > MAX_APNS_PAYLOAD_BYTES {
        bail!(
            "APNs payload '{}' is {} bytes (exceeds {MAX_APNS_PAYLOAD_BYTES}-byte limit)",
            path.display(),
            raw.len()
        );
    }
    let parsed: Value = serde_json::from_slice(&raw)
        .with_context(|| format!("parsing APNs payload JSON {}", path.display()))?;
    let Some(obj) = parsed.as_object() else {
        bail!("APNs payload '{}' must be a JSON object", path.display());
    };
    if !obj.contains_key("aps") {
        bail!(
            "APNs payload '{}' is missing required top-level \"aps\" key",
            path.display()
        );
    }
    Ok(raw.len())
}

/// Result of `xcloom sim push`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimPushReport {
    pub ok: bool,
    pub udid: String,
    pub bundle_id: String,
    pub payload_path: PathBuf,
    pub payload_bytes: usize,
    pub elapsed_ms: u64,
}

/// Validate and send a real APNs push notification to an app on a booted simulator.
pub fn sim_push_apns(
    udid_or_name: &str,
    bundle_id: &str,
    payload_path: &Path,
) -> Result<SimPushReport> {
    let payload_bytes = validate_apns_payload_file(payload_path)?;
    let t0 = Instant::now();
    let dev = resolve_target_device(udid_or_name, true)?;
    let udid = dev.udid;
    if let Err(err) = simctl_push_apns_cancellable(
        &udid,
        bundle_id,
        payload_path,
        Duration::from_secs(15),
        None,
    ) {
        let msg = err.to_string();
        if msg.contains("UNErrorDomain") && msg.contains("2003") {
            bail!(
                "{msg} (hint: iOS Simulator rejects `simctl push` until '{bid}' has been granted notification authorization via UNUserNotificationCenter, or target a notification-authorized app)",
                bid = bundle_id.trim()
            );
        }
        return Err(err);
    }
    Ok(SimPushReport {
        ok: true,
        udid,
        bundle_id: bundle_id.trim().to_string(),
        payload_path: payload_path.to_path_buf(),
        payload_bytes,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

/// One screenshot specification inside a declarative `xcloom sim capture <manifest.json>` run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SimCaptureShotSpec {
    #[serde(default)]
    pub name: Option<String>,
    pub out: PathBuf,
    #[serde(default)]
    pub display: Option<SimDisplayTarget>,
    #[serde(default)]
    pub duo_both: bool,
    #[serde(default)]
    pub inner_out: Option<PathBuf>,
    #[serde(default)]
    pub auto_unfold: bool,
    #[serde(default)]
    pub launch: Option<String>,
    #[serde(default)]
    pub launch_args: Vec<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub wait_for: Option<String>,
    #[serde(default)]
    pub min_wait_ms: Option<u64>,
    #[serde(default)]
    pub status_bar: Option<bool>,
    #[serde(default)]
    pub settle_ms: Option<u64>,
    #[serde(default)]
    pub appearance: Option<String>,
    #[serde(default)]
    pub content_size: Option<String>,
    #[serde(default)]
    pub increase_contrast: Option<bool>,
    /// Explicitly allow a shot to succeed even if `settled == false` (overrides manifest default).
    #[serde(default)]
    pub allow_unsettled: Option<bool>,
}

/// Declarative batch capture manifest (`xcloom sim capture <manifest.json>`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SimCaptureManifest {
    #[serde(default)]
    pub app: Option<PathBuf>,
    #[serde(default)]
    pub bundle_id: Option<String>,
    #[serde(default)]
    pub device_type: Option<String>,
    #[serde(default)]
    pub runtime: Option<String>,
    #[serde(default)]
    pub min_os: Option<String>,
    #[serde(default)]
    pub stock: bool,
    #[serde(default = "default_true_bool")]
    pub status_bar: bool,
    #[serde(default)]
    pub out_dir: Option<PathBuf>,
    /// Explicitly allow shots that finish with `settled: false` to pass (default: false — fail closed).
    #[serde(default)]
    pub allow_unsettled: bool,
    #[serde(default)]
    pub shots: Vec<SimCaptureShotSpec>,
}

fn default_true_bool() -> bool {
    true
}

/// CLI/MCP overrides passed alongside a [`SimCaptureManifest`].
#[derive(Debug, Clone, Default)]
pub struct SimCaptureOptions {
    pub udid: Option<String>,
    pub app: Option<PathBuf>,
    pub bundle_id: Option<String>,
    pub device_type: Option<String>,
    pub runtime: Option<String>,
    pub min_os: Option<String>,
    pub stock: bool,
    pub out_dir: Option<PathBuf>,
    pub wait_secs: u64,
    pub ttl_secs: u64,
}

/// Per-shot outcome recorded in [`SimCaptureReport`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimCaptureShotResult {
    pub name: String,
    pub ok: bool,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_ready_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_ms: Option<u64>,
    pub settled: bool,
    pub content_drawn: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregate result of `xcloom sim capture <manifest.json>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimCaptureReport {
    pub ok: bool,
    pub udid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub leased_by_capture: bool,
    pub released_and_shut_down: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<PathBuf>,
    pub total_shots: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub elapsed_ms: u64,
    pub shots: Vec<SimCaptureShotResult>,
    /// Capabilities the simulator runs without that the app uses, a failed app analysis, and
    /// state that could not be put back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Parse and validate a [`SimCaptureManifest`] JSON file from disk.
pub fn parse_capture_manifest_file(path: &Path) -> Result<SimCaptureManifest> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading capture manifest {}", path.display()))?;
    let mf: SimCaptureManifest = serde_json::from_str(&raw)
        .with_context(|| format!("parsing capture manifest JSON {}", path.display()))?;
    if mf.shots.is_empty() {
        bail!("capture manifest '{}' has zero shots", path.display());
    }
    for (idx, shot) in mf.shots.iter().enumerate() {
        if shot.out.as_os_str().is_empty() {
            bail!("capture manifest shot #{idx} has an empty 'out' path");
        }
    }
    Ok(mf)
}

/// Resolve a relative shot path against an optional `out_dir` (leaving absolute paths untouched).
pub fn resolve_capture_shot_path(out_dir: Option<&Path>, raw: &Path) -> PathBuf {
    if raw.is_absolute() {
        raw.to_path_buf()
    } else if let Some(dir) = out_dir {
        dir.join(raw)
    } else {
        raw.to_path_buf()
    }
}

/// Releases (and shuts down) a simulator `sim capture` leased, also on error.
pub(crate) struct CaptureLeaseGuard {
    udid: String,
    active: bool,
    release: Box<dyn FnMut(&str) -> bool>,
}

impl CaptureLeaseGuard {
    fn new(lease: &crate::lease::SimLease) -> Self {
        let caller = Caller::Token(lease.token.clone());
        Self::with_release(
            &lease.udid,
            Box::new(move |u| {
                release_lease_report(u, true, &caller)
                    .map(|o| o.shut_down)
                    .unwrap_or(false)
            }),
        )
    }

    pub(crate) fn with_release(udid: &str, release: Box<dyn FnMut(&str) -> bool>) -> Self {
        Self {
            udid: udid.to_string(),
            active: true,
            release,
        }
    }

    fn release_now(&mut self) -> bool {
        if !std::mem::replace(&mut self.active, false) {
            return false;
        }
        (self.release)(&self.udid)
    }
}

impl Drop for CaptureLeaseGuard {
    fn drop(&mut self) {
        let _ = self.release_now();
    }
}

/// The device state scope and the lease of one `sim capture` run. Fields drop in declaration
/// order, so on every path the scope puts the simulator's state back before the lease releases
/// and shuts it down: CoreSimulator keeps appearance, text size and contrast across reboots.
pub(crate) struct CaptureSession<O: DeviceOps> {
    pub(crate) scope: ScopedDeviceState<O>,
    pub(crate) lease: Option<CaptureLeaseGuard>,
}

impl<O: DeviceOps> CaptureSession<O> {
    /// Put the state back, then release the lease. Returns whether the simulator was shut down.
    pub(crate) fn finish(&mut self) -> (Result<Vec<FieldValue>>, bool) {
        let restored = self.scope.restore_now();
        let shut_down = self
            .lease
            .as_mut()
            .map(CaptureLeaseGuard::release_now)
            .unwrap_or(false);
        (restored, shut_down)
    }
}

/// Run every shot of `manifest` through `capture_shot`. Shots apply their own UI settings with
/// `persist_ui`, and `scope` (which read the UI before the first shot) puts back what they
/// changed when the run ends.
pub(crate) fn run_sim_capture_shots_with<FCap, O>(
    udid: &str,
    manifest: &SimCaptureManifest,
    eff_out_dir: Option<&Path>,
    eff_bundle: Option<&str>,
    scope: &mut ScopedDeviceState<O>,
    mut capture_shot: FCap,
) -> (Vec<SimCaptureShotResult>, usize, usize)
where
    FCap: FnMut(&SimScreenshotRequest) -> Result<crate::SimScreenshotReport>,
    O: DeviceOps,
{
    let any_mutates_appearance = manifest.shots.iter().any(|s| s.appearance.is_some());
    let any_mutates_content_size = manifest.shots.iter().any(|s| s.content_size.is_some());
    let any_mutates_contrast = manifest.shots.iter().any(|s| s.increase_contrast.is_some());
    let mut mutated = Vec::new();
    for (on, field) in [
        (any_mutates_appearance, DeviceField::Appearance),
        (any_mutates_content_size, DeviceField::ContentSize),
        (any_mutates_contrast, DeviceField::IncreaseContrast),
    ] {
        if on {
            mutated.push(field);
        }
    }
    scope.remember(&mutated);
    let baseline_ui = scope.baseline().ui_settings();
    let mut results = Vec::with_capacity(manifest.shots.len());
    let mut succeeded = 0usize;
    let mut failed = 0usize;

    let mut cur_appearance = baseline_ui.appearance.clone();
    let mut cur_content_size = baseline_ui.content_size.clone();
    let mut cur_increase_contrast = baseline_ui.increase_contrast;

    for (idx, shot) in manifest.shots.iter().enumerate() {
        let shot_name = shot
            .name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                shot.out
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("shot")
                    .to_string()
            });
        let out_path = resolve_capture_shot_path(eff_out_dir, &shot.out);
        let inner_out = shot
            .inner_out
            .as_deref()
            .map(|p| resolve_capture_shot_path(eff_out_dir, p));
        let launch_bid = shot
            .launch
            .clone()
            .or_else(|| eff_bundle.map(str::to_string));
        let status_bar = shot.status_bar.unwrap_or(manifest.status_bar);
        // Prevent a prior shot's `9:41` status_bar override from leaking into a subsequent shot
        // that explicitly requested `status_bar: false`.
        if !status_bar
            && let Err(err) = scope.restore_fields_now(&[DeviceField::StatusBarOverridden])
        {
            eprintln!("xcloom: warning: {err:#}");
        }

        // Explicitly reset to baseline when a prior shot mutated the trait AND baseline is known;
        // never fabricate guessed defaults when the baseline trait could not be read.
        let desired_appearance = shot
            .appearance
            .as_deref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let eff_appearance = match desired_appearance {
            Some(a) => Some(a),
            None if any_mutates_appearance => match baseline_ui.appearance.as_ref() {
                Some(base) if cur_appearance.as_deref() != Some(base.as_str()) => {
                    Some(base.clone())
                }
                _ => None,
            },
            None => None,
        };

        let desired_cs = shot
            .content_size
            .as_deref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let eff_content_size = match desired_cs {
            Some(c) => Some(c),
            None if any_mutates_content_size => match baseline_ui.content_size.as_ref() {
                Some(base) if cur_content_size.as_deref() != Some(base.as_str()) => {
                    Some(base.clone())
                }
                _ => None,
            },
            None => None,
        };

        let eff_increase_contrast = match shot.increase_contrast {
            Some(ic) => Some(ic),
            None if any_mutates_contrast => match baseline_ui.increase_contrast {
                Some(base) if cur_increase_contrast != Some(base) => Some(base),
                _ => None,
            },
            None => None,
        };

        let req = SimScreenshotRequest {
            udid: udid.to_string(),
            out: out_path.clone(),
            display: shot.display,
            duo_both: shot.duo_both,
            inner_out,
            auto_unfold: shot.auto_unfold,
            install: None,
            launch: launch_bid,
            launch_args: shot.launch_args.clone(),
            locale: shot.locale.clone(),
            wait_for: shot.wait_for.clone(),
            min_wait_ms: shot.min_wait_ms,
            status_bar,
            settle_ms: shot.settle_ms,
            ui: crate::SimUiSettings {
                appearance: eff_appearance.clone(),
                content_size: eff_content_size.clone(),
                increase_contrast: eff_increase_contrast,
            },
            persist_ui: true,
            timeout_ms: None,
        };
        // Remember the status bar before the first shot that may override it.
        if status_bar {
            scope.remember(&[DeviceField::StatusBarOverridden]);
        }
        let mut shot_changed: Vec<DeviceField> = DeviceUiState::values_from_ui(&req.ui)
            .iter()
            .map(FieldValue::field)
            .collect();

        let allow_unsettled =
            shot.allow_unsettled.unwrap_or(manifest.allow_unsettled) || shot.settle_ms == Some(0);
        match capture_shot(&req) {
            Ok(rep) => {
                if rep.status_bar_overridden {
                    shot_changed.push(DeviceField::StatusBarOverridden);
                }
                scope.note_changed(&shot_changed);
                // Only update tracked simulator UI state after capture succeeded (preferring the
                // actual readback in `rep.ui` when available).
                if let Some(ref ui_rep) = rep.ui {
                    if let Ok(a) = crate::parse_appearance(&ui_rep.appearance) {
                        cur_appearance = Some(a.to_string());
                    }
                    if let Ok(c) = crate::parse_content_size(&ui_rep.content_size) {
                        cur_content_size = Some(c.to_string());
                    }
                    match ui_rep
                        .increase_contrast
                        .trim()
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "enabled" | "on" | "true" => cur_increase_contrast = Some(true),
                        "disabled" | "off" | "false" => cur_increase_contrast = Some(false),
                        _ => {}
                    }
                } else {
                    if let Some(a) = eff_appearance {
                        cur_appearance = Some(a);
                    }
                    if let Some(c) = eff_content_size {
                        cur_content_size = Some(c);
                    }
                    if let Some(ic) = eff_increase_contrast {
                        cur_increase_contrast = Some(ic);
                    }
                }

                let fail_msg = rep.launch_failure().or_else(|| {
                    if !rep.settled && !allow_unsettled {
                        Some(format!(
                            "screenshot did not settle within {} ms (set allow_unsettled: true to accept unsettled frames)",
                            rep.settle_ms
                        ))
                    } else {
                        None
                    }
                });
                if let Some(fail_msg) = fail_msg {
                    failed += 1;
                    results.push(SimCaptureShotResult {
                        name: shot_name,
                        ok: false,
                        path: rep.path,
                        bytes: Some(rep.bytes),
                        inner_path: rep.inner_path,
                        inner_bytes: rep.inner_bytes,
                        ui_ready_ms: rep.ui_ready_ms,
                        settled_ms: Some(rep.settled_ms),
                        settled: rep.settled,
                        content_drawn: rep.content_drawn,
                        error: Some(fail_msg),
                    });
                } else {
                    succeeded += 1;
                    results.push(SimCaptureShotResult {
                        name: shot_name,
                        ok: true,
                        path: rep.path,
                        bytes: Some(rep.bytes),
                        inner_path: rep.inner_path,
                        inner_bytes: rep.inner_bytes,
                        ui_ready_ms: rep.ui_ready_ms,
                        settled_ms: Some(rep.settled_ms),
                        settled: rep.settled,
                        content_drawn: rep.content_drawn,
                        error: None,
                    });
                }
            }
            Err(err) => {
                // `capture_sim_screenshot` applies the UI settings and the `status_bar` override
                // before launch/settle, so a failed shot may have changed them already.
                if req.status_bar {
                    shot_changed.push(DeviceField::StatusBarOverridden);
                }
                scope.note_changed(&shot_changed);
                failed += 1;
                results.push(SimCaptureShotResult {
                    name: if shot_name.is_empty() {
                        format!("shot-{idx}")
                    } else {
                        shot_name
                    },
                    ok: false,
                    path: out_path,
                    bytes: None,
                    inner_path: None,
                    inner_bytes: None,
                    ui_ready_ms: None,
                    settled_ms: None,
                    settled: false,
                    content_drawn: false,
                    error: Some(format!("{err:#}")),
                });
            }
        }
    }

    (results, succeeded, failed)
}

/// Execute a declarative multi-shot capture manifest: optionally leases and boots a simulator
/// (keeping the slim categories the app needs, and starting from the clean-room baseline),
/// installs the app once, executes every shot via [`capture_sim_screenshot`], puts back the
/// device state the shots changed, and then releases and shuts down a leased simulator.
pub fn run_sim_capture(
    manifest: &SimCaptureManifest,
    opts: &SimCaptureOptions,
) -> Result<SimCaptureReport> {
    if manifest.shots.is_empty() {
        bail!("capture manifest has zero shots");
    }
    let t0 = Instant::now();

    let eff_app = opts.app.clone().or_else(|| manifest.app.clone());
    let eff_out_dir = opts.out_dir.clone().or_else(|| manifest.out_dir.clone());
    let eff_bundle = match (
        opts.bundle_id.as_deref(),
        manifest.bundle_id.as_deref(),
        eff_app.as_deref(),
    ) {
        (Some(b), _, _) if !b.trim().is_empty() => Some(b.trim().to_string()),
        (_, Some(b), _) if !b.trim().is_empty() => Some(b.trim().to_string()),
        (_, _, Some(app)) => Some(resolve_app_bundle_id(app, None)?),
        _ => None,
    };
    let mut warnings = Vec::new();

    let (udid, device_name, lease_guard) = if let Some(explicit) = opts
        .udid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let dev = resolve_target_device(explicit, true)?;
        (dev.udid, Some(dev.name), None)
    } else {
        let device_type = opts
            .device_type
            .as_deref()
            .or(manifest.device_type.as_deref())
            .unwrap_or("iPhone");
        let ttl = if opts.ttl_secs > 0 {
            opts.ttl_secs
        } else {
            900
        };
        let mut req = LeaseRequest::new(device_type, None, ttl);
        req.runtime_filter = opts.runtime.clone().or_else(|| manifest.runtime.clone());
        req.min_os = opts.min_os.clone().or_else(|| manifest.min_os.clone());
        req.slim = !(opts.stock || manifest.stock);
        if req.slim {
            req.slim_plan = capture_slim_plan(eff_app.as_deref(), &mut warnings);
        }
        req.wait_secs = if opts.wait_secs > 0 {
            opts.wait_secs
        } else {
            60
        };
        let handover = crate::lease::lease_simulator_for_handover(&req)?;
        warnings.extend(handover.device_state.errors.iter().cloned());
        let guard = CaptureLeaseGuard::new(&handover.lease);
        (
            handover.lease.udid,
            Some(handover.lease.device_name),
            Some(guard),
        )
    };
    let leased_by_capture = lease_guard.is_some();
    let mut session = CaptureSession {
        scope: ScopedDeviceState::begin(&udid, false),
        lease: lease_guard,
    };

    if let Some(ref app) = eff_app {
        crate::sim_install_app(&udid, app)?;
        if !leased_by_capture {
            warnings.extend(crate::capture::disabled_capability_warnings(
                app,
                &crate::boot::sim_disabled_slim_categories(&udid),
            ));
        }
    }

    let (results, succeeded, failed) = run_sim_capture_shots_with(
        &udid,
        manifest,
        eff_out_dir.as_deref(),
        eff_bundle.as_deref(),
        &mut session.scope,
        capture_sim_screenshot,
    );
    let (restored, released_and_shut_down) = session.finish();
    if let Err(err) = restored {
        warnings.push(format!("{err:#}"));
    }

    Ok(SimCaptureReport {
        ok: failed == 0,
        udid,
        device_name,
        leased_by_capture,
        released_and_shut_down,
        installed: eff_app,
        total_shots: results.len(),
        succeeded,
        failed,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        shots: results,
        warnings,
    })
}

/// Slim plan for a simulator `sim capture` leases: the categories `app` needs stay enabled
/// (so its widgets and Live Activities render). Without an app, or when the app cannot be
/// analyzed (said in `warnings`), the default plan applies.
fn capture_slim_plan(app: Option<&Path>, warnings: &mut Vec<String>) -> Option<crate::AppSlimPlan> {
    let app = app?;
    match crate::boot::analyze_app_slim_requirements(app, &crate::SlimPolicy::default()) {
        Ok(plan) => Some(plan),
        Err(err) => {
            warnings.push(format!(
                "could not read which simulator capabilities {} needs, so the default slim profile applies: {err:#}",
                app.display()
            ));
            None
        }
    }
}

/// Filter options for `xcloom sim list`.
#[derive(Debug, Clone, Default)]
pub struct SimListFilter {
    pub booted_only: bool,
    pub shutdown_only: bool,
    pub runtime: Option<String>,
    pub device_type: Option<String>,
}

/// Lease-enriched simulator inventory row returned by `xcloom sim list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimListEntry {
    #[serde(flatten)]
    pub device: SimulatorDevice,
    pub leased: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_owner_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
}

/// Structured envelope for `xcloom sim list --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimListReport {
    pub ok: bool,
    pub count: usize,
    pub devices: Vec<SimListEntry>,
}

fn read_device_last_used_at(devices_root: &Path, udid: &str) -> Option<String> {
    let plist_path = devices_root.join(udid).join("device.plist");
    let val = plist::Value::from_file(&plist_path).ok()?;
    let dict = val.as_dictionary()?;
    let date_val = dict
        .get("lastUsedAt")
        .or_else(|| dict.get("lastBootedAt"))?;
    if let Some(d) = date_val.as_date() {
        return Some(d.to_xml_format());
    }
    date_val.as_string().map(str::to_string)
}

/// Pure testable filter + lease-status enricher for [`list_sim_devices_filtered`].
pub fn filter_and_enrich_sim_list(
    devs: Vec<SimulatorDevice>,
    filter: &SimListFilter,
    active_leases_by_udid: &HashMap<String, u32>,
    devices_root: Option<&Path>,
) -> SimListReport {
    let rt_norm = filter
        .runtime
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|r| normalize_simctl_runtime_key(r).to_ascii_lowercase());
    let dt_low = filter
        .device_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let mut entries = Vec::new();
    for d in devs {
        if filter.booted_only && !d.state.eq_ignore_ascii_case("Booted") {
            continue;
        }
        if filter.shutdown_only && !d.state.eq_ignore_ascii_case("Shutdown") {
            continue;
        }
        if let Some(ref rt) = rt_norm {
            let dev_rt = normalize_simctl_runtime_key(&d.runtime).to_ascii_lowercase();
            let tail_match = dev_rt
                .find(|c: char| c.is_ascii_digit())
                .map(|i| &dev_rt[i..])
                .is_some_and(|t| t == rt || t.starts_with(&format!("{rt}.")));
            if dev_rt != *rt && !dev_rt.starts_with(&format!("{rt}.")) && !tail_match {
                continue;
            }
        }
        if let Some(ref dt) = dt_low
            && !d.name.to_ascii_lowercase().contains(dt)
            && !d.device_type_id.to_ascii_lowercase().contains(dt)
        {
            continue;
        }
        let owner_pid = active_leases_by_udid
            .get(&d.udid.to_ascii_uppercase())
            .copied();
        let last_used_at = devices_root.and_then(|root| read_device_last_used_at(root, &d.udid));
        entries.push(SimListEntry {
            device: d,
            leased: owner_pid.is_some(),
            lease_owner_pid: owner_pid.filter(|&p| p > 0),
            last_used_at,
        });
    }
    SimListReport {
        ok: true,
        count: entries.len(),
        devices: entries,
    }
}

/// List available simulators with optional `--booted`, `--shutdown`, `--runtime`, and
/// `--device-type` filters, enriched with active XCLoom lease status and `last_used_at`.
pub fn list_sim_devices_filtered(filter: &SimListFilter) -> Result<SimListReport> {
    if filter.booted_only && filter.shutdown_only {
        bail!("pass either --booted or --shutdown, not both");
    }
    let devs = list_simulators(filter.booted_only)?;
    let mut active_map = HashMap::new();
    if let Ok(views) = list_lease_views() {
        for v in views {
            if v.state == LeaseState::Active {
                active_map.insert(v.lease.udid.to_ascii_uppercase(), v.lease.owner_pid);
            }
        }
    }
    let root = default_sim_devices_root();
    Ok(filter_and_enrich_sim_list(
        devs,
        filter,
        &active_map,
        root.is_dir().then_some(root.as_path()),
    ))
}

#[cfg(test)]
#[path = "ux_primitives_tests.rs"]
mod tests;
