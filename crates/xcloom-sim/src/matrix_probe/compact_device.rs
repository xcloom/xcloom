//! A real small-screen simulator for `compact` matrix cells.
//!
//! Shrinking a large iPhone's window to 375x667pt keeps that iPhone's status bar, safe-area
//! insets and screen, so the result is a cropped large-phone layout. Compact cells instead run
//! on an iPhone SE-class simulator, whose screen is 375x667pt. Unless the caller names one
//! (`--compact-udid`), a temporary simulator is created on the main simulator's runtime and
//! deleted when the sweep ends; other projects' simulators are never borrowed.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::process::Command;

/// SE-class device types with a 375x667pt screen, in order of preference.
pub const COMPACT_DEVICE_TYPES: &[&str] = &[
    "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation",
    "com.apple.CoreSimulator.SimDeviceType.iPhone-SE--2nd-generation-",
];

/// Name given to the temporary simulator.
pub const COMPACT_SIMULATOR_NAME: &str = "XCLoom Compact SE (temporary)";

/// One iOS runtime from `simctl list runtimes -j`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimRuntimeInfo {
    pub identifier: String,
    pub version: String,
    pub supported_device_types: Vec<String>,
}

/// Available iOS runtimes in `simctl list runtimes -j` output.
pub fn parse_ios_runtimes_json(raw: &[u8]) -> Result<Vec<SimRuntimeInfo>> {
    #[derive(Deserialize)]
    struct DevType {
        #[serde(default)]
        identifier: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Runtime {
        #[serde(default)]
        identifier: String,
        #[serde(default)]
        version: String,
        #[serde(default)]
        platform: String,
        #[serde(default)]
        is_available: bool,
        #[serde(default)]
        supported_device_types: Vec<DevType>,
    }
    #[derive(Deserialize)]
    struct List {
        runtimes: Vec<Runtime>,
    }
    let list: List = serde_json::from_slice(raw).context("parsing simctl list runtimes -j")?;
    Ok(list
        .runtimes
        .into_iter()
        .filter(|r| r.is_available && r.platform == "iOS")
        .map(|r| SimRuntimeInfo {
            identifier: r.identifier,
            version: r.version,
            supported_device_types: r
                .supported_device_types
                .into_iter()
                .map(|d| d.identifier)
                .collect(),
        })
        .collect())
}

fn version_key(v: &str) -> Vec<u32> {
    v.split('.').map(|p| p.parse().unwrap_or(0)).collect()
}

/// Runtime and device type for the compact simulator: the main simulator's runtime
/// (`main_runtime_id`) when it supports an SE-class device, otherwise the newest runtime that
/// does. `None` when no installed runtime supports one.
pub fn choose_compact_runtime(
    runtimes: &[SimRuntimeInfo],
    main_runtime_id: Option<&str>,
) -> Option<(String, String)> {
    choose_runtime_for_device_query(runtimes, "iphone-se", None, None, main_runtime_id)
}

fn normalize_device_type_token(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .replace(['_', ' ', '(', ')', '.'], "-")
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

fn runtime_matches_version_filter(
    r: &SimRuntimeInfo,
    runtime_filter: Option<&str>,
    min_os: Option<&str>,
) -> bool {
    if let Some(min_raw) = min_os.map(str::trim).filter(|s| !s.is_empty())
        && version_key(&r.version) < version_key(min_raw)
    {
        return false;
    }
    let Some(flt) = runtime_filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if flt.eq_ignore_ascii_case("latest") {
        return true;
    }
    let flt_low = flt.to_ascii_lowercase();
    let flt_ver = flt_low
        .trim_start_matches("ios-")
        .trim_start_matches("ios.")
        .trim_start_matches("ios ")
        .replace('-', ".");
    r.version == flt_ver
        || r.version.starts_with(&format!("{flt_ver}."))
        || r.identifier.to_ascii_lowercase().contains(&flt_low)
}

fn pick_device_type_for_query(supported: &[String], device_query: &str) -> Option<String> {
    let q_norm = normalize_device_type_token(device_query);
    if q_norm.is_empty() || q_norm == "any" || q_norm == "iphone" {
        return supported
            .iter()
            .filter(|t| {
                let low = t.to_ascii_lowercase();
                low.contains("iphone-") && !low.contains("duo") && !low.contains("-se")
            })
            .max_by_key(|t| {
                let tail = t.rsplit('.').next().unwrap_or(t);
                let low = tail.to_ascii_lowercase();
                let gen_num = low
                    .split(|c: char| !c.is_ascii_digit())
                    .find_map(|tok| tok.parse::<u32>().ok())
                    .unwrap_or(0);
                let tier = if low.contains("pro") && !low.contains("max") {
                    4u8
                } else if low.contains("pro-max") {
                    3
                } else if low.contains("air") {
                    2
                } else if low.ends_with('e') || low.contains("mini") {
                    0
                } else {
                    1
                };
                (gen_num, tier)
            })
            .cloned();
    }
    if matches!(
        q_norm.as_str(),
        "iphone-se" | "se" | "compact" | "compact-se"
    ) {
        return COMPACT_DEVICE_TYPES
            .iter()
            .find(|t| supported.iter().any(|s| s == *t))
            .map(|t| (*t).to_string());
    }
    if matches!(q_norm.as_str(), "iphone-pro" | "pro") {
        return supported
            .iter()
            .filter(|t| {
                let low = t.to_ascii_lowercase();
                low.contains("iphone-")
                    && low.contains("pro")
                    && !low.contains("max")
                    && !low.contains("duo")
            })
            .max_by_key(|t| {
                t.split(|c: char| !c.is_ascii_digit())
                    .find_map(|tok| tok.parse::<u32>().ok())
                    .unwrap_or(0)
            })
            .cloned();
    }
    if matches!(q_norm.as_str(), "iphone-pro-max" | "pro-max" | "promax") {
        return supported
            .iter()
            .filter(|t| {
                let low = t.to_ascii_lowercase();
                low.contains("iphone-") && low.contains("pro-max") && !low.contains("duo")
            })
            .max_by_key(|t| {
                t.split(|c: char| !c.is_ascii_digit())
                    .find_map(|tok| tok.parse::<u32>().ok())
                    .unwrap_or(0)
            })
            .cloned();
    }
    if matches!(q_norm.as_str(), "iphone-air" | "air") {
        return supported
            .iter()
            .filter(|t| {
                let low = t.to_ascii_lowercase();
                low.contains("iphone-") && low.contains("air")
            })
            .max()
            .cloned();
    }
    if matches!(q_norm.as_str(), "iphone-duo" | "duo") {
        return supported
            .iter()
            .find(|t| t.to_ascii_lowercase().contains("iphone-duo"))
            .cloned();
    }
    if q_norm == "ipad" {
        return supported
            .iter()
            .filter(|t| t.to_ascii_lowercase().contains("ipad-"))
            .max_by_key(|t| {
                let low = t.to_ascii_lowercase();
                let is_mini = low.contains("ipad-mini");
                let is_pro = u8::from(low.contains("ipad-pro"));
                let is_air = u8::from(low.contains("ipad-air"));
                (!is_mini, is_pro, is_air, t.as_str())
            })
            .cloned();
    }
    if q_norm == "ipad-mini" {
        return supported
            .iter()
            .filter(|t| t.to_ascii_lowercase().contains("ipad-mini"))
            .max()
            .cloned();
    }
    if q_norm == "ipad-pro" {
        return supported
            .iter()
            .filter(|t| t.to_ascii_lowercase().contains("ipad-pro"))
            .max()
            .cloned();
    }
    if q_norm == "ipad-air" {
        return supported
            .iter()
            .filter(|t| t.to_ascii_lowercase().contains("ipad-air"))
            .max()
            .cloned();
    }

    // Exact identifier or normalized suffix match (e.g. "iPhone 18 Pro", "iPad Pro 13-inch").
    if let Some(exact) = supported.iter().find(|t| {
        t.eq_ignore_ascii_case(device_query.trim())
            || normalize_device_type_token(t.rsplit('.').next().unwrap_or(t)) == q_norm
    }) {
        return Some(exact.clone());
    }
    supported
        .iter()
        .filter(|t| normalize_device_type_token(t).contains(&q_norm))
        .min_by_key(|t| t.len())
        .cloned()
}

/// Choose `(runtime_identifier, device_type_identifier)` for creating a temporary simulator
/// matching `device_query` (e.g. `iphone-se`, `iphone-pro`, `iphone-duo`, `ipad`, `iPhone 17e`),
/// honoring `runtime_filter`, `min_os`, and `preferred_runtime_id`.
pub fn choose_runtime_for_device_query(
    runtimes: &[SimRuntimeInfo],
    device_query: &str,
    runtime_filter: Option<&str>,
    min_os: Option<&str>,
    preferred_runtime_id: Option<&str>,
) -> Option<(String, String)> {
    let eligible: Vec<&SimRuntimeInfo> = runtimes
        .iter()
        .filter(|r| runtime_matches_version_filter(r, runtime_filter, min_os))
        .collect();
    let pick = |r: &SimRuntimeInfo| {
        pick_device_type_for_query(&r.supported_device_types, device_query)
            .map(|dt| (r.identifier.clone(), dt))
    };
    let wants_latest = runtime_filter
        .map(str::trim)
        .is_some_and(|f| f.eq_ignore_ascii_case("latest"));
    if !wants_latest
        && let Some(pref) = preferred_runtime_id
        && let Some(hit) = eligible
            .iter()
            .copied()
            .find(|r| r.identifier == pref)
            .and_then(pick)
    {
        return Some(hit);
    }
    let mut sorted = eligible;
    sorted.sort_by_key(|r| std::cmp::Reverse(version_key(&r.version)));
    sorted.into_iter().find_map(pick)
}

/// Human-readable short device name from a CoreSimulator device type identifier
/// (e.g. `com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation` -> `iPhone SE 3rd generation`).
pub fn format_device_type_short_name(device_type_id: &str) -> String {
    let tail = device_type_id.rsplit('.').next().unwrap_or(device_type_id);
    tail.replace("--", " ")
        .replace('-', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The simulator compact cells ran on, as reported in `xcloom matrix` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactSimulatorInfo {
    pub udid: String,
    pub device_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// `true` when xcloom created it for this sweep (it is deleted afterwards).
    pub created: bool,
}

/// A compact simulator for one sweep; a temporary one is shut down and deleted on drop.
#[derive(Debug)]
pub struct CompactSimulator {
    info: CompactSimulatorInfo,
    deleted: bool,
}

fn simctl(args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("/usr/bin/xcrun")
        .arg("simctl")
        .args(args)
        .output()
        .with_context(|| format!("running xcrun simctl {}", args.join(" ")))?;
    if !out.status.success() {
        bail!(
            "xcrun simctl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

/// Full runtime identifier of simulator `udid` (`com.apple.CoreSimulator.SimRuntime.iOS-27-0`).
fn runtime_of(udid: &str) -> Option<String> {
    let raw = simctl(&["list", "devices", "-j"]).ok()?;
    let doc: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    doc["devices"].as_object()?.iter().find_map(|(rt, devs)| {
        devs.as_array()?
            .iter()
            .any(|d| d["udid"].as_str() == Some(udid))
            .then(|| rt.clone())
    })
}

impl CompactSimulator {
    /// The simulator `udid` the caller chose; it is used as is and never deleted.
    pub fn existing(udid: &str) -> Self {
        // One device listing gives both the device type and the runtime.
        let listing = simctl(&["list", "devices", "-j"])
            .ok()
            .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
            .unwrap_or_default();
        Self {
            info: compact_info_from_listing(&listing, udid),
            deleted: false,
        }
    }

    /// Create a temporary SE-class simulator, on `main_udid`'s runtime when it has one.
    pub fn create_temporary(main_udid: Option<&str>) -> Result<Self> {
        Self::create_temporary_for_query("iphone-se", None, None, main_udid)
    }

    /// Create a temporary simulator matching `device_query` (e.g. `iphone-se`, `iphone-pro`,
    /// `ipad`, `iPhone 18 Pro`), honoring optional `runtime_filter`, `min_os`, and preferring
    /// `preferred_runtime_udid`'s runtime when compatible. Automatically shut down and deleted on
    /// [`Self::finish`] or [`Drop`].
    pub fn create_temporary_for_query(
        device_query: &str,
        runtime_filter: Option<&str>,
        min_os: Option<&str>,
        preferred_runtime_udid: Option<&str>,
    ) -> Result<Self> {
        let runtimes = parse_ios_runtimes_json(&simctl(&["list", "runtimes", "-j"])?)?;
        let main_runtime = preferred_runtime_udid.and_then(runtime_of);
        let Some((runtime, device_type)) = choose_runtime_for_device_query(
            &runtimes,
            device_query,
            runtime_filter,
            min_os,
            main_runtime.as_deref(),
        ) else {
            bail!(
                "no installed iOS simulator runtime supports device type '{}' (runtime={:?}, min_os={:?}); \
                 install one in Xcode > Settings > Components or check `xcrun simctl list devicetypes`",
                device_query.trim(),
                runtime_filter,
                min_os
            );
        };
        let label = format_device_type_short_name(&device_type);
        let temp_name = if device_query.eq_ignore_ascii_case("iphone-se")
            || device_query.eq_ignore_ascii_case("compact")
        {
            COMPACT_SIMULATOR_NAME.to_string()
        } else {
            format!("XCLoom {label} (temporary)")
        };
        let out = simctl(&["create", &temp_name, &device_type, &runtime])?;
        let udid = String::from_utf8_lossy(&out).trim().to_string();
        if udid.is_empty() {
            bail!("xcrun simctl create printed no UDID");
        }
        Ok(Self {
            info: CompactSimulatorInfo {
                udid,
                device_type,
                runtime: Some(runtime),
                created: true,
            },
            deleted: false,
        })
    }

    pub fn udid(&self) -> &str {
        &self.info.udid
    }

    pub fn info(&self) -> &CompactSimulatorInfo {
        &self.info
    }

    /// Delete a temporary simulator now (it must be shut down); a no-op for a caller's one.
    pub fn finish(mut self) -> Result<()> {
        self.delete_if_created()
    }

    fn delete_if_created(&mut self) -> Result<()> {
        if !self.info.created || self.deleted {
            return Ok(());
        }
        self.deleted = true;
        // A failed sweep can leave it booted; shutting down a device that is not booted fails
        // harmlessly.
        let _ = simctl(&["shutdown", &self.info.udid]);
        simctl(&["delete", &self.info.udid]).map(|_| ())
    }
}

impl Drop for CompactSimulator {
    fn drop(&mut self) {
        if let Err(err) = self.delete_if_created() {
            eprintln!(
                "xcloom: warning: could not delete temporary simulator {}: {err:#}",
                self.info.udid
            );
        }
    }
}

/// `udid`'s device type and full runtime identifier from one `simctl list devices -j` document
/// (pure). A simulator missing from it keeps its UDID with an empty type and no runtime.
pub fn compact_info_from_listing(doc: &serde_json::Value, udid: &str) -> CompactSimulatorInfo {
    let found = doc["devices"].as_object().and_then(|by_runtime| {
        by_runtime.iter().find_map(|(rt, devs)| {
            let dev = devs
                .as_array()?
                .iter()
                .find(|d| d["udid"].as_str() == Some(udid))?;
            Some((
                rt.clone(),
                dev["deviceTypeIdentifier"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
            ))
        })
    });
    CompactSimulatorInfo {
        udid: udid.to_string(),
        device_type: found.as_ref().map(|(_, t)| t.clone()).unwrap_or_default(),
        runtime: found.map(|(rt, _)| rt),
        created: false,
    }
}

/// Device type identifier of simulator `udid`, read from `simctl list devices -j`.
pub fn runtime_device_type(udid: &str) -> Option<String> {
    let raw = simctl(&["list", "devices", "-j"]).ok()?;
    let doc: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    doc["devices"].as_object()?.values().find_map(|devs| {
        devs.as_array()?
            .iter()
            .find(|d| d["udid"].as_str() == Some(udid))?
            .get("deviceTypeIdentifier")?
            .as_str()
            .map(str::to_string)
    })
}

/// Human display name of simulator `udid`, read from `simctl list devices -j`.
pub fn simulator_display_name(udid: &str) -> Option<String> {
    let raw = simctl(&["list", "devices", "-j"]).ok()?;
    let doc: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    doc["devices"].as_object()?.values().find_map(|devs| {
        devs.as_array()?
            .iter()
            .find(|d| d["udid"].as_str() == Some(udid))?
            .get("name")?
            .as_str()
            .map(str::to_string)
    })
}

/// Device families a `--devices` entry may name besides a model or simulator name.
const DEVICE_QUERY_ALIASES: &[&str] = &[
    "iphone",
    "iphone-se",
    "iphone-pro",
    "iphone-pro-max",
    "iphone-air",
    "iphone-duo",
    "ipad",
    "ipad-mini",
    "ipad-pro",
    "ipad-air",
];

/// Why `query` names no simulator this Mac can lease or create, with the closest known name, or
/// `None` when it does name one: a UDID, the name of an installed simulator, or a device type an
/// installed iOS runtime supports (`iphone-se`, `ipad`, `iPhone 18 Pro`). `--runtime` and
/// `--min-os` are not applied here; the lease reports a runtime that does not fit.
pub fn unknown_device_query(
    runtimes: &[SimRuntimeInfo],
    simulator_names: &[String],
    query: &str,
) -> Option<String> {
    let q = query.trim();
    if crate::validate_lease_udid(q).is_ok()
        || simulator_names.iter().any(|n| n.eq_ignore_ascii_case(q))
        || choose_runtime_for_device_query(runtimes, q, None, None, None).is_some()
    {
        return None;
    }
    let models: Vec<String> = runtimes
        .iter()
        .flat_map(|r| &r.supported_device_types)
        .map(|t| normalize_device_type_token(t.rsplit('.').next().unwrap_or(t)))
        .collect();
    let q_norm = normalize_device_type_token(q);
    let names = DEVICE_QUERY_ALIASES
        .iter()
        .copied()
        .chain(models.iter().map(String::as_str));
    let hint = xcloom_core::suggest::closest_name(&q_norm, names)
        .map(|s| format!(" (did you mean '{s}'?)"))
        .unwrap_or_default();
    Some(format!(
        "unknown device '{q}'{hint}; use a family ({}), a simulator name, a UDID, or a model from `xcrun simctl list devicetypes`",
        DEVICE_QUERY_ALIASES.join(", ")
    ))
}

/// [`unknown_device_query`] for each of `queries`, against this Mac's installed runtimes and
/// simulators (`simctl list`, which reads and boots nothing). `Ok(None)` when every query names
/// a device. Fails when `simctl` cannot list them.
pub fn check_device_queries(queries: &[String]) -> Result<Option<String>> {
    if queries.is_empty() {
        return Ok(None);
    }
    let runtimes = parse_ios_runtimes_json(&simctl(&["list", "runtimes", "-j"])?)?;
    let raw = simctl(&["list", "devices", "-j"])?;
    let doc: serde_json::Value =
        serde_json::from_slice(&raw).context("parsing simctl list devices -j")?;
    let names: Vec<String> = doc["devices"]
        .as_object()
        .into_iter()
        .flat_map(|by_runtime| by_runtime.values())
        .filter_map(serde_json::Value::as_array)
        .flatten()
        .filter_map(|d| d["name"].as_str().map(str::to_string))
        .collect();
    Ok(queries
        .iter()
        .find_map(|q| unknown_device_query(&runtimes, &names, q)))
}

/// `true` for an SE-class (375x667pt) device type.
pub fn is_compact_device_type(device_type: &str) -> bool {
    COMPACT_DEVICE_TYPES.contains(&device_type)
}

#[cfg(test)]
mod query_tests {
    use super::*;

    fn sample_runtimes() -> Vec<SimRuntimeInfo> {
        vec![
            SimRuntimeInfo {
                identifier: "com.apple.CoreSimulator.SimRuntime.iOS-26-1".into(),
                version: "26.1".into(),
                supported_device_types: vec![
                    "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation".into(),
                    "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro".into(),
                    "com.apple.CoreSimulator.SimDeviceType.iPad-mini-A17-Pro".into(),
                ],
            },
            SimRuntimeInfo {
                identifier: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
                version: "27.3".into(),
                supported_device_types: vec![
                    "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation".into(),
                    "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".into(),
                    "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro-Max".into(),
                    "com.apple.CoreSimulator.SimDeviceType.iPhone-Air".into(),
                    "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo".into(),
                    "com.apple.CoreSimulator.SimDeviceType.iPad-Pro-13-inch-M5-16GB".into(),
                    "com.apple.CoreSimulator.SimDeviceType.iPad-mini-A17-Pro".into(),
                ],
            },
        ]
    }

    #[test]
    fn choose_runtime_for_device_query_resolves_families_and_filters() {
        let rts = sample_runtimes();
        let (rt, dt) =
            choose_runtime_for_device_query(&rts, "iphone-se", None, None, None).unwrap();
        assert_eq!(rt, "com.apple.CoreSimulator.SimRuntime.iOS-27-3");
        assert!(dt.ends_with("iPhone-SE-3rd-generation"));

        let (_, dt_pro) =
            choose_runtime_for_device_query(&rts, "iphone-pro", None, None, None).unwrap();
        assert!(dt_pro.ends_with("iPhone-18-Pro"));

        let (_, dt_max) =
            choose_runtime_for_device_query(&rts, "iphone-pro-max", None, None, None).unwrap();
        assert!(dt_max.ends_with("iPhone-18-Pro-Max"));

        let (_, dt_duo) =
            choose_runtime_for_device_query(&rts, "iphone-duo", None, None, None).unwrap();
        assert!(dt_duo.ends_with("iPhone-Duo"));

        let (_, dt_ipad) = choose_runtime_for_device_query(&rts, "ipad", None, None, None).unwrap();
        assert!(dt_ipad.contains("iPad-Pro"));

        let (_, dt_mini) =
            choose_runtime_for_device_query(&rts, "ipad-mini", None, None, None).unwrap();
        assert!(dt_mini.contains("iPad-mini"));

        let (rt_26, dt_17) =
            choose_runtime_for_device_query(&rts, "iphone-pro", Some("26.1"), None, None).unwrap();
        assert_eq!(rt_26, "com.apple.CoreSimulator.SimRuntime.iOS-26-1");
        assert!(dt_17.ends_with("iPhone-17-Pro"));

        assert!(
            choose_runtime_for_device_query(&rts, "iphone-duo", None, Some("28.0"), None).is_none()
        );
    }

    #[test]
    fn unknown_device_query_accepts_families_models_names_and_udids_and_suggests_the_rest() {
        let rts = sample_runtimes();
        let names = vec!["Team Phone".to_string()];
        for ok in [
            "iphone-se",
            "IPHONE-PRO",
            "ipad",
            "ipad-mini",
            "iPhone 18 Pro",
            "iPhone-Air",
            "team phone",
            "8A3C1F2E-1B2C-4D5E-8F90-0A1B2C3D4E5F",
        ] {
            assert_eq!(unknown_device_query(&rts, &names, ok), None, "{ok}");
        }
        let err = unknown_device_query(&rts, &names, "iphon-se").unwrap();
        assert!(err.contains("unknown device 'iphon-se'"), "{err}");
        assert!(err.contains("did you mean 'iphone-se'"), "{err}");
        let err = unknown_device_query(&rts, &names, "ipda").unwrap();
        assert!(err.contains("did you mean 'ipad'"), "{err}");
        assert!(unknown_device_query(&rts, &names, "galaxy-s24").is_some());
        // With no runtime installed nothing can be created, so every model is unknown.
        assert!(unknown_device_query(&[], &[], "iphone-se").is_some());
    }

    #[test]
    fn format_device_type_short_name_strips_reverse_dns_prefix() {
        assert_eq!(
            format_device_type_short_name(
                "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation"
            ),
            "iPhone SE 3rd generation"
        );
    }

    #[test]
    fn generic_family_query_skips_custom_project_and_temporary_simulators() {
        let custom_se = crate::SimulatorDevice {
            udid: "11111111-2222-3333-4444-555555555551".into(),
            name: "Custom Project SE".into(),
            state: "Shutdown".into(),
            runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation".into(),
            platform_family: crate::SimPlatformFamily::Ios,
            is_available: true,
        };
        let temp_se = crate::SimulatorDevice {
            udid: "11111111-2222-3333-4444-555555555552".into(),
            name: "XCLoom Compact SE (temporary)".into(),
            state: "Shutdown".into(),
            runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation".into(),
            platform_family: crate::SimPlatformFamily::Ios,
            is_available: true,
        };
        let stock_se = crate::SimulatorDevice {
            udid: "11111111-2222-3333-4444-555555555553".into(),
            name: "iPhone SE (3rd generation)".into(),
            state: "Shutdown".into(),
            runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation".into(),
            platform_family: crate::SimPlatformFamily::Ios,
            is_available: true,
        };

        // Without any stock-named SE, generic `iphone-se` returns empty so callers create a clean
        // temporary simulator instead of borrowing another project's custom simulator.
        let only_custom = vec![custom_se.clone(), temp_se.clone()];
        let generic_none =
            crate::select_shutdown_candidates_for_query(&only_custom, "iphone-se", None, None)
                .unwrap();
        assert!(
            generic_none.is_empty(),
            "generic family query must skip custom/temporary sims, got: {generic_none:?}"
        );

        // Explicit custom simulator name still matches directly.
        let explicit = crate::select_shutdown_candidates_for_query(
            &only_custom,
            "Custom Project SE",
            None,
            None,
        )
        .unwrap();
        assert_eq!(explicit.len(), 1);
        assert_eq!(explicit[0].udid, custom_se.udid);

        // When a stock Apple-named SE exists, generic `iphone-se` selects only the stock SE.
        let with_stock = vec![custom_se, temp_se, stock_se.clone()];
        let generic_stock =
            crate::select_shutdown_candidates_for_query(&with_stock, "iphone-se", None, None)
                .unwrap();
        assert_eq!(generic_stock.len(), 1);
        assert_eq!(generic_stock[0].udid, stock_se.udid);
    }
}
