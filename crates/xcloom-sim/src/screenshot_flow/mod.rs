//! `sim screenshot` orchestration shared by the CLI and MCP `xcloom_sim` `screenshot`:
//! - pre-validation of Duo display flags, device capabilities, and launch/locale flags before any
//!   destructive `--clean-install` uninstall (and propagating genuine `simctl uninstall` failures)
//! - `--clean-install` (`simctl uninstall` before reinstall using `CFBundleIdentifier`)
//! - `--launch auto` (resolve `CFBundleIdentifier` from `--install <APP>/Info.plist`)
//! - `--terminate-first` (terminates before install/launch; automatic with `--launch-arg` or
//!   `--clean-install`)
//! - quoted `-AppleLanguages ("<lang>")` + `-AppleLocale <locale>`
//! - `--duo-display inner|cover|both` + `--inner-out` harmonization and iPhone Duo display choice
//!   with one alternate-display fallback when the hinge state is unknown
//! - post-capture health check (pre-launch `.ips` snapshot + exact bundle/executable matching +
//!   launchctl state: `app_crashed` vs `app_exited` vs `liveness_warning`)
//! - bounded adaptive retry (up to 2) preserving `report.installed` and the caller's `settle_ms`
//!
//! Callers render the [`HardenedScreenshotOutcome`]; nothing here prints.

use crate::capture::LAUNCH_SCREENSHOT_SETTLE_MS;
use crate::daemon::{DaemonRequest, DaemonRpcError, DaemonSendStage, SimDaemonClient};
use crate::display::SimDisplayTarget;
use crate::error::SimError;
use crate::posture::{default_duo_display_for_hinge_angle, recorded_hinge_angle};
use crate::telemetry::{diagnostic_reports_dir, ips_matches_udid, sim_daemon_disabled_by_env};
use crate::ux_primitives::normalize_locale_and_region;
use crate::{
    capture_sim_screenshot, enumerate_sim_displays, resolve_app_bundle_id, SimScreenshotReport,
    SimScreenshotRequest, SimUiSettings,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

/// Maximum number of adaptive retries when a launched app is verified alive but `content_drawn`
/// returned `false` on the initial settle window.
pub const MAX_CONTENT_DRAWN_RETRIES: usize = 2;

/// One `sim screenshot`: the CLI flags and the MCP `xcloom_sim` `screenshot` arguments (MCP names).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScreenshotFlowRequest {
    #[serde(alias = "path")]
    pub out: PathBuf,
    pub udid: String,
    #[serde(deserialize_with = "crate::display::target::deserialize_opt_display")]
    pub display: Option<SimDisplayTarget>,
    /// `inner`, `cover`, or `both`.
    pub duo_display: Option<String>,
    pub duo_both: bool,
    pub inner_out: Option<PathBuf>,
    pub auto_unfold: bool,
    pub install: Option<PathBuf>,
    pub clean_install: bool,
    pub launch: Option<String>,
    pub terminate_first: bool,
    pub launch_args: Vec<String>,
    pub locale: Option<String>,
    pub wait_for: Option<String>,
    pub min_wait_ms: Option<u64>,
    pub status_bar: bool,
    pub appearance: Option<String>,
    pub content_size: Option<String>,
    pub increase_contrast: Option<bool>,
    pub settle_ms: Option<u64>,
    #[serde(alias = "keep_ui")]
    pub persist_ui: bool,
    pub timeout_ms: Option<u64>,
}

/// Read `CFBundleExecutable` opportunistically from an `.app` bundle's `Info.plist` (XML or binary).
pub fn read_optional_bundle_executable(app_path: &Path) -> Option<String> {
    for cand in [
        app_path.join("Info.plist"),
        app_path.join("Contents").join("Info.plist"),
    ] {
        if !cand.is_file() {
            continue;
        }
        let Ok(val) = plist::Value::from_file(&cand) else {
            continue;
        };
        if let Some(exec) = val
            .as_dictionary()
            .and_then(|d| d.get("CFBundleExecutable"))
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(exec.to_string());
        }
    }
    None
}

/// Build validated, properly quoted Apple launch arguments for `--locale` (`-AppleLanguages
/// ("<lang>") -AppleLocale <locale>`), supporting standard locales (`zh_CN`, `en_US`, `ja-JP`) as
/// well as ICU `@key=val` suffixes (e.g. `en_US@rg=gbzzzz`) without breaking plist array parsing.
pub fn build_quoted_locale_launch_args(
    locale: Option<&str>,
    launch_args: &[String],
) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(launch_args.len() + 4);
    if let Some(raw) = locale.map(str::trim).filter(|s| !s.is_empty()) {
        let (base_part, icu_suffix) = match raw.split_once('@') {
            Some((b, s)) => (b, Some(s)),
            None => (raw, None),
        };
        let (norm_locale, norm_lang, _) = normalize_locale_and_region(base_part, None)?;
        let final_locale = if let Some(suf) = icu_suffix {
            if suf.is_empty()
                || !suf
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '=' | ';' | '_' | '-'))
            {
                bail!("invalid locale ICU suffix '@{suf}' in '{raw}'");
            }
            format!("{norm_locale}@{suf}")
        } else {
            norm_locale
        };
        out.push("-AppleLanguages".to_string());
        out.push(format!("(\"{norm_lang}\")"));
        out.push("-AppleLocale".to_string());
        out.push(final_locale);
    }
    out.extend(launch_args.iter().cloned());
    Ok(out)
}

/// Resolved install/launch pre-steps for `xcloom sim screenshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedScreenshotLaunchPlan {
    pub uninstall_bundle_id: Option<String>,
    pub effective_launch: Option<String>,
    pub executable_hint: Option<String>,
    pub terminate_before_launch: bool,
}

/// Validate `--clean-install`, `--launch auto`, `--terminate-first`, and `--locale` combinations
/// and resolve the target bundle ID cleanly before mutating the simulator.
///
/// Only requires parsing `<app>/Info.plist` when `--clean-install`, `--launch auto`, or implicit
/// install-launch (`--install` without `--launch`) is requested; when an explicit `--launch <ID>`
/// is supplied without `--clean-install`, `CFBundleExecutable` is read opportunistically.
pub fn resolve_screenshot_launch_plan(
    install: Option<&Path>,
    launch: Option<&str>,
    clean_install: bool,
    terminate_first: bool,
    launch_args: &[String],
    locale: Option<&str>,
) -> Result<ResolvedScreenshotLaunchPlan> {
    if clean_install && install.is_none() {
        return Err(SimError::err(
            "usage_error",
            "--clean-install requires --install <APP_PATH>",
        ));
    }

    let trimmed_launch = launch.map(str::trim).filter(|s| !s.is_empty());
    let launch_is_auto = trimmed_launch.is_some_and(|s| s.eq_ignore_ascii_case("auto"));
    if launch_is_auto && install.is_none() {
        return Err(SimError::err(
            "usage_error",
            "--launch auto requires --install <APP_PATH>",
        ));
    }

    let has_locale = locale.map(str::trim).is_some_and(|s| !s.is_empty());
    if has_locale && trimmed_launch.is_none() && install.is_none() {
        return Err(SimError::err(
            "usage_error",
            "--locale needs --launch <bundle id> or --install <app>",
        ));
    }
    if !launch_args.is_empty() && trimmed_launch.is_none() && install.is_none() {
        return Err(SimError::err(
            "usage_error",
            "--launch-arg needs --launch <bundle id> or --install <app>",
        ));
    }

    let needs_plist_bundle_id = clean_install || launch_is_auto || trimmed_launch.is_none();
    let installed_bundle_id = match (install, needs_plist_bundle_id) {
        (Some(app), true) => Some(resolve_app_bundle_id(app, None)?),
        _ => None,
    };
    let executable_hint = install.and_then(read_optional_bundle_executable);

    let effective_launch = if launch_is_auto {
        installed_bundle_id.clone()
    } else if let Some(explicit) = trimmed_launch {
        Some(explicit.to_string())
    } else {
        installed_bundle_id.clone()
    };

    let uninstall_bundle_id = if clean_install {
        installed_bundle_id
    } else {
        None
    };

    let terminate_before_launch =
        effective_launch.is_some() && (terminate_first || !launch_args.is_empty() || clean_install);

    Ok(ResolvedScreenshotLaunchPlan {
        uninstall_bundle_id,
        effective_launch,
        executable_hint,
        terminate_before_launch,
    })
}

/// Resolved Duo / display parameters passed to `SimScreenshotRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDuoDisplayTarget {
    pub display: Option<SimDisplayTarget>,
    pub duo_both: bool,
    pub auto_selected_duo_display: bool,
    /// `true` when bare Duo default fell back to `"primary"` without a recorded hinge angle so
    /// capture can fall back to `"primary-1"` if cover is inactive/undrawn.
    pub auto_selected_unknown_hinge: bool,
    /// `true` when the caller explicitly requested a Duo-only mode (`--duo-both`, `--duo-display`,
    /// or `--display cover/inner/primary/primary-1/secondary`).
    pub requires_duo_device: bool,
}

/// Best-effort hint from `xcrun simctl io <udid> enumerate` output when no hinge angle was
/// recorded in this boot session: returns `Some("primary-1")` only when output explicitly marks
/// `primary-1` / inner display active and `primary` inactive.
pub fn infer_duo_display_from_enumerate_output(raw: &str) -> Option<SimDisplayTarget> {
    let low = raw.to_ascii_lowercase();
    if !low.contains("primary-1") {
        return None;
    }
    let inner_active = low.contains("primary-1")
        && (low.contains("primary-1 (active)") || low.contains("primary-1: active"));
    let cover_active = low.contains("primary (active)") || low.contains("primary: active");
    if inner_active && !cover_active {
        Some(SimDisplayTarget::Primary1)
    } else if cover_active && !inner_active {
        Some(SimDisplayTarget::Primary)
    } else {
        None
    }
}

/// Harmonize `--duo-display`, `--display`, `--duo-both`, `--inner-out`, and `--auto-unfold`,
/// normalize aliases (including `--display secondary` -> `primary-1`), and auto-select the active
/// iPhone Duo display when none was explicitly passed so bare `xcloom sim screenshot <out>` never
/// hits CoreSimulator `EINVAL` (`NSPOSIXErrorDomain code=22`).
#[allow(clippy::too_many_arguments)]
pub fn resolve_duo_display_target(
    display: Option<SimDisplayTarget>,
    duo_both: bool,
    duo_display: Option<&str>,
    inner_out: Option<&Path>,
    auto_unfold: bool,
    is_iphone_duo: bool,
    hinge_angle_deg: Option<f64>,
    enumerate_hint: Option<&str>,
) -> Result<ResolvedDuoDisplayTarget> {
    let explicit_display = display;
    let explicit_duo_display = duo_display
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    if explicit_duo_display.is_some() && (explicit_display.is_some() || duo_both) {
        return Err(SimError::err(
            "usage_error",
            "--duo-display cannot be combined with --display or --duo-both",
        ));
    }
    if duo_both && explicit_display.is_some() {
        return Err(SimError::err(
            "usage_error",
            "--duo-both captures both displays; drop --display",
        ));
    }

    let (mut eff_display, eff_duo_both) = match explicit_duo_display.as_deref() {
        Some("both") => (None, true),
        Some(other) => match other.parse::<SimDisplayTarget>() {
            Ok(t @ (SimDisplayTarget::Primary | SimDisplayTarget::Primary1)) => (Some(t), false),
            _ => {
                return Err(SimError::err(
                    "usage_error",
                    format!("invalid --duo-display '{other}' (expected inner, cover, or both)"),
                ));
            }
        },
        None => (explicit_display, duo_both),
    };

    if inner_out.is_some() && !eff_duo_both {
        return Err(SimError::err(
            "usage_error",
            "--inner-out requires --duo-both or --duo-display both",
        ));
    }

    let targets_inner = eff_display.is_some_and(SimDisplayTarget::is_inner_unfolded);
    if auto_unfold && !eff_duo_both && !targets_inner {
        return Err(SimError::err(
            "usage_error",
            "--auto-unfold requires --duo-both, --duo-display inner|both, or --display inner",
        ));
    }

    let requires_duo_device = eff_duo_both
        || explicit_duo_display.is_some()
        || eff_display.is_some_and(|d| d.device_name().is_some());

    let mut auto_selected = false;
    let mut unknown_hinge = false;
    if is_iphone_duo && !eff_duo_both && eff_display.is_none() {
        let chosen = if let Some(deg) = hinge_angle_deg {
            default_duo_display_for_hinge_angle(Some(deg))
        } else if let Some(enum_disp) =
            enumerate_hint.and_then(infer_duo_display_from_enumerate_output)
        {
            enum_disp
        } else {
            unknown_hinge = true;
            default_duo_display_for_hinge_angle(None)
        };
        eff_display = Some(chosen);
        auto_selected = true;
    }

    Ok(ResolvedDuoDisplayTarget {
        display: eff_display,
        duo_both: eff_duo_both,
        auto_selected_duo_display: auto_selected,
        auto_selected_unknown_hinge: unknown_hinge,
        requires_duo_device,
    })
}

/// Process state parsed from `xcrun simctl spawn <udid> launchctl list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchctlAppState {
    Alive { pid: u32 },
    Exited { status: Option<i32> },
    NotRunning,
}

fn launchctl_label_matches_bundle(label: &str, bundle_id: &str) -> bool {
    let label = label.trim();
    let bundle = bundle_id.trim();
    if label.is_empty() || bundle.is_empty() {
        return false;
    }
    if label.eq_ignore_ascii_case(bundle) {
        return true;
    }
    let label_low = label.to_ascii_lowercase();
    let bundle_low = bundle.to_ascii_lowercase();
    if let Some(rest) = label_low.strip_prefix("uikitapplication:")
        && let Some(after) = rest.strip_prefix(&bundle_low)
    {
        return after.is_empty() || after.starts_with('[');
    }
    if let Some(rest) = label_low.strip_prefix("application.")
        && let Some(after) = rest.strip_prefix(&bundle_low)
    {
        if after.is_empty() {
            return true;
        }
        if let Some(tail) = after.strip_prefix('.') {
            return !tail.is_empty()
                && tail
                    .split('.')
                    .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()));
        }
    }
    false
}

/// Parse `xcrun simctl spawn <udid> launchctl list` stdout for a specific app `bundle_id`.
pub fn parse_launchctl_list_for_bundle(raw: &str, bundle_id: &str) -> LaunchctlAppState {
    let mut exited: Option<Option<i32>> = None;
    for line in raw.lines() {
        let mut cols = line.split_whitespace();
        let Some(pid_col) = cols.next() else { continue };
        let Some(status_col) = cols.next() else {
            continue;
        };
        let Some(label_col) = cols.next() else {
            continue;
        };
        if pid_col.eq_ignore_ascii_case("pid") {
            continue;
        }
        if !launchctl_label_matches_bundle(label_col, bundle_id) {
            continue;
        }
        if let Ok(pid) = pid_col.parse::<u32>()
            && pid > 0
        {
            return LaunchctlAppState::Alive { pid };
        }
        exited = Some(status_col.parse::<i32>().ok());
    }
    match exited {
        Some(status) => LaunchctlAppState::Exited { status },
        None => LaunchctlAppState::NotRunning,
    }
}

/// Fresh `.ips` crash match parsed directly from an Apple `.ips` crash report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedIpsCrash {
    pub path: PathBuf,
    pub pid: Option<u32>,
    pub summary: String,
}

/// Parse an Apple `.ips` v2 crash payload and return `Some(MatchedIpsCrash)` ONLY if:
/// 1. The report targets `udid` (verified via [`ips_matches_udid`]), AND
/// 2. Its header `bundleID` (or body `bundleInfo.CFBundleIdentifier`) equals `bundle_id` exactly
///    (case-insensitive), OR when no bundle ID is present in the `.ips`, its `app_name` / `procName`
///    equals `executable_hint` exactly. Never substring-matches generic bundle segments like `"app"`.
pub fn match_ips_crash_for_launch(
    ips_path: &Path,
    ips_raw: &str,
    udid: &str,
    bundle_id: &str,
    executable_hint: Option<&str>,
) -> Option<MatchedIpsCrash> {
    if !ips_matches_udid(ips_raw, udid) {
        return None;
    }
    let mut lines = ips_raw.lines();
    let header_line = lines.next()?.trim();
    let header: Value = serde_json::from_str(header_line).ok()?;
    let body_raw: String = lines.collect::<Vec<_>>().join("\n");
    let body: Option<Value> = serde_json::from_str(body_raw.trim()).ok();

    let header_bundle = header
        .get("bundleID")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let body_bundle = body
        .as_ref()
        .and_then(|b| b.get("bundleInfo"))
        .and_then(|bi| bi.get("CFBundleIdentifier"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let ips_bundle = header_bundle.or(body_bundle);

    let matches_target = if let Some(b) = ips_bundle {
        b.eq_ignore_ascii_case(bundle_id.trim())
    } else if let Some(exec) = executable_hint.map(str::trim).filter(|s| !s.is_empty()) {
        let app_name = header
            .get("app_name")
            .and_then(|v| v.as_str())
            .or_else(|| {
                body.as_ref()
                    .and_then(|b| b.get("procName"))
                    .and_then(|v| v.as_str())
            })
            .map(str::trim)
            .unwrap_or("");
        app_name.eq_ignore_ascii_case(exec)
    } else {
        false
    };

    if !matches_target {
        return None;
    }

    let pid = body
        .as_ref()
        .and_then(|b| b.get("pid"))
        .and_then(|v| v.as_u64())
        .or_else(|| header.get("pid").and_then(|v| v.as_u64()))
        .and_then(|p| u32::try_from(p).ok());

    let exc_type = body
        .as_ref()
        .and_then(|b| b.get("exception"))
        .and_then(|e| e.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("CRASH");
    let exc_sig = body
        .as_ref()
        .and_then(|b| b.get("exception"))
        .and_then(|e| e.get("signal"))
        .and_then(|v| v.as_str());
    let summary = match exc_sig {
        Some(sig) if !sig.is_empty() => format!("{exc_type} / {sig}"),
        _ => exc_type.to_string(),
    };

    Some(MatchedIpsCrash {
        path: ips_path.to_path_buf(),
        pid,
        summary,
    })
}

/// Post-capture health verdict for a launched simulator app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchedAppHealth {
    pub alive: bool,
    pub app_crashed: bool,
    pub app_exited: bool,
    pub pid: Option<u32>,
    pub crash_path: Option<PathBuf>,
    pub failure_code: Option<&'static str>,
    pub detail: Option<String>,
    pub liveness_warning: Option<String>,
}

/// Combine `launchctl list` liveness and fresh `.ips` crash evidence into a single fail-closed
/// verdict with zero false positives:
/// - If `launchctl list` proves PID `alive_pid` is running AND `.ips` has a DIFFERENT PID, ignore
///   the stale/prior-instance crash!
/// - If a fresh matching `.ips` crash exists (and does not contradict a live PID), report
///   `app_crashed = true` (`screenshot_app_crashed`).
/// - If `launchctl list` reports non-zero exit/signal status (`Exited { status: Some(s) }` where
///   `s != 0`), report `app_crashed = true`, `app_exited = true` (`screenshot_app_crashed`).
/// - If `launchctl list` reports clean exit (`status == 0` / `None`) or `NotRunning` with zero new
///   `.ips` crashes, report `app_exited = true`, `app_crashed = false` (`screenshot_app_exited`)
///   so callers fail closed without falsely blaming a crash.
/// - If `launchctl list` itself fails, surface `liveness_warning` explicitly instead of silently
///   pretending the check succeeded.
pub fn evaluate_launched_app_health(
    bundle_id: &str,
    udid: &str,
    liveness: Result<LaunchctlAppState>,
    recent_crash: Option<MatchedIpsCrash>,
) -> LaunchedAppHealth {
    // Cross-check `.ips` PID against live `launchctl` PID when both are known.
    let effective_crash = match (&liveness, recent_crash) {
        (Ok(LaunchctlAppState::Alive { pid: alive_pid }), Some(crash))
            if crash.pid.is_some_and(|cpid| cpid != *alive_pid) =>
        {
            None
        }
        (_, crash) => crash,
    };

    if let Some(crash) = effective_crash {
        return LaunchedAppHealth {
            alive: false,
            app_crashed: true,
            app_exited: false,
            pid: None,
            crash_path: Some(crash.path.clone()),
            failure_code: Some("screenshot_app_crashed"),
            detail: Some(format!(
                "{bundle_id} crashed back to SpringBoard on {udid} ({}); crash report: {}",
                crash.summary,
                crash.path.display()
            )),
            liveness_warning: None,
        };
    }

    match liveness {
        Ok(LaunchctlAppState::Alive { pid }) => LaunchedAppHealth {
            alive: true,
            app_crashed: false,
            app_exited: false,
            pid: Some(pid),
            crash_path: None,
            failure_code: None,
            detail: None,
            liveness_warning: None,
        },
        Ok(LaunchctlAppState::Exited { status: Some(code) }) if code != 0 => LaunchedAppHealth {
            alive: false,
            app_crashed: true,
            app_exited: true,
            pid: None,
            crash_path: None,
            failure_code: Some("screenshot_app_crashed"),
            detail: Some(format!(
                "{bundle_id} exited abnormally back to SpringBoard on {udid} (launchctl status {code})"
            )),
            liveness_warning: None,
        },
        Ok(LaunchctlAppState::Exited { status }) => {
            let status_desc = status
                .map(|s| format!("exit status {s}"))
                .unwrap_or_else(|| "no active PID".to_string());
            LaunchedAppHealth {
                alive: false,
                app_crashed: false,
                app_exited: true,
                pid: None,
                crash_path: None,
                failure_code: Some("screenshot_app_exited"),
                detail: Some(format!(
                    "{bundle_id} exited back to SpringBoard on {udid} ({status_desc}, no new .ips crash report)"
                )),
                liveness_warning: None,
            }
        }
        Ok(LaunchctlAppState::NotRunning) => LaunchedAppHealth {
            alive: false,
            app_crashed: false,
            app_exited: true,
            pid: None,
            crash_path: None,
            failure_code: Some("screenshot_app_exited"),
            detail: Some(format!(
                "{bundle_id} is not running on {udid} after launch (exited back to SpringBoard with no new .ips crash report)"
            )),
            liveness_warning: None,
        },
        Err(err) => LaunchedAppHealth {
            alive: true,
            app_crashed: false,
            app_exited: false,
            pid: None,
            crash_path: None,
            failure_code: None,
            detail: None,
            liveness_warning: Some(format!(
                "launchctl liveness check unavailable on {udid}: {err:#}"
            )),
        },
    }
}

/// Progressive settle budget (ms) for adaptive retry `retry_idx` (`1..=MAX_CONTENT_DRAWN_RETRIES`).
/// Never clamps a caller's explicit large `--settle-ms` downward and adds bounded increments to
/// small explicit budgets instead of forcing multi-tens-of-seconds waits.
pub fn adaptive_retry_settle_ms(base_settle_ms: u64, retry_idx: usize) -> u64 {
    match retry_idx {
        0 => base_settle_ms,
        1 => {
            let bump = (base_settle_ms / 2).clamp(2_000, 10_000);
            base_settle_ms.saturating_add(bump)
        }
        _ => {
            let bump = base_settle_ms.clamp(4_000, 20_000);
            base_settle_ms.saturating_add(bump)
        }
    }
}

/// Outcome of the hardened screenshot execution loop (including retry telemetry and health verdict).
#[derive(Debug, Clone)]
pub struct HardenedScreenshotOutcome {
    pub report: SimScreenshotReport,
    pub driver: Option<&'static str>,
    pub retry_count: usize,
    pub app_crashed: bool,
    pub app_exited: bool,
    pub crash_path: Option<PathBuf>,
    pub liveness_warning: Option<String>,
    pub failure_code: Option<&'static str>,
    pub failure_message: Option<String>,
}

fn absolutize_path_against(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

pub fn absolutize_screenshot_request(
    req: &SimScreenshotRequest,
    cwd: &Path,
) -> SimScreenshotRequest {
    let mut out = req.clone();
    out.out = absolutize_path_against(&req.out, cwd);
    out.inner_out = req
        .inner_out
        .as_ref()
        .map(|p| absolutize_path_against(p, cwd));
    out.install = req
        .install
        .as_ref()
        .map(|p| absolutize_path_against(p, cwd));
    out
}

/// Execute `SimScreenshotRequest` natively through the resident [`SimDaemonClient`] so warm
/// CoreSimulator display and `IOSurface` framebuffer handles are reused across CLI and MCP calls.
/// Falls back to in-process native CoreSimulator capture only when the daemon is explicitly
/// disabled (`XCLOOM_SIM_NO_DAEMON=1`) or unavailable before write (never falling back to `axe`).
pub fn capture_sim_screenshot_via_daemon(
    req: &SimScreenshotRequest,
) -> Result<(SimScreenshotReport, &'static str)> {
    capture_sim_screenshot_via_daemon_inner(req).map_err(screenshot_error)
}

/// Keep `simulator_not_booted` / `screenshot_timeout` as the `--json` error code, also when the
/// daemon returned the error as text.
fn screenshot_error(err: anyhow::Error) -> anyhow::Error {
    match crate::SimScreenshotError::from_error(&err) {
        Some(e) => SimError::err(e.code, e.message),
        None => err,
    }
}

fn capture_sim_screenshot_via_daemon_inner(
    req: &SimScreenshotRequest,
) -> Result<(SimScreenshotReport, &'static str)> {
    if !sim_daemon_disabled_by_env() {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let daemon_req = absolutize_screenshot_request(req, &cwd);
        // The read timeout follows the daemon's deadline for this request.
        let client = SimDaemonClient::default();
        match client.call(&DaemonRequest::CaptureScreenshot { req: daemon_req }) {
            Ok(resp) => {
                if !resp.ok {
                    return Err(resp.into_error("simulator daemon screenshot failed"));
                }
                let report = resp.screenshot_report.ok_or_else(|| {
                    anyhow::anyhow!("simulator daemon screenshot response missing report payload")
                })?;
                return Ok((report, "simulator_daemon"));
            }
            Err(err) => {
                let pre_write = err
                    .downcast_ref::<DaemonRpcError>()
                    .is_some_and(|e| e.stage == DaemonSendStage::PreWrite);
                let msg = format!("{err:#}");
                let daemon_unavailable = pre_write
                    || msg.contains("spawning resident simulator daemon")
                    || msg.contains("did not become ready");
                if !daemon_unavailable {
                    return Err(err);
                }
            }
        }
    }
    let report = capture_sim_screenshot(req)?;
    Ok((report, "native_in_process"))
}

impl HardenedScreenshotOutcome {
    pub fn is_ok(&self) -> bool {
        self.failure_code.is_none()
    }
}

/// Run capture + post-capture health verification + bounded adaptive retries when `content_drawn`
/// is `false` while the app process is verified alive, plus one alternate-display fallback when
/// bare iPhone Duo capture defaulted to `"primary"` without a recorded hinge angle.
pub fn execute_screenshot_loop_with<FCapture, FHealth>(
    base_req: &SimScreenshotRequest,
    max_retries: usize,
    allow_duo_alt_display_fallback: bool,
    mut capture_fn: FCapture,
    mut health_fn: FHealth,
) -> Result<HardenedScreenshotOutcome>
where
    FCapture: FnMut(&SimScreenshotRequest) -> Result<SimScreenshotReport>,
    FHealth: FnMut(&str, &str) -> LaunchedAppHealth,
{
    let mut current_req = base_req.clone();
    let base_settle = base_req.settle_ms.unwrap_or(LAUNCH_SCREENSHOT_SETTLE_MS);
    let mut retry_count = 0usize;
    let mut original_installed: Option<PathBuf> = base_req.install.clone();
    let mut tried_duo_alt_display = false;
    let mut last_liveness_warning: Option<String> = None;

    loop {
        let mut report = match capture_fn(&current_req) {
            Ok(r) => r,
            Err(err)
                if allow_duo_alt_display_fallback
                    && !tried_duo_alt_display
                    && current_req.display == Some(SimDisplayTarget::Primary) =>
            {
                tried_duo_alt_display = true;
                current_req.display = Some(SimDisplayTarget::Primary1);
                current_req.install = None;
                capture_fn(&current_req).with_context(|| {
                    format!(
                        "iPhone Duo default cover display failed ({err:#}) and inner display fallback also failed"
                    )
                })?
            }
            Err(err) => return Err(err),
        };

        if original_installed.is_none() && report.installed.is_some() {
            original_installed = report.installed.clone();
        } else if report.installed.is_none() && original_installed.is_some() {
            report.installed = original_installed.clone();
        }

        let launched_bundle = report
            .launched
            .clone()
            .or_else(|| current_req.launch.clone());

        if let Some(ref bundle_id) = launched_bundle {
            let health = health_fn(&report.udid, bundle_id);
            if health.liveness_warning.is_some() {
                last_liveness_warning = health.liveness_warning.clone();
            }
            if health.app_crashed || health.app_exited {
                let code = health.failure_code.unwrap_or(if health.app_crashed {
                    "screenshot_app_crashed"
                } else {
                    "screenshot_app_exited"
                });
                let msg = health.detail.unwrap_or_else(|| {
                    format!("{bundle_id} is not running on {} after launch", report.udid)
                });
                return Ok(HardenedScreenshotOutcome {
                    report,
                    driver: None,
                    retry_count,
                    app_crashed: health.app_crashed,
                    app_exited: health.app_exited,
                    crash_path: health.crash_path,
                    liveness_warning: last_liveness_warning,
                    failure_code: Some(code),
                    failure_message: Some(msg),
                });
            }

            if !report.content_drawn && health.alive {
                // If bare Duo defaulted to cover without a recorded hinge angle and cover drew
                // nothing while the app is alive, try the inner display (`primary-1`) once.
                if allow_duo_alt_display_fallback
                    && !tried_duo_alt_display
                    && current_req.display == Some(SimDisplayTarget::Primary)
                {
                    tried_duo_alt_display = true;
                    retry_count += 1;
                    current_req.install = None;
                    current_req.launch = Some(bundle_id.clone());
                    current_req.display = Some(SimDisplayTarget::Primary1);
                    current_req.settle_ms = Some(adaptive_retry_settle_ms(base_settle, 1));
                    continue;
                }
                if retry_count < max_retries {
                    retry_count += 1;
                    current_req.install = None;
                    current_req.launch = Some(bundle_id.clone());
                    current_req.settle_ms =
                        Some(adaptive_retry_settle_ms(base_settle, retry_count));
                    continue;
                }
            }
        }

        if let Some(msg) = report.launch_failure() {
            return Ok(HardenedScreenshotOutcome {
                report,
                driver: None,
                retry_count,
                app_crashed: false,
                app_exited: false,
                crash_path: None,
                liveness_warning: last_liveness_warning,
                failure_code: Some("screenshot_no_app_content"),
                failure_message: Some(msg),
            });
        }

        return Ok(HardenedScreenshotOutcome {
            report,
            driver: None,
            retry_count,
            app_crashed: false,
            app_exited: false,
            crash_path: None,
            liveness_warning: last_liveness_warning,
            failure_code: None,
            failure_message: None,
        });
    }
}

/// The `--json` / MCP document for `sim screenshot`, guaranteeing `"ok": true` on
/// success and `"ok": false` + `"error"` (+ `"app_crashed"` / `"app_exited"` / `"crash_path"` /
/// `"liveness_warning"`) on failure.
pub fn build_screenshot_json_document(outcome: &HardenedScreenshotOutcome) -> Result<Value> {
    let mut doc = serde_json::to_value(&outcome.report)?;
    if let Some(obj) = doc.as_object_mut() {
        obj.insert("ok".to_string(), Value::Bool(outcome.is_ok()));
        if let Some(driver) = outcome.driver {
            obj.insert("driver".to_string(), Value::String(driver.to_string()));
        }
        obj.insert("retry_count".to_string(), json!(outcome.retry_count));
        if outcome.app_crashed || outcome.report.launched.is_some() {
            obj.insert("app_crashed".to_string(), Value::Bool(outcome.app_crashed));
        }
        if outcome.app_exited {
            obj.insert("app_exited".to_string(), Value::Bool(true));
        }
        if let Some(ref cp) = outcome.crash_path {
            obj.insert(
                "crash_path".to_string(),
                Value::String(cp.display().to_string()),
            );
        }
        if let Some(ref warn) = outcome.liveness_warning {
            obj.insert("liveness_warning".to_string(), Value::String(warn.clone()));
        }
        if let (Some(code), Some(msg)) = (outcome.failure_code, outcome.failure_message.as_deref())
        {
            obj.insert(
                "error".to_string(),
                json!({"code": code, "message": msg, "exit_code": 1}),
            );
        }
    }
    Ok(doc)
}

fn best_effort_simctl_terminate(udid: &str, bundle_id: &str) {
    if !cfg!(target_os = "macos") {
        return;
    }
    let _ = Command::new("/usr/bin/xcrun")
        .args(["simctl", "terminate", udid, bundle_id])
        .output();
}

pub fn is_uninstall_not_installed_error(stderr: &str) -> bool {
    let low = stderr.to_ascii_lowercase();
    low.contains("not installed")
        || low.contains("does not exist")
        || low.contains("no such")
        || low.contains("unknown bundle")
        || low.contains("cannot find")
}

fn simctl_uninstall_for_clean_install(udid: &str, bundle_id: &str) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("xcrun simctl uninstall requires macOS");
    }
    let out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "uninstall", udid, bundle_id])
        .output()
        .with_context(|| format!("running `xcrun simctl uninstall {udid} {bundle_id}`"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !is_uninstall_not_installed_error(&stderr) {
            bail!(
                "`xcrun simctl uninstall {udid} {bundle_id}` failed before --clean-install: {stderr}"
            );
        }
    }
    Ok(())
}

fn snapshot_ips_files_in_dir(dir: &Path) -> HashMap<PathBuf, SystemTime> {
    let mut map = HashMap::new();
    for scan_dir in [dir.to_path_buf(), dir.join("Retired")] {
        let Ok(rd) = fs::read_dir(&scan_dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("ips") {
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                map.insert(p, mtime);
            }
        }
    }
    map
}

pub fn find_new_matching_ips_crash_in_dir(
    dir: &Path,
    pre_existing: &HashMap<PathBuf, SystemTime>,
    udid: &str,
    bundle_id: &str,
    executable_hint: Option<&str>,
) -> Option<MatchedIpsCrash> {
    let mut fresh: Vec<(PathBuf, SystemTime)> = Vec::new();
    for scan_dir in [dir.to_path_buf(), dir.join("Retired")] {
        let Ok(rd) = fs::read_dir(&scan_dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("ips") {
                continue;
            }
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            let is_new = match pre_existing.get(&p) {
                None => true,
                Some(prev) => mtime > *prev,
            };
            if is_new {
                fresh.push((p, mtime));
            }
        }
    }
    fresh.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (p, _) in fresh {
        if fs::metadata(&p).map(|m| m.len()).unwrap_or(u64::MAX) > 32 * 1024 * 1024 {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        if let Some(matched) =
            match_ips_crash_for_launch(&p, &raw, udid, bundle_id, executable_hint)
        {
            return Some(matched);
        }
    }
    None
}

fn query_sim_launchctl_state(udid: &str, bundle_id: &str) -> Result<LaunchctlAppState> {
    if !cfg!(target_os = "macos") {
        bail!("launchctl inspection requires macOS");
    }
    let out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "spawn", udid, "launchctl", "list"])
        .output()
        .with_context(|| format!("running `xcrun simctl spawn {udid} launchctl list`"))?;
    if !out.status.success() {
        bail!(
            "launchctl list failed on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(parse_launchctl_list_for_bundle(
        &String::from_utf8_lossy(&out.stdout),
        bundle_id,
    ))
}

/// Run one `sim screenshot` and return its outcome; a failed capture of the app (crash, exit,
/// no content) is in `failure_code`, not an `Err`, so the caller can still report the PNG.
pub fn run_screenshot_flow(opts: &ScreenshotFlowRequest) -> Result<HardenedScreenshotOutcome> {
    if opts.out.as_os_str().is_empty() {
        return Err(SimError::err(
            "usage_error",
            "missing output PNG path (pass `<OUT>` or `--output <PATH>`; MCP `path`)",
        ));
    }
    let resolved_out = opts.out.clone();

    // Pre-validate ALL flags, launch metadata, quoted locale args, and Duo device compatibility
    // BEFORE running any destructive `--clean-install` uninstall!
    let launch_plan = resolve_screenshot_launch_plan(
        opts.install.as_deref(),
        opts.launch.as_deref(),
        opts.clean_install,
        opts.terminate_first,
        &opts.launch_args,
        opts.locale.as_deref(),
    )?;
    let effective_launch_args =
        build_quoted_locale_launch_args(opts.locale.as_deref(), &opts.launch_args)?;

    let pre_duo = resolve_duo_display_target(
        opts.display,
        opts.duo_both,
        opts.duo_display.as_deref(),
        opts.inner_out.as_deref(),
        opts.auto_unfold,
        false,
        None,
        None,
    )?;

    let device = crate::require_booted_screenshot_target(&opts.udid).map_err(screenshot_error)?;
    let resolved_udid = device.udid.clone();

    if pre_duo.requires_duo_device && !device.is_iphone_duo() {
        bail!(
            "simulator '{}' ({resolved_udid}) is not an iPhone Duo; --duo-both, --duo-display, and --display cover/inner need an iPhone Duo simulator",
            device.name
        );
    }

    let duo_target = if device.is_iphone_duo() && !pre_duo.duo_both && pre_duo.display.is_none() {
        let hinge = recorded_hinge_angle(&resolved_udid);
        let enum_out = if hinge.is_none() {
            enumerate_sim_displays(&resolved_udid).ok()
        } else {
            None
        };
        resolve_duo_display_target(
            opts.display,
            opts.duo_both,
            opts.duo_display.as_deref(),
            opts.inner_out.as_deref(),
            opts.auto_unfold,
            true,
            hinge,
            enum_out.as_deref(),
        )?
    } else {
        pre_duo
    };

    if launch_plan.terminate_before_launch
        && let Some(ref bid) = launch_plan.effective_launch
    {
        best_effort_simctl_terminate(&resolved_udid, bid);
    }
    if let Some(ref uninstall_bid) = launch_plan.uninstall_bundle_id {
        best_effort_simctl_terminate(&resolved_udid, uninstall_bid);
        simctl_uninstall_for_clean_install(&resolved_udid, uninstall_bid)?;
    }

    let req = SimScreenshotRequest {
        udid: resolved_udid.clone(),
        out: resolved_out,
        display: duo_target.display,
        duo_both: duo_target.duo_both,
        inner_out: opts.inner_out.clone(),
        auto_unfold: opts.auto_unfold,
        install: opts.install.clone(),
        launch: launch_plan.effective_launch.clone(),
        launch_args: effective_launch_args,
        // Quoted `-AppleLanguages` / `-AppleLocale` are already prepended in `launch_args`.
        locale: None,
        wait_for: opts.wait_for.clone(),
        min_wait_ms: opts.min_wait_ms,
        status_bar: opts.status_bar,
        settle_ms: opts.settle_ms,
        ui: SimUiSettings {
            appearance: opts.appearance.clone(),
            content_size: opts.content_size.clone(),
            increase_contrast: opts.increase_contrast,
        },
        persist_ui: opts.persist_ui,
        timeout_ms: opts.timeout_ms,
    };

    let reports_dir = diagnostic_reports_dir();
    let pre_launch_ips = if req.launch.is_some() || req.install.is_some() {
        snapshot_ips_files_in_dir(&reports_dir)
    } else {
        HashMap::new()
    };
    let exec_hint = launch_plan.executable_hint.clone();
    let mut last_driver: Option<&'static str> = None;
    let mut outcome = execute_screenshot_loop_with(
        &req,
        MAX_CONTENT_DRAWN_RETRIES,
        duo_target.auto_selected_unknown_hinge,
        |r| {
            let (rep, drv) = capture_sim_screenshot_via_daemon(r)?;
            last_driver = Some(drv);
            Ok(rep)
        },
        |udid, bundle_id| {
            let liveness = query_sim_launchctl_state(udid, bundle_id);
            let crash = find_new_matching_ips_crash_in_dir(
                &reports_dir,
                &pre_launch_ips,
                udid,
                bundle_id,
                exec_hint.as_deref(),
            );
            evaluate_launched_app_health(bundle_id, udid, liveness, crash)
        },
    )?;
    outcome.driver = last_driver;
    Ok(outcome)
}

#[cfg(test)]
mod tests;
