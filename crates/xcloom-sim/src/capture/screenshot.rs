//! One-shot `sim screenshot` request/report types and end-to-end capture orchestration.

use super::display_io::{capture_screenshot_png_bytes_for_display, write_capture_file};
use super::launch_wait::{
    build_effective_launch_args, capture_launch_baseline, derive_duo_inner_screenshot_path,
    resolve_app_bundle_id, wait_for_launched_app, LaunchWait, LAUNCH_SCREENSHOT_SETTLE_MS,
    SCREENSHOT_SETTLE_MS,
};
use super::settle::{
    is_near_uniform_frame, wait_for_screen_settle, ScreenSettleMode, SettleGate,
    ACTION_SETTLE_QUIET_MS, LAUNCH_SETTLE_QUIET_MS,
};
use crate::boot;
use crate::display::SimDisplayTarget;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn default_booted() -> String {
    "booted".to_string()
}

/// `xcloom sim screenshot` / MCP `xcloom_sim` `screenshot`: optionally install, apply the
/// `9:41` status bar and relaunch the app with arguments, then wait for the screen to stop
/// changing and write the PNG.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SimScreenshotRequest {
    #[serde(default = "default_booted")]
    pub udid: String,
    #[serde(alias = "path")]
    pub out: PathBuf,
    /// iPhone Duo display (`primary` / `cover`, `primary-1` / `inner`).
    #[serde(
        default,
        deserialize_with = "crate::display::target::deserialize_opt_display"
    )]
    pub display: Option<SimDisplayTarget>,
    /// Capture both iPhone Duo displays (`<out>` cover + `<stem>.inner.png` or `inner_out` inner).
    pub duo_both: bool,
    /// Optional explicit output PNG path for the iPhone Duo inner display when `duo_both` is true.
    pub inner_out: Option<PathBuf>,
    /// With `duo_both` or `--display inner`: unfold the hinge to 180 deg before capturing
    /// `primary-1` and fold back to 0 deg afterwards.
    pub auto_unfold: bool,
    /// `.app` to install before launching.
    pub install: Option<PathBuf>,
    /// Bundle id to terminate and launch before the capture.
    pub launch: Option<String>,
    /// Arguments passed to the launched app.
    pub launch_args: Vec<String>,
    /// Optional locale override passed via `-AppleLanguages` / `-AppleLocale` on launch (e.g. `zh_CN`, `en_US`).
    pub locale: Option<String>,
    /// Optional accessibility selector to wait for after launch before settling pixels (e.g. `label~:Settings`, `id:home_tab`).
    pub wait_for: Option<String>,
    /// Minimum time (ms) to wait after launch before allowing pixel settle to complete.
    pub min_wait_ms: Option<u64>,
    /// Apply the fixed `9:41` status bar before the capture.
    pub status_bar: bool,
    /// Longest wait for the screen to stop changing (default 1500 ms, 10000 ms with `launch`).
    pub settle_ms: Option<u64>,
    /// Appearance / text size / contrast applied before the launch and capture, and put back
    /// afterwards unless `persist_ui` is set.
    #[serde(flatten)]
    pub ui: crate::SimUiSettings,
    /// Leave `ui` and the status bar override applied after the capture (`--persist-ui`).
    /// `sim capture` sets this and puts back its own baseline once the whole manifest has run.
    #[serde(alias = "keep_ui")]
    pub persist_ui: bool,
    /// Deadline for the whole capture in milliseconds (default: see
    /// [`screenshot_deadline`]; `XCLOOM_SIM_SCREENSHOT_TIMEOUT_MS` overrides the default).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Result of [`capture_sim_screenshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimScreenshotReport {
    pub udid: String,
    pub path: PathBuf,
    pub bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<SimDisplayTarget>,
    pub duo_both: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_unfold: bool,
    /// The settle budget used for each display (`--settle-ms`).
    pub settle_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launched: Option<String>,
    pub status_bar_overridden: bool,
    /// UI settings read back after `appearance` / `content_size` / `increase_contrast` were set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui: Option<crate::SimUiReport>,
    /// Settings put back after the capture: these flags apply to one screenshot only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_restored: Option<crate::SimUiSettings>,
    /// The status bar override this capture applied was cleared again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub status_bar_restored: bool,
    /// Things the capture cannot show on this simulator, such as an app with widgets or Live
    /// Activities installed on a simulator slimmed without the `widgets` daemons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Milliseconds until the launched app exposed a ready UI tree (or matched `--wait-for`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_ready_ms: Option<u64>,
    pub settled_ms: u64,
    /// `false` when the settle wait ran out while the screen was still changing, or after a
    /// launch, before the app drew content (on either display with `duo_both`).
    pub settled: bool,
    /// `false` when the PNG written to `path` (or `inner_path`) is blank: at least 99.5% one
    /// colour between 10% and 90% of its height, so the status bar and home indicator do not
    /// count. After a launch it is also `false` when the last frame was still the screen from
    /// before the launch.
    pub content_drawn: bool,
    /// Strategy that concluded the primary screenshot settle wait.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settle_mode: Option<ScreenSettleMode>,
    /// Strategy that concluded the iPhone Duo inner-display settle wait when `--duo-both --auto-unfold` ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_settle_mode: Option<ScreenSettleMode>,
}

impl SimScreenshotReport {
    /// Error text when the capture shows no app content (`content_drawn` is `false`); the PNG
    /// was still written so the caller can look at it.
    pub fn launch_failure(&self) -> Option<String> {
        if self.content_drawn {
            return None;
        }
        let Some(bundle) = self.launched.as_deref() else {
            return Some(format!(
                "{} is blank: at least 99.5% of the frame between the status bar and the home indicator is one colour (a launch screen or an empty window); wait for the app to draw (--wait-for, --settle-ms) and capture again",
                self.path.display()
            ));
        };
        Some(format!(
            "{bundle} drew no content within {} ms; {} shows the launch screen or the screen from before the launch (raise --settle-ms, or check that the app starts)",
            self.settle_ms,
            self.path.display()
        ))
    }
}

/// The screenshot flow without the `Booted` check and deadline that [`capture_sim_screenshot`]
/// adds; `device` is the resolved target.
pub(super) fn capture_sim_screenshot_unbounded(
    req: &SimScreenshotRequest,
    device: boot::SimulatorDevice,
) -> Result<SimScreenshotReport> {
    if req.out.as_os_str().is_empty() {
        bail!("screenshot output path is empty");
    }
    if req.duo_both && req.display.is_some() {
        bail!("--duo-both captures both displays; drop --display");
    }
    if req.inner_out.is_some() && !req.duo_both {
        bail!("--inner-out needs --duo-both");
    }
    let parsed_display = req.display;
    let auto_unfold_single_inner = !req.duo_both
        && req.auto_unfold
        && matches!(parsed_display, Some(SimDisplayTarget::Primary1));
    if req.auto_unfold && !req.duo_both && !auto_unfold_single_inner {
        bail!("--auto-unfold needs --duo-both or --display inner");
    }
    if !req.launch_args.is_empty() && req.launch.is_none() && req.install.is_none() {
        bail!("--launch-arg needs --launch <bundle id> or --install <app>");
    }
    if req
        .locale
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
        && req.launch.is_none()
        && req.install.is_none()
    {
        bail!("--locale needs --launch <bundle id> or --install <app>");
    }
    let udid = device.udid.clone();
    let names_duo_display = matches!(
        parsed_display,
        Some(SimDisplayTarget::Primary | SimDisplayTarget::Primary1)
    );
    if (req.duo_both || names_duo_display) && !device.is_iphone_duo() {
        bail!(
            "simulator '{}' ({udid}) is not an iPhone Duo; --duo-both and --display cover/inner need an iPhone Duo simulator",
            device.name
        );
    }
    let display = parsed_display;

    let launch_bundle = match (&req.launch, &req.install) {
        (Some(bundle), _) => Some(bundle.clone()),
        (None, Some(app)) => Some(resolve_app_bundle_id(app, None)?),
        (None, None) => None,
    };
    let mut warnings = Vec::new();
    if let Some(app) = &req.install {
        crate::sim_install_app(&udid, app)?;
        warnings.extend(disabled_capability_warnings(
            app,
            &crate::boot::sim_disabled_slim_categories(&udid),
        ));
    }
    // Appearance, text size, contrast and the status bar override apply to this capture only
    // (unless `persist_ui`), and an `--auto-unfold` hinge always goes back: the simulator is
    // shared with later commands and other agents, so the scope puts back what the capture
    // changed when it returns, on success or error.
    let mut scope = crate::device_state::ScopedDeviceState::begin(&udid, req.persist_ui);
    let ui = if req.ui.is_empty() {
        None
    } else {
        let st = scope.apply(&crate::device_state::DeviceUiState::values_from_ui(&req.ui))?;
        Some(crate::SimUiReport {
            udid: udid.clone(),
            device_name: device.name.clone(),
            appearance: st.appearance.unwrap_or_default(),
            content_size: st.content_size.unwrap_or_default(),
            increase_contrast: match st.increase_contrast {
                Some(true) => "enabled".into(),
                Some(false) => "disabled".into(),
                None => String::new(),
            },
        })
    };
    let status_bar_overridden = if req.status_bar {
        scope.apply(&[crate::device_state::FieldValue::StatusBarOverridden(true)])?;
        true
    } else {
        false
    };
    if auto_unfold_single_inner {
        scope.apply(&[crate::device_state::FieldValue::HingeDeg(180.0)])?;
    }
    let settle_display = if req.duo_both {
        Some(SimDisplayTarget::Primary)
    } else {
        display
    };
    let settle_ms = req.settle_ms.unwrap_or(if launch_bundle.is_some() {
        LAUNCH_SCREENSHOT_SETTLE_MS
    } else {
        SCREENSHOT_SETTLE_MS
    });

    let (quiet_ms, inner_gate) = if launch_bundle.is_some() {
        (
            LAUNCH_SETTLE_QUIET_MS,
            SettleGate::AppContent {
                differ_from_first: false,
            },
        )
    } else {
        (ACTION_SETTLE_QUIET_MS, SettleGate::AnyFrame)
    };
    let wait_for = req
        .wait_for
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let ios = device.platform_family == boot::SimPlatformFamily::Ios;
    let (ui_ready_ms, shot, total_settled_ms) = if let Some(bundle) = &launch_bundle {
        let baseline = capture_launch_baseline(&udid, settle_display, ios, wait_for.is_none())?;
        let eff_launch_args = build_effective_launch_args(req.locale.as_deref(), &req.launch_args);
        crate::sim_launch_app_no_settle(&udid, bundle, &eff_launch_args)?;
        let launch_t0 = Instant::now();
        let launched = wait_for_launched_app(&LaunchWait {
            udid: &udid,
            display: settle_display,
            settle_ms,
            launch_t0,
            baseline,
            wait_for,
            min_wait_ms: req.min_wait_ms,
        })?;
        (
            launched.ui_ready_ms,
            launched.shot,
            launch_t0.elapsed().as_millis() as u64,
        )
    } else {
        let mut ui_ready_ms = None;
        if let Some(selector) = wait_for {
            let t0 = Instant::now();
            crate::sim_wait_for_selector_on_display(&udid, settle_display, selector, settle_ms)?;
            ui_ready_ms = Some(t0.elapsed().as_millis() as u64);
        }
        let shot = wait_for_screen_settle(
            &udid,
            settle_display,
            quiet_ms,
            settle_ms,
            SettleGate::AnyFrame,
        )?;
        let waited = shot.waited_ms;
        (ui_ready_ms, shot, waited)
    };

    let mut report = SimScreenshotReport {
        udid: udid.clone(),
        path: std::path::absolute(&req.out).unwrap_or_else(|_| req.out.clone()),
        bytes: shot.png.len(),
        display,
        duo_both: req.duo_both,
        auto_unfold: req.auto_unfold,
        settle_ms,
        inner_path: None,
        inner_bytes: None,
        installed: req.install.clone(),
        launched: launch_bundle,
        status_bar_overridden,
        ui,
        ui_restored: None,
        status_bar_restored: false,
        warnings,
        ui_ready_ms,
        settled_ms: total_settled_ms,
        settled: shot.settled,
        // Judged on the pixels written to the file, launch or not.
        content_drawn: shot.content_drawn && !is_near_uniform_frame(&shot.png),
        settle_mode: Some(shot.settle_mode),
        inner_settle_mode: None,
    };
    write_capture_file(&req.out, &shot.png)?;
    if req.duo_both {
        if req.auto_unfold {
            scope.apply(&[crate::device_state::FieldValue::HingeDeg(180.0)])?;
        }
        let inner = if req.auto_unfold {
            let s = wait_for_screen_settle(
                &udid,
                Some(SimDisplayTarget::Primary1),
                quiet_ms,
                settle_ms,
                inner_gate,
            )?;
            report.settled &= s.settled;
            report.content_drawn &= s.content_drawn;
            report.inner_settle_mode = Some(s.settle_mode);
            s.png
        } else {
            capture_screenshot_png_bytes_for_display(&udid, Some(SimDisplayTarget::Primary1))?
        };
        report.content_drawn &= !is_near_uniform_frame(&inner);
        let inner_out = req
            .inner_out
            .clone()
            .unwrap_or_else(|| derive_duo_inner_screenshot_path(&req.out));
        write_capture_file(&inner_out, &inner)?;
        report.display = Some(SimDisplayTarget::Primary);
        report.inner_bytes = Some(inner.len());
        report.inner_path = Some(std::path::absolute(&inner_out).unwrap_or(inner_out));
    }
    let restored = scope.restore_now()?;
    let mut ui_restored = crate::device_state::DeviceUiState::default();
    for v in restored
        .iter()
        .filter(|v| crate::device_state::DeviceField::UI.contains(&v.field()))
    {
        ui_restored.set(v);
    }
    report.ui_restored = Some(ui_restored.ui_settings()).filter(|s| !s.is_empty());
    report.status_bar_restored = restored
        .iter()
        .any(|v| v.field() == crate::device_state::DeviceField::StatusBarOverridden);
    Ok(report)
}

/// Warning when `app` uses capabilities whose daemons `disabled_categories` turned off (one
/// line; `xcloom sim explain --for <app>` lists the evidence).
pub(crate) fn disabled_capability_warnings(
    app: &Path,
    disabled_categories: &[String],
) -> Vec<String> {
    if disabled_categories.is_empty() {
        return Vec::new();
    }
    let Ok(plan) =
        crate::boot::analyze_app_slim_requirements(app, &crate::boot::SlimPolicy::default())
    else {
        return Vec::new();
    };
    let missing: Vec<&str> = plan
        .kept_categories
        .iter()
        .map(|k| k.id.as_str())
        .filter(|id| disabled_categories.iter().any(|d| d == id))
        .collect();
    if missing.is_empty() {
        return Vec::new();
    }
    let name = app
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| app.display().to_string());
    vec![format!(
        "{name} uses {} but this simulator runs with those daemons off, so those features (for `widgets`: Live Activities and widgets) will not render; lease with `--for <app>` or `--keep-category {}`, or boot with `--stock`",
        missing.join(", "),
        missing.join(",")
    )]
}
