//! Live CoreSimulator + resident daemon + APFS CoW backend and RAII lease management for
//! `xcloom ux explore`.

use super::{
    run_ux_explore_with_backend_and_cancel, validate_explore_budgets, write_bytes_atomic,
    UxBackendTapReceipt, UxExploreBackend, UxExploreGraph, UxExploreOptions, UxForegroundStatus,
    UxSnapshotSaveReceipt, UxVariantKind,
};
use crate::boot::{resolve_target_device, SimDisplayTarget};
use crate::capture::{
    capture_launch_baseline, capture_screenshot_png_bytes_for_display, classify_frame_content,
    is_app_ui_ready_tree, is_near_uniform_frame, is_springboard_ax_root, resolve_app_bundle_id,
    wait_for_launched_app, wait_for_screen_settle, FrameContentVerdict, LaunchBaseline, LaunchWait,
    SettleGate, ACTION_SETTLE_QUIET_MS,
};
use crate::daemon::{DaemonRequest, SimDaemonClient};
use crate::lease::{default_lease_owner_pid, lease_simulator_request, HeldLease, LeaseRequest};
use crate::posture::{sim_fold, sim_unfold, DEFAULT_HINGE_SETTLE_MS};
use crate::runtime_launch::{read_sim_app_group_entitlements, AppGroupsInspection};
use crate::session::SettleMode;
use crate::snapshot::{
    default_ux_cow_snapshots_root, resolve_cow_snapshot_store_dir, restore_sim_app_snapshot,
    save_sim_app_snapshot, sim_volume_anchor_for_app, sweep_dead_ux_explore_cow_dirs,
    write_cow_owner_pid, RestoreSimSnapshotOptions, SaveSimSnapshotOptions, SimSnapshotStore,
};
#[cfg(target_os = "macos")]
use crate::telemetry::parse_sim_launchctl_foreground_app;
use crate::telemetry::{sim_recent_crashes_for_udid, sim_recent_logs, SymbolicatedCrashSummary};
use crate::tree::{UiTreeFilterOptions, UiTreeSnapshot};
use crate::udid::validate_strict_sim_udid;
use crate::ui_settings::{sim_set_ui, SimUiSettings};
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Run `/usr/bin/xcrun` with a hard wall-clock timeout (see [`crate::boot::output_with_timeout`]).
#[cfg(target_os = "macos")]
fn run_bounded_xcrun(args: &[&str], timeout: Duration) -> Result<std::process::Output> {
    let mut cmd = std::process::Command::new(crate::boot::XCRUN);
    cmd.args(args);
    crate::boot::output_with_timeout(cmd, timeout)
}

/// Live CoreSimulator + resident daemon + APFS CoW snapshot backend.
pub struct LiveSimExploreBackend {
    udid: String,
    device_name: String,
    iphone_duo: bool,
    default_display: Option<SimDisplayTarget>,
    initially_unfolded: bool,
    snapshot_store: SimSnapshotStore,
    baseline_appearance: Option<String>,
    baseline_content_size: Option<String>,
    ui_mutated: bool,
    unfolded_by_variant: bool,
    launched_once: bool,
}

impl LiveSimExploreBackend {
    pub(crate) fn new_for_session(
        udid: String,
        device_name: String,
        iphone_duo: bool,
        default_display: Option<SimDisplayTarget>,
        snapshot_root: PathBuf,
    ) -> Self {
        Self::new(
            udid,
            device_name,
            iphone_duo,
            default_display,
            snapshot_root,
        )
    }

    fn new(
        udid: String,
        device_name: String,
        iphone_duo: bool,
        default_display: Option<SimDisplayTarget>,
        snapshot_root: PathBuf,
    ) -> Self {
        let initial_ui = sim_set_ui(&udid, &SimUiSettings::default()).ok();
        let baseline_appearance = initial_ui
            .as_ref()
            .map(|u| u.appearance.clone())
            .filter(|s| matches!(s.as_str(), "light" | "dark"));
        let baseline_content_size = initial_ui
            .as_ref()
            .map(|u| u.content_size.clone())
            .filter(|s| !s.is_empty() && s != "unknown");
        let initially_unfolded = default_display.is_some_and(SimDisplayTarget::is_inner_unfolded);
        Self {
            udid,
            device_name,
            iphone_duo,
            default_display,
            initially_unfolded,
            snapshot_store: SimSnapshotStore::new(snapshot_root),
            baseline_appearance,
            baseline_content_size,
            ui_mutated: false,
            unfolded_by_variant: false,
            launched_once: false,
        }
    }
}

impl Drop for LiveSimExploreBackend {
    fn drop(&mut self) {
        let _ = self.restore_baseline_ui();
    }
}

fn daemon_error_occurred_before_delivery(err_msg: &str) -> bool {
    let low = err_msg.to_ascii_lowercase();
    // Only fall back to axe when the resident simulator daemon itself is unreachable/unavailable,
    // never when the daemon ran and reported selector-not-found (`no element matching`).
    low.contains("failed to connect")
        || low.contains("connection refused")
        || low.contains("daemon is not running")
        || low.contains("no such file or directory")
}

impl UxExploreBackend for LiveSimExploreBackend {
    fn udid(&self) -> &str {
        &self.udid
    }

    fn device_name(&self) -> &str {
        &self.device_name
    }

    fn is_iphone_duo(&self) -> bool {
        self.iphone_duo
    }

    fn read_app_groups(&self, bundle_id: &str) -> AppGroupsInspection {
        read_sim_app_group_entitlements(&self.udid, bundle_id)
    }

    fn requires_non_blank_screenshots(&self) -> bool {
        true
    }

    /// Mid-session restore relaunch: launch and wait (at most 4 s) for the app's frame to
    /// settle. The strict ready/non-blank checks run once, for root n0, in `launch_root_app`.
    fn launch_app(&mut self, bundle_id: &str, launch_args: &[String]) -> Result<()> {
        if !self.launched_once {
            // Return to Home once before initial launch to avoid a "◀ PreviousApp" breadcrumb.
            let _ = crate::sim_press_button_no_settle(&self.udid, "home");
            self.launched_once = true;
        }
        let launch_output = crate::sim_launch_app_no_settle(&self.udid, bundle_id, launch_args)?;
        if launch_output.trim().is_empty() {
            bail!(
                "simctl launch returned empty launch receipt for '{bundle_id}' on {}",
                self.udid
            );
        }
        let _ = wait_for_screen_settle(
            &self.udid,
            self.default_display,
            ACTION_SETTLE_QUIET_MS,
            4000,
            SettleGate::AppContent {
                differ_from_first: false,
            },
        );
        Ok(())
    }

    /// Root n0 launch: wait for a ready, non-SpringBoard AX tree and a non-blank frame, failing
    /// closed before the explorer mints the root state.
    fn launch_root_app(&mut self, bundle_id: &str, launch_args: &[String]) -> Result<()> {
        let baseline = if !self.launched_once {
            // Return to Home once before initial launch to avoid a "◀ PreviousApp" breadcrumb,
            // waiting for SpringBoard to settle and recording its frame/tree baseline.
            self.launched_once = true;
            match capture_launch_baseline(&self.udid, self.default_display, true, true) {
                Ok(b) => b,
                Err(_) => LaunchBaseline::ios_empty(),
            }
        } else {
            LaunchBaseline::ios_empty()
        };

        let launch_output = crate::sim_launch_app_no_settle(&self.udid, bundle_id, launch_args)?;
        if launch_output.trim().is_empty() {
            bail!(
                "simctl launch returned empty launch receipt for '{bundle_id}' on {}",
                self.udid
            );
        }

        let launch_t0 = Instant::now();
        let launch_budget_ms = 8000u64;
        let launched = wait_for_launched_app(&LaunchWait {
            udid: &self.udid,
            display: self.default_display,
            settle_ms: launch_budget_ms,
            launch_t0,
            baseline,
            wait_for: None,
            min_wait_ms: None,
        })?;

        let near_uniform = is_near_uniform_frame(&launched.shot.png);
        if !launched.shot.content_drawn || near_uniform {
            let tree = crate::capture_ui_tree_for_display(&self.udid, self.default_display).ok();
            verify_root_launch_frame_ready(
                launched.shot.content_drawn,
                near_uniform,
                tree.as_ref(),
                bundle_id,
                launch_budget_ms,
                &self.udid,
            )?;
        }

        if crate::tree::native_sim_ax_available() || crate::tree::discover_axe_binary().is_some() {
            let poll_deadline = Instant::now() + Duration::from_millis(2000);
            loop {
                match crate::capture_ui_tree_for_display(&self.udid, self.default_display) {
                    Ok(tree)
                        if !is_springboard_ax_root(&tree) && is_app_ui_ready_tree(&tree, None) =>
                    {
                        break;
                    }
                    Ok(tree) if Instant::now() >= poll_deadline => {
                        if is_springboard_ax_root(&tree) {
                            bail!(
                                "app '{bundle_id}' did not leave SpringBoard Home Screen after launch on {}; refusing to treat SpringBoard as app UI",
                                self.udid
                            );
                        }
                        bail!(
                            "app '{bundle_id}' did not expose a ready accessibility UI tree after launch on {} ({} elements)",
                            self.udid,
                            tree.element_count
                        );
                    }
                    Err(err) if Instant::now() >= poll_deadline => {
                        bail!(
                            "failed to verify post-launch accessibility UI tree for '{bundle_id}' on {}: {err:#}",
                            self.udid
                        );
                    }
                    _ => std::thread::sleep(Duration::from_millis(200)),
                }
            }
        }
        Ok(())
    }

    fn capture_tree(&mut self, display: Option<SimDisplayTarget>) -> Result<UiTreeSnapshot> {
        crate::capture_ui_tree_with_options(&self.udid, display, UiTreeFilterOptions::default())
    }

    fn capture_tree_with_occlusion(
        &mut self,
        display: Option<SimDisplayTarget>,
    ) -> Result<(UiTreeSnapshot, Option<crate::occlusion::OcclusionScan>)> {
        let (snap, scan) = crate::capture_ui_tree_with_occlusion(
            &self.udid,
            display,
            UiTreeFilterOptions::default(),
        )?;
        Ok((snap, Some(scan)))
    }

    fn capture_screenshot(&mut self, display: Option<SimDisplayTarget>) -> Result<Vec<u8>> {
        capture_screenshot_png_bytes_for_display(&self.udid, display)
    }

    fn tap_element(
        &mut self,
        selector: &str,
        fallback_point: (f64, f64),
        display: Option<SimDisplayTarget>,
        settle_ms: u64,
    ) -> Result<UxBackendTapReceipt> {
        let t0 = Instant::now();
        let daemon_call = SimDaemonClient::default().call(&DaemonRequest::Tap {
            udid: self.udid.clone(),
            target: selector.to_string(),
            settle: SettleMode::Stable {
                quiet_ms: 300,
                max_wait_ms: settle_ms.max(400),
            },
            after_snapshot: false,
            display,
            include_private_views: false,
            inspect_bundle_id: None,
            first: false,
        });
        let pre_delivery_err = match daemon_call {
            Ok(resp) if resp.ok => {
                if let Some(act) = resp.action {
                    return Ok(UxBackendTapReceipt {
                        driver: act.driver,
                        settled_ms: Some(act.elapsed_ms),
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                    });
                }
                bail!("simulator daemon returned ok=true without action receipt for '{selector}'");
            }
            Ok(resp) => {
                let err_msg = resp
                    .error
                    .unwrap_or_else(|| "daemon returned ok=false".to_string());
                if !daemon_error_occurred_before_delivery(&err_msg) {
                    bail!("simulator daemon tap failed for '{selector}': {err_msg}");
                }
                err_msg
            }
            Err(err) => {
                let err_msg = format!("{err:#}");
                if !daemon_error_occurred_before_delivery(&err_msg) {
                    bail!("simulator daemon tap error for '{selector}': {err_msg}");
                }
                err_msg
            }
        };

        if let Some(disp) = display {
            bail!(
                "daemon tap failed before delivery on display '{disp}' ({pre_delivery_err}); refusing display-unaware coordinate fallback"
            );
        }

        let coord = format!(
            "{:.0},{:.0}",
            fallback_point.0.round(),
            fallback_point.1.round()
        );
        crate::sim_tap_no_settle(&self.udid, &coord)?;
        let settled = wait_for_screen_settle(
            &self.udid,
            display,
            ACTION_SETTLE_QUIET_MS,
            settle_ms.max(400),
            SettleGate::AnyFrame,
        )?;
        Ok(UxBackendTapReceipt {
            driver: "native_hid_fallback".to_string(),
            settled_ms: Some(settled.waited_ms),
            elapsed_ms: t0.elapsed().as_millis() as u64,
        })
    }

    fn swipe(
        &mut self,
        direction: &str,
        distance: f64,
        display: Option<SimDisplayTarget>,
        settle_ms: u64,
    ) -> Result<UxBackendTapReceipt> {
        let t0 = Instant::now();
        let daemon_call = SimDaemonClient::default().call(&DaemonRequest::Swipe {
            udid: self.udid.clone(),
            direction: Some(direction.to_string()),
            distance,
            start: None,
            end: None,
            duration_ms: 250,
            settle: SettleMode::Stable {
                quiet_ms: 300,
                max_wait_ms: settle_ms.max(400),
            },
            after_snapshot: false,
            display,
            include_private_views: false,
        });
        match daemon_call {
            Ok(resp) if resp.ok => {
                if let Some(act) = resp.action {
                    return Ok(UxBackendTapReceipt {
                        driver: act.driver,
                        settled_ms: Some(act.elapsed_ms),
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                    });
                }
                bail!(
                    "simulator daemon returned ok=true without action receipt for swipe '{direction}'"
                );
            }
            Ok(resp) => {
                let err_msg = resp
                    .error
                    .unwrap_or_else(|| "daemon returned ok=false".to_string());
                if !daemon_error_occurred_before_delivery(&err_msg) {
                    bail!("simulator daemon swipe failed for '{direction}': {err_msg}");
                }
            }
            Err(err) => {
                let err_msg = format!("{err:#}");
                if !daemon_error_occurred_before_delivery(&err_msg) {
                    bail!("simulator daemon swipe error for '{direction}': {err_msg}");
                }
            }
        }
        if let Some(disp) = display {
            bail!("daemon swipe failed on display '{disp}'; refusing display-unaware axe fallback");
        }
        crate::sim_swipe(&self.udid, direction, distance)?;
        let settled = wait_for_screen_settle(
            &self.udid,
            display,
            ACTION_SETTLE_QUIET_MS,
            settle_ms.max(400),
            SettleGate::AnyFrame,
        )?;
        Ok(UxBackendTapReceipt {
            driver: "native_hid_fallback".to_string(),
            settled_ms: Some(settled.waited_ms),
            elapsed_ms: t0.elapsed().as_millis() as u64,
        })
    }

    fn type_text(
        &mut self,
        target: Option<&str>,
        text: &str,
        display: Option<SimDisplayTarget>,
        settle_ms: u64,
    ) -> Result<UxBackendTapReceipt> {
        let t0 = Instant::now();
        let daemon_call = SimDaemonClient::default().call(&DaemonRequest::Type {
            udid: self.udid.clone(),
            target: target.map(str::to_string),
            text: text.to_string(),
            settle: SettleMode::Stable {
                quiet_ms: 300,
                max_wait_ms: settle_ms.max(400),
            },
            after_snapshot: false,
            display,
            include_private_views: false,
            first: false,
        });
        match daemon_call {
            Ok(resp) if resp.ok => {
                if let Some(act) = resp.action {
                    return Ok(UxBackendTapReceipt {
                        driver: act.driver,
                        settled_ms: Some(act.elapsed_ms),
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                    });
                }
                bail!("simulator daemon returned ok=true without action receipt for type");
            }
            Ok(resp) => {
                let err_msg = resp
                    .error
                    .unwrap_or_else(|| "daemon returned ok=false".to_string());
                if !daemon_error_occurred_before_delivery(&err_msg) {
                    bail!("simulator daemon type failed: {err_msg}");
                }
            }
            Err(err) => {
                let err_msg = format!("{err:#}");
                if !daemon_error_occurred_before_delivery(&err_msg) {
                    bail!("simulator daemon type error: {err_msg}");
                }
            }
        }
        if let Some(disp) = display {
            bail!("daemon type failed on display '{disp}'; refusing display-unaware axe fallback");
        }
        crate::sim_type_text(&self.udid, target, text)?;
        let settled = wait_for_screen_settle(
            &self.udid,
            display,
            ACTION_SETTLE_QUIET_MS,
            settle_ms.max(400),
            SettleGate::AnyFrame,
        )?;
        Ok(UxBackendTapReceipt {
            driver: "native_hid_fallback".to_string(),
            settled_ms: Some(settled.waited_ms),
            elapsed_ms: t0.elapsed().as_millis() as u64,
        })
    }

    fn terminate_app(&mut self, bundle_id: &str) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            let out = run_bounded_xcrun(
                &["simctl", "terminate", &self.udid, bundle_id],
                Duration::from_secs(10),
            )?;
            if out.status.success() {
                return Ok(());
            }
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let low = stderr.to_ascii_lowercase();
            if low.contains("no matching processes")
                || low.contains("found nothing to terminate")
                || low.contains("not running")
                || (low.contains("nsposixerrordomain") && low.contains("code=3"))
            {
                return Ok(());
            }
            bail!(
                "simctl terminate '{}' on {} failed (exit {:?}): {}",
                bundle_id,
                self.udid,
                out.status.code(),
                stderr
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = bundle_id;
            Ok(())
        }
    }

    fn save_cow_snapshot(&mut self, name: &str, bundle_id: &str) -> Result<bool> {
        Ok(self.save_cow_snapshot_info(name, bundle_id)?.clonefile_used)
    }

    fn save_cow_snapshot_info(
        &mut self,
        name: &str,
        bundle_id: &str,
    ) -> Result<UxSnapshotSaveReceipt> {
        let meta = save_sim_app_snapshot(
            &self.snapshot_store,
            &self.udid,
            bundle_id,
            &SaveSimSnapshotOptions {
                name: name.to_string(),
                include_keychain: false,
                include_tmp: false,
                overwrite: true,
                note: Some("xcloom ux checkpoint".to_string()),
            },
        )?;
        Ok(UxSnapshotSaveReceipt {
            clonefile_used: meta.clonefile_used,
            files_copied: meta.file_count,
            container_bytes: meta.container_bytes,
        })
    }

    fn restore_cow_snapshot(&mut self, name: &str, bundle_id: &str) -> Result<Vec<String>> {
        let rep = restore_sim_app_snapshot(
            &self.snapshot_store,
            &self.udid,
            bundle_id,
            &RestoreSimSnapshotOptions {
                name: name.to_string(),
                restore_keychain: false,
            },
        )?;
        Ok(rep.warnings)
    }

    fn foreground_app_status(&mut self, bundle_id: &str) -> UxForegroundStatus {
        #[cfg(target_os = "macos")]
        {
            match run_bounded_xcrun(
                &["simctl", "spawn", &self.udid, "launchctl", "list"],
                Duration::from_secs(5),
            ) {
                Ok(out) if out.status.success() => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    match parse_sim_launchctl_foreground_app(&stdout, Some(bundle_id)) {
                        Some((_, bid)) if bid.eq_ignore_ascii_case(bundle_id) => {
                            UxForegroundStatus::RunningTarget
                        }
                        Some((_, other)) => UxForegroundStatus::RunningOther(other),
                        None => UxForegroundStatus::NotRunning,
                    }
                }
                Ok(out) => UxForegroundStatus::Unavailable(format!(
                    "launchctl list exited {:?}",
                    out.status.code()
                )),
                Err(err) => UxForegroundStatus::Unavailable(format!("{err:#}")),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = bundle_id;
            UxForegroundStatus::Unavailable("requires macOS".to_string())
        }
    }

    fn wait_for_crash_flush(&mut self) {
        std::thread::sleep(Duration::from_millis(500));
    }

    fn recent_crashes(
        &mut self,
        bundle_id: &str,
        dsym: Option<&Path>,
    ) -> Result<Vec<SymbolicatedCrashSummary>> {
        sim_recent_crashes_for_udid(Some(bundle_id), dsym, 60, Some(&self.udid))
    }

    fn recent_error_logs(&mut self, bundle_id: &str, window_secs: u64) -> Result<Vec<String>> {
        sim_recent_logs(&self.udid, Some(bundle_id), window_secs.max(1))
    }

    fn apply_variant(&mut self, variant: UxVariantKind) -> Result<Option<SimDisplayTarget>> {
        let disp = self.default_display;
        match variant {
            UxVariantKind::Light => {
                self.ui_mutated = true;
                let _ = sim_set_ui(
                    &self.udid,
                    &SimUiSettings {
                        appearance: Some("light".to_string()),
                        content_size: self.baseline_content_size.clone(),
                        increase_contrast: None,
                    },
                )?;
                let _ = wait_for_screen_settle(
                    &self.udid,
                    disp,
                    250,
                    1200,
                    SettleGate::AppContent {
                        differ_from_first: false,
                    },
                );
                Ok(None)
            }
            UxVariantKind::Dark => {
                self.ui_mutated = true;
                let _ = sim_set_ui(
                    &self.udid,
                    &SimUiSettings {
                        appearance: Some("dark".to_string()),
                        content_size: self.baseline_content_size.clone(),
                        increase_contrast: None,
                    },
                )?;
                let _ = wait_for_screen_settle(
                    &self.udid,
                    disp,
                    250,
                    1200,
                    SettleGate::AppContent {
                        differ_from_first: false,
                    },
                );
                Ok(None)
            }
            UxVariantKind::AxXxxl => {
                self.ui_mutated = true;
                let _ = sim_set_ui(
                    &self.udid,
                    &SimUiSettings {
                        appearance: self.baseline_appearance.clone(),
                        content_size: Some("accessibility-extra-extra-extra-large".to_string()),
                        increase_contrast: None,
                    },
                )?;
                let _ = wait_for_screen_settle(
                    &self.udid,
                    disp,
                    250,
                    1200,
                    SettleGate::AppContent {
                        differ_from_first: false,
                    },
                );
                Ok(None)
            }
            UxVariantKind::DuoUnfolded => {
                if !self.initially_unfolded {
                    let _ = sim_unfold(&self.udid, DEFAULT_HINGE_SETTLE_MS)?;
                    self.unfolded_by_variant = true;
                }
                Ok(Some(SimDisplayTarget::Primary1))
            }
        }
    }

    fn restore_baseline_ui(&mut self) -> Result<()> {
        if self.unfolded_by_variant && !self.initially_unfolded {
            let _ = sim_fold(&self.udid, DEFAULT_HINGE_SETTLE_MS);
            self.unfolded_by_variant = false;
        }
        if self.ui_mutated
            && (self.baseline_appearance.is_some() || self.baseline_content_size.is_some())
        {
            let _ = sim_set_ui(
                &self.udid,
                &SimUiSettings {
                    appearance: self.baseline_appearance.clone(),
                    content_size: self.baseline_content_size.clone(),
                    increase_contrast: None,
                },
            )?;
            self.ui_mutated = false;
        }
        Ok(())
    }
}

/// Slim plan for the simulator `ux explore` / `ux session start` lease, through the one
/// resolver ([`crate::boot::resolve_slim_plan`]): `--stock` decides, else the `--app` bundle,
/// else the default profile. Analysis problems are printed and leave the default profile.
pub(crate) fn explore_slim_plan(app: Option<&Path>, stock: bool) -> crate::boot::ResolvedSlimPlan {
    let resolved = crate::boot::resolve_slim_plan(crate::boot::SlimPlanInputs {
        explicit: stock.then_some(None),
        app_bundles: app.filter(|a| a.is_dir()).into_iter().collect(),
        ..Default::default()
    });
    for w in &resolved.warnings {
        eprintln!("xcloom: warning: {w}");
    }
    resolved
}

/// Top-level live `xcloom ux explore` entrypoint: auto-leases (unless `--udid` is given),
/// optionally installs `--app`, runs deterministic APFS CoW exploration, cleans up temporary
/// snapshots unless `--keep-snapshots`, and ALWAYS releases/shuts down any leased simulator.
pub fn run_ux_explore(opts: &UxExploreOptions) -> Result<UxExploreGraph> {
    run_ux_explore_with_cancel(opts, None)
}

/// Top-level live `xcloom ux explore` entrypoint with cooperative cancellation support.
pub fn run_ux_explore_with_cancel(
    opts: &UxExploreOptions,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<UxExploreGraph> {
    if !cfg!(target_os = "macos") {
        bail!("xcloom ux explore requires macOS with CoreSimulator");
    }
    // Validate budgets & display BEFORE leasing or booting any simulator.
    let normalized_display = validate_explore_budgets(opts)?;
    let resolved_bundle = match (opts.bundle_id.as_deref(), opts.app.as_deref()) {
        (Some(bid), _) if !bid.trim().is_empty() => bid.trim().to_string(),
        (_, Some(app)) => resolve_app_bundle_id(app, None)?,
        _ => bail!("xcloom ux explore requires --bundle-id <BUNDLE_ID> or --app <PATH.app>"),
    };

    let mut slim_source = None;
    let (udid, device_name, iphone_duo, mut lease_guard) = match opts
        .udid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => {
            let strict_udid = validate_strict_sim_udid(explicit).with_context(|| {
                format!("invalid --udid '{explicit}' (canonical UUID required)")
            })?;
            let dev = resolve_target_device(strict_udid.as_str(), true)?;
            let duo = dev.is_iphone_duo();
            (dev.udid, dev.name, duo, None)
        }
        None => {
            let dt = opts.device_type.as_deref().unwrap_or("iPhone");
            let owner = default_lease_owner_pid();
            // Ensure lease TTL comfortably exceeds `--max-seconds` (+ 300s headroom for install,
            // snapshots, and teardown) so long explorations never expire mid-run.
            let effective_ttl = opts
                .ttl_secs
                .max(opts.max_seconds.saturating_add(300))
                .max(120);
            let mut req = LeaseRequest::new(dt, owner, effective_ttl);
            req.runtime_filter = opts.runtime.clone();
            req.min_os = opts.min_os.clone();
            req.slim = !opts.stock;
            let resolved = explore_slim_plan(opts.app.as_deref(), opts.stock);
            req.slim_plan = resolved.plan;
            slim_source = Some(resolved.source);
            req.wait_secs = opts.wait_secs;
            let lease = lease_simulator_request(&req)?;
            let guard = HeldLease::new(&lease);
            let dev = resolve_target_device(&lease.udid, true)?;
            let duo = dev.is_iphone_duo();
            (lease.udid, lease.device_name, duo, Some(guard))
        }
    };

    if let Some(app_path) = opts.app.as_deref() {
        crate::sim_install_app(&udid, app_path)?;
    }

    let preferred_snapshot_root = opts.out_dir.join(".cow-snapshots");
    let volume_anchor = sim_volume_anchor_for_app(&udid, &resolved_bundle);
    let cow_fallback_root = default_ux_cow_snapshots_root();
    let cow_ns = format!(
        "explore:{}:{}:{}",
        udid,
        opts.out_dir.display(),
        std::process::id()
    );
    let snap_resolution = resolve_cow_snapshot_store_dir(
        &preferred_snapshot_root,
        volume_anchor.as_deref(),
        cow_fallback_root.as_deref(),
        &cow_ns,
    );
    let (snapshot_root, relocated_effective, same_volume_effective, cow_resolution_note) =
        if snap_resolution.relocated_for_cow {
            if let Some(ref fb_root) = cow_fallback_root {
                let _ = sweep_dead_ux_explore_cow_dirs(fb_root);
            }
            match write_cow_owner_pid(&snap_resolution.store_dir, std::process::id()) {
                Ok(()) => (
                    snap_resolution.store_dir.clone(),
                    true,
                    snap_resolution.same_volume_as_anchor,
                    snap_resolution.note.clone(),
                ),
                Err(err) => (
                    preferred_snapshot_root.clone(),
                    false,
                    false,
                    Some(format!(
                        "relocated CoW snapshot store '{}' was rejected/unavailable ({err:#}); falling back to '{}' (cross-volume EXDEV copy fallback may occur)",
                        snap_resolution.store_dir.display(),
                        preferred_snapshot_root.display()
                    )),
                ),
            }
        } else {
            (
                snap_resolution.store_dir.clone(),
                false,
                snap_resolution.same_volume_as_anchor,
                snap_resolution.note.clone(),
            )
        };

    struct WorkingSnapshotCleanupGuard {
        path: PathBuf,
        enabled: bool,
    }
    impl Drop for WorkingSnapshotCleanupGuard {
        fn drop(&mut self) {
            if !self.enabled {
                return;
            }
            if let Ok(meta) = fs::symlink_metadata(&self.path)
                && meta.file_type().is_dir()
                && !meta.file_type().is_symlink()
            {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }
    let _snapshot_cleanup_guard = WorkingSnapshotCleanupGuard {
        path: snapshot_root.clone(),
        enabled: !opts.keep_snapshots,
    };

    let mut backend = LiveSimExploreBackend::new(
        udid.clone(),
        device_name,
        iphone_duo,
        normalized_display,
        snapshot_root.clone(),
    );

    let leased_by_explore = lease_guard.is_some();
    let res = run_ux_explore_with_backend_and_cancel(
        &mut backend,
        &resolved_bundle,
        opts,
        leased_by_explore,
        cancel,
    );
    drop(backend);
    drop(_snapshot_cleanup_guard);

    let released_and_shut_down = if let Some(guard) = lease_guard.take() {
        match guard.release(true) {
            Ok(out) => out.shut_down,
            Err(err) => {
                eprintln!(
                    "xcloom: warning: failed to release/shut down leased simulator {}: {err:#}",
                    udid
                );
                false
            }
        }
    } else {
        false
    };

    let mut graph = res?;
    if (!same_volume_effective || (opts.keep_snapshots && relocated_effective))
        && let Some(note) = cow_resolution_note
        && !graph.cow_stats.warnings.contains(&note)
    {
        graph.cow_stats.warnings.push(note);
    }
    graph.released_and_shut_down = released_and_shut_down;
    graph.slim_source = slim_source;
    write_bytes_atomic(&graph.graph_path, &serde_json::to_vec_pretty(&graph)?)?;
    Ok(graph)
}

/// Validate a root `n0` launch frame using the same [`classify_frame_content`] rule as E2E and
/// daemon captures: a near-uniform frame (e.g. a sparse or empty-state first screen with a single
/// label or spinner) is accepted when the accessibility tree confirms rendered non-SpringBoard
/// app UI, while SpringBoard, empty trees, and unchanged pre-launch frames fail closed.
fn verify_root_launch_frame_ready(
    content_drawn: bool,
    near_uniform: bool,
    tree: Option<&UiTreeSnapshot>,
    bundle_id: &str,
    launch_budget_ms: u64,
    udid: &str,
) -> Result<()> {
    if content_drawn && !near_uniform {
        return Ok(());
    }
    if let Some(t) = tree
        && is_springboard_ax_root(t)
    {
        bail!(
                "app '{bundle_id}' drew no ready non-blank UI within {launch_budget_ms} ms on {udid} (simulator is still showing SpringBoard Home Screen)"
            );
    }
    let verdict = classify_frame_content(near_uniform, false, || {
        tree.is_some_and(|t| !is_springboard_ax_root(t) && is_app_ui_ready_tree(t, None))
    });
    if near_uniform && verdict == FrameContentVerdict::UniformWithAppUi {
        return Ok(());
    }
    let tree_note = tree
        .map(|t| {
            if is_springboard_ax_root(t) {
                " (simulator is still showing SpringBoard Home Screen)"
            } else if !is_app_ui_ready_tree(t, None) {
                " (app accessibility tree is empty or still on launch screen)"
            } else {
                " (captured screenshot frame is blank/uniform or unchanged from Home Screen)"
            }
        })
        .unwrap_or(" (captured screenshot frame is blank/uniform or unchanged from Home Screen)");
    bail!(
        "app '{bundle_id}' drew no ready non-blank UI within {launch_budget_ms} ms on {udid}{tree_note}"
    )
}

#[cfg(test)]
mod root_launch_frame_tests {
    use super::*;
    use crate::tree::UiElementNode;

    fn make_node(
        role: &str,
        label: &str,
        id: &str,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
    ) -> UiElementNode {
        UiElementNode {
            ref_id: "e1".to_string(),
            role: role.to_string(),
            identifier: id.to_string(),
            label: label.to_string(),
            value: String::new(),
            enabled: true,
            focused: false,
            selected: false,
            x,
            y,
            width,
            height,
            depth: 1,
        }
    }

    fn make_tree(elements: Vec<UiElementNode>) -> UiTreeSnapshot {
        UiTreeSnapshot {
            udid: "00000000-0000-0000-0000-000000000001".to_string(),
            viewport_width: 393.0,
            viewport_height: 852.0,
            element_count: elements.len(),
            elements,
        }
    }

    fn ready_app_tree() -> UiTreeSnapshot {
        make_tree(vec![
            make_node(
                "Application",
                "EmptyStateApp",
                "com.example.empty",
                0.0,
                0.0,
                393.0,
                852.0,
            ),
            make_node(
                "StaticText",
                "No items yet",
                "empty-label",
                120.0,
                380.0,
                150.0,
                24.0,
            ),
        ])
    }

    fn springboard_tree() -> UiTreeSnapshot {
        make_tree(vec![
            make_node(
                "Application",
                "SpringBoard",
                "com.apple.springboard",
                0.0,
                0.0,
                393.0,
                852.0,
            ),
            make_node(
                "Icon",
                "Settings",
                "com.apple.Preferences",
                20.0,
                120.0,
                60.0,
                60.0,
            ),
        ])
    }

    fn empty_tree() -> UiTreeSnapshot {
        make_tree(Vec::new())
    }

    #[test]
    fn root_launch_accepts_sparse_uniform_frame_with_ready_ax_tree_and_rejects_blank_or_springboard(
    ) {
        let app = ready_app_tree();
        let sb = springboard_tree();
        let empty = empty_tree();

        // Drawn non-uniform frame passes immediately.
        assert!(
            verify_root_launch_frame_ready(true, false, None, "com.example.app", 8000, "U1")
                .is_ok()
        );

        // Sparse/empty-state first screen (near-uniform pixels + ready non-SpringBoard AX tree) passes.
        assert!(verify_root_launch_frame_ready(
            false,
            true,
            Some(&app),
            "com.example.app",
            8000,
            "U1"
        )
        .is_ok());

        // Near-uniform frame with empty or missing AX tree fails closed.
        assert!(verify_root_launch_frame_ready(
            false,
            true,
            Some(&empty),
            "com.example.app",
            8000,
            "U1"
        )
        .is_err());
        assert!(
            verify_root_launch_frame_ready(false, true, None, "com.example.app", 8000, "U1")
                .is_err()
        );

        // SpringBoard AX root always fails closed even if frame looks uniform or drawn.
        assert!(verify_root_launch_frame_ready(
            false,
            true,
            Some(&sb),
            "com.example.app",
            8000,
            "U1"
        )
        .is_err());

        // Non-uniform frame where content_drawn=false (still showing pre-launch Home Screen) fails closed.
        assert!(verify_root_launch_frame_ready(
            false,
            false,
            Some(&app),
            "com.example.app",
            8000,
            "U1"
        )
        .is_err());
    }
}
