//! Simulator discovery, portable 3-tier boot orchestration, pre-boot/runtime daemon slimming,
//! and clean shutdown with automatic `disabled.plist` restoration.

mod app_analyzer;
mod backend;
mod device_list;
mod slim;
mod slim_profiles;
mod slim_source;
mod slim_suspect;
#[cfg(test)]
mod tests;

pub use app_analyzer::{
    analyze_app_slim_requirements, analyze_app_slim_requirements_for_paths,
    resolve_requested_slim_plan,
};
pub use backend::{
    expand_boot_cmd_template, parse_boot_cmd_template, resolve_boot_backend,
    resolve_boot_backend_from_inputs, BootBackend, CmdOutput, CommandRunner, SystemCommandRunner,
    SIM_BOOT_BIN_ENV, SIM_BOOT_CMD_ENV, SIM_NO_SLIM_ENV, SIM_PREFER_BUILTIN_SLIM_ENV,
};
pub use device_list::{
    is_iphone_duo_device_type, is_native_devicetype_iphone, list_sim_devicetypes_map,
    list_sim_devicetypes_map_with, list_simulators, list_simulators_with, parse_lstart_to_unix_sec,
    parse_runtime_build, parse_sim_boot_instance_info_from_ps,
    parse_sim_boot_instance_token_from_ps, parse_sim_boot_instance_token_line,
    parse_sim_devicetypes_map, parse_simctl_devices_json, process_start_unix_sec,
    query_sim_boot_instance_info, query_sim_boot_instance_token, query_sim_device_state,
    runtime_build_for, select_shutdown_native_iphone_candidates, SimBootInstanceInfo,
    SimDeviceTypeInfo, SimDisplayTarget, SimPlatformFamily, SimulatorDevice,
};
pub(crate) use device_list::{normalize_simctl_runtime_key, runtime_sort_version};
pub use slim::{
    apply_builtin_runtime_slim, apply_builtin_runtime_slim_with_daemons,
    apply_preboot_slim_plist_at, apply_preboot_slim_plist_with_daemons_at,
    clear_persistent_slim_overrides_for_stock_at, default_sim_devices_root,
    default_sim_launchd_tmp_root, foreign_disabled_daemons, foreign_disabled_daemons_at,
    restore_default_preboot_slim_plist, restore_preboot_slim_plist_at,
    restore_preboot_slim_report_at, sim_disabled_plist_path, sim_disabled_slim_categories,
    sim_disabled_slim_categories_at, SlimFailure, SlimKeyLedger, SlimKeyWrite, SlimReport,
    SlimUndoReport,
};
pub(crate) use slim::{sim_data_disabled_plist_path, FileLock};
pub use slim_profiles::{
    build_slim_profiles_catalog, find_slim_category, is_always_protected_daemon,
    resolve_default_slim_plan, split_csv_items, valid_slim_category_ids_display, AppSlimPlan,
    KeptCategory, SlimCategory, SlimCategoryCatalogEntry, SlimPlanSummary, SlimPolicy,
    SlimProfileFile, SlimProfilesCatalog, ALWAYS_PROTECTED_DAEMONS, DEFAULT_POLICY_KEEP_REASON,
    SLIM_CATEGORIES, SLIM_DISABLED_DAEMONS, SLIM_SIGNAL_DAEMONS,
};
pub(crate) use slim_profiles::{
    find_disabled_required_daemons, format_disabled_required_daemons_error,
    plan_requires_non_store_for_host_queue,
};
pub use slim_source::{
    resolve_slim_plan, slim_plan_source, ResolvedSlimPlan, SlimPlanInputs, SlimPlanSource,
};
pub use slim_suspect::{
    classify_slim_vs_stock_rerun, render_slim_suspect_summary_human,
    rerun_failed_stock_env_enabled, run_with_slim_suspect_stock_rerun,
    should_attempt_slim_stock_rerun, SlimSuspectCase, SlimSuspectReport, SlimSuspectVerdict,
    SLIM_SUSPECT_LABEL, TEST_RERUN_FAILED_STOCK_ENV,
};

use anyhow::{bail, Context, Result};
use backend::{env_truthy, BootLock};
pub(crate) use backend::{output_with_timeout, simctl_args, XCRUN};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// How long to wait for a device to report `Booted` after an external boot hook returns.
const HOOK_READY_TIMEOUT: Duration = Duration::from_secs(180);
const HOOK_READY_POLL: Duration = Duration::from_millis(500);

/// An implicit simulator target (no `--udid`, or `booted`) while more than one simulator is
/// booted. On a shared Mac the others may belong to someone else, so XCLoom never picks one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmbiguousBootedSimulator {
    pub message: String,
}

impl std::fmt::Display for AmbiguousBootedSimulator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AmbiguousBootedSimulator {}

/// Build the [`AmbiguousBootedSimulator`] error from `(name, udid)` pairs of the booted devices.
pub fn ambiguous_booted_error<'a>(
    booted: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> anyhow::Error {
    let listing = booted
        .into_iter()
        .map(|(name, udid)| format!("{name} ({udid})"))
        .collect::<Vec<_>>()
        .join(", ");
    anyhow::Error::new(AmbiguousBootedSimulator {
        message: format!(
            "multiple booted simulators found ({listing}); pass an explicit `--udid <UUID>`"
        ),
    })
}

/// The one booted simulator an implicit target refers to: `Ok(None)` when none is booted, an
/// error naming them all when several are.
pub fn single_booted_device(devs: &[SimulatorDevice]) -> Result<Option<&SimulatorDevice>> {
    let booted: Vec<&SimulatorDevice> = devs.iter().filter(|d| d.state == "Booted").collect();
    match booted.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(*one)),
        many => Err(ambiguous_booted_error(
            many.iter().map(|d| (d.name.as_str(), d.udid.as_str())),
        )),
    }
}

pub fn resolve_target_device(udid_or_name: &str, require_booted: bool) -> Result<SimulatorDevice> {
    resolve_target_device_in(&list_simulators(false)?, udid_or_name, require_booted)
}

/// [`resolve_target_device`] whose `simctl list` is stopped after `timeout`, so a stuck
/// CoreSimulator fails the call instead of hanging it.
pub fn resolve_target_device_bounded(
    udid_or_name: &str,
    require_booted: bool,
    timeout: std::time::Duration,
) -> Result<SimulatorDevice> {
    if !cfg!(target_os = "macos") {
        bail!("Apple Simulator management (`xcrun simctl`) requires macOS");
    }
    let devs = list_simulators_with(&mut backend::BoundedCommandRunner { timeout }, false)?;
    resolve_target_device_in(&devs, udid_or_name, require_booted)
}

fn resolve_target_device_in(
    devs: &[SimulatorDevice],
    udid_or_name: &str,
    require_booted: bool,
) -> Result<SimulatorDevice> {
    let q = udid_or_name.trim();
    if q.is_empty() || q.eq_ignore_ascii_case("booted") {
        if let Some(b) = single_booted_device(devs)? {
            return Ok(b.clone());
        }
        if require_booted {
            bail!("no booted Apple Simulator found (run `xcloom sim boot <udid_or_name>` first)");
        }
        if let Some(iphone) = devs.iter().find(|d| d.name.starts_with("iPhone")) {
            return Ok(iphone.clone());
        }
        if let Some(first) = devs.first() {
            return Ok(first.clone());
        }
        bail!(
            "no available simulators installed in Xcode; install a simulator runtime with `xcodebuild -downloadPlatform iOS`"
        );
    }

    if let Some(exact) = devs
        .iter()
        .find(|d| d.udid.eq_ignore_ascii_case(q) || d.name.eq_ignore_ascii_case(q))
    {
        if require_booted && exact.state != "Booted" {
            bail!(
                "simulator '{}' ({}) is {} (not Booted)",
                exact.name,
                exact.udid,
                exact.state
            );
        }
        return Ok(exact.clone());
    }
    if let Some(sub) = devs.iter().find(|d| {
        d.name
            .to_ascii_lowercase()
            .contains(&q.to_ascii_lowercase())
    }) {
        if require_booted && sub.state != "Booted" {
            bail!("simulator '{}' ({}) is {}", sub.name, sub.udid, sub.state);
        }
        return Ok(sub.clone());
    }
    bail!("no simulator matching '{q}' found")
}

pub fn resolve_target_udid(udid_or_name: &str, require_booted: bool) -> Result<String> {
    Ok(resolve_target_device(udid_or_name, require_booted)?.udid)
}

/// Options for [`boot_device_with`].
#[derive(Debug, Clone, Default)]
pub struct BootOptions {
    /// Apply built-in pre-boot `disabled.plist` slimming (restored on shutdown/release/`--stock`)
    /// and post-boot `launchctl list` + `launchctl bootout` sweep for [`SLIM_DISABLED_DAEMONS`] on
    /// native boots.
    pub slim: bool,
    /// Apply the `9:41` status bar override (iOS / iPadOS only).
    pub deterministic_status_bar: bool,
    /// External boot command template (`XCLOOM_SIM_BOOT_BIN` / `XCLOOM_SIM_BOOT_CMD`); replaces
    /// `simctl boot` when set. Never touches `disabled.plist`.
    pub boot_cmd: Option<Vec<String>>,
    /// Optional host boot queue wrapper (`sim-boot`) discovered on `PATH` (used only when
    /// `boot_cmd` is unset and `prefer_builtin_slim` is `false`). Leaves slimming 100% to
    /// `sim-boot` and never touches `disabled.plist`.
    pub legacy_queue_bin: Option<PathBuf>,
    /// Directory holding the cross-process boot `flock` (native path); `None` skips locking.
    pub lock_dir: Option<PathBuf>,
    /// CoreSimulator `Devices` root (`~/Library/Developer/CoreSimulator/Devices`) used to verify
    /// that a simulator UDID exists on disk before pre-boot slimming; `None` skips plist mutation.
    pub devices_root: Option<PathBuf>,
    /// Explicit root holding `com.apple.CoreSimulator.SimDevice.<UDID>/disabled.plist`
    /// (`/private/var/tmp` in production). Required alongside `devices_root` for pre-boot plist
    /// apply/restore; `None` skips plist mutation (never falls back to `devices_root`).
    pub launchd_tmp_root: Option<PathBuf>,
    /// When `true`, fail closed if the target simulator is already `Booted` (or races into
    /// `"already booted"` before boot runs) instead of treating it as a success.
    pub reject_already_booted: bool,
    /// When `true`, bypass `legacy_queue_bin` (`sim-boot`) cleanly and run XCLoom's native
    /// `flock` + pre-boot `disabled.plist` + `xcrun simctl boot` backend directly (single owner
    /// of `disabled.plist`; never combines `sim-boot --stock` with XCLoom plist mutation).
    pub prefer_builtin_slim: bool,
    /// Optional app-aware or policy-customized simulator slimming plan.
    /// When `Some(plan)` and `slim == true`, pre-boot `disabled.plist` and post-boot runtime
    /// sweeps use `plan.disabled_daemons` (minus [`ALWAYS_PROTECTED_DAEMONS`]); when `None`,
    /// uses the safe default [`SLIM_DISABLED_DAEMONS`]. A plan only bypasses `legacy_queue_bin`
    /// when the user requested it ([`AppSlimPlan::requested`]).
    pub slim_plan: Option<AppSlimPlan>,
}

/// Returns `true` when `XCLOOM_SIM_NO_SLIM` is truthy (`1`, `true`, `yes`, `on`), forcing stock
/// simulator boots regardless of `--slim` or other boot backend env vars.
pub fn sim_no_slim_env_enabled() -> bool {
    env_truthy(SIM_NO_SLIM_ENV)
}

impl BootOptions {
    /// Pure, testable constructor resolving options from explicit environment inputs.
    pub fn from_env_inputs(
        slim: bool,
        deterministic_status_bar: bool,
        boot_bin: Option<&str>,
        boot_cmd: Option<&str>,
        path_var: Option<&OsStr>,
        no_slim: bool,
    ) -> Result<Self> {
        let backend = resolve_boot_backend_from_inputs(boot_bin, boot_cmd, path_var)?;
        let (resolved_cmd, legacy_queue_bin) = match backend {
            BootBackend::CustomSimBoot(argv) => (Some(argv), None),
            BootBackend::SimBoot(bin) => (None, Some(bin)),
            BootBackend::XcrunSimctlBoot => (None, None),
        };
        Ok(Self {
            slim: slim && !no_slim,
            deterministic_status_bar,
            boot_cmd: resolved_cmd,
            legacy_queue_bin,
            lock_dir: Some(xcloom_core::cache_root::home_state_dir()),
            devices_root: Some(default_sim_devices_root()),
            launchd_tmp_root: Some(default_sim_launchd_tmp_root()),
            reject_already_booted: false,
            prefer_builtin_slim: false,
            slim_plan: None,
        })
    }

    /// Resolve options from the environment (`XCLOOM_SIM_BOOT_BIN`, `XCLOOM_SIM_BOOT_CMD`,
    /// `PATH` `sim-boot`, `XCLOOM_SIM_NO_SLIM`, `XCLOOM_SIM_PREFER_BUILTIN_SLIM`).
    pub fn from_env(slim: bool, deterministic_status_bar: bool) -> Result<Self> {
        let boot_bin = std::env::var(SIM_BOOT_BIN_ENV).ok();
        let boot_cmd = std::env::var(SIM_BOOT_CMD_ENV).ok();
        let path_var = std::env::var_os("PATH");
        let mut opts = Self::from_env_inputs(
            slim,
            deterministic_status_bar,
            boot_bin.as_deref(),
            boot_cmd.as_deref(),
            path_var.as_deref(),
            sim_no_slim_env_enabled(),
        )?;
        opts.prefer_builtin_slim = env_truthy(SIM_PREFER_BUILTIN_SLIM_ENV);
        Ok(opts)
    }

    /// `true` when a host `sim-boot` queue on `PATH` owns this boot: it was found, the caller did
    /// not set `XCLOOM_SIM_PREFER_BUILTIN_SLIM`, and no slim plan needs XCLoom's native pre-boot
    /// slimming. A plan needs native slimming when the user requested it, or when an un-truncated
    /// app analysis kept `widgets`. Other plans XCLoom derives (including truncated >64-framework
    /// bundles and apps needing other non-`store` categories) stay in the host `sim-boot` queue
    /// and pass `--stock` when required daemons would otherwise be turned off.
    fn uses_host_queue(&self) -> bool {
        self.legacy_queue_bin.is_some()
            && !self.prefer_builtin_slim
            && !(self.slim
                && self.slim_plan.as_ref().is_some_and(|p| {
                    p.requested
                        || (!p.truncated
                            && p.mode != "default_policy"
                            && p.kept_categories.iter().any(|k| k.id == "widgets"))
                }))
    }

    pub fn boot_backend_name(&self) -> &'static str {
        if self.boot_cmd.is_some() {
            "custom_sim_boot"
        } else if self.uses_host_queue() {
            "sim-boot"
        } else {
            "xcrun_simctl_boot"
        }
    }
}

/// What a boot call did, including which daemons slimming actually stopped.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootReport {
    pub udid: String,
    pub elapsed_ms: u128,
    /// `already-booted`, `external-hook`, `sim-boot-queue`, `xcloom-flock+builtin-preboot-slim`, ...
    pub method: String,
    /// Portable 3-tier backend identifier: `"custom_sim_boot"`, `"sim-boot"`,
    /// `"xcrun_simctl_boot"`, or `"already-booted"`.
    #[serde(default)]
    pub boot_backend: String,
    pub already_booted: bool,
    /// Whether XCLoom wrote/merged the simulator's pre-boot `disabled.plist` before `simctl boot`.
    #[serde(default)]
    pub preboot_slim_applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim: Option<SlimReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_plan: Option<SlimPlanSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_skipped_reason: Option<String>,
    pub status_bar_overridden: bool,
    /// `--stock`: Apple daemons someone other than XCLoom had disabled in a `disabled.plist`
    /// layer, removed before the boot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stock_cleared: Vec<crate::device_state::DisabledEntry>,
    /// `--stock`: checked after the boot with `launchctl print-disabled` (a boot that is not
    /// stock fails instead).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stock_verified: bool,
    /// Non-fatal post-boot verification diagnostics (for example, an external boot command whose
    /// disabled daemon list could not be read or differed from a non-requested inferred plan).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// `mode` of a [`SlimPlanSummary`] built from the daemons `launchd_sim` reported disabled after
/// an external boot command (`sim-boot`, `XCLOOM_SIM_BOOT_CMD`) booted the simulator.
pub const OBSERVED_SLIM_MODE: &str = "observed";

/// Slim categories with at least one daemon in `disabled`, as an `observed` plan summary.
pub fn observed_slim_summary(disabled: &std::collections::BTreeSet<String>) -> SlimPlanSummary {
    SlimPlanSummary {
        mode: OBSERVED_SLIM_MODE.to_string(),
        target_path: None,
        kept_categories: Vec::new(),
        disabled_categories: SLIM_CATEGORIES
            .iter()
            .filter(|c| c.daemons.iter().any(|d| disabled.contains(*d)))
            .map(|c| c.id.to_string())
            .collect(),
        disabled_daemon_count: disabled.len(),
        analysis_ms: 0,
    }
}

/// The `slim` flag and `slim_plan` a lease records for a boot: what was observed after an
/// external boot command, else what was requested and applied.
pub fn lease_slim_from_boot(
    requested_slim: bool,
    applied: Option<SlimPlanSummary>,
) -> (bool, Option<SlimPlanSummary>) {
    match applied {
        Some(p) if p.mode == OBSERVED_SLIM_MODE => {
            let slim = p.disabled_daemon_count > 0;
            (slim, slim.then_some(p))
        }
        other => (requested_slim, other),
    }
}

/// Fail unless `launchd_sim` on `udid` reports no Apple daemon disabled.
fn verify_stock_boot_with(
    runner: &mut dyn CommandRunner,
    udid: &str,
    opts: &BootOptions,
    already_booted: bool,
) -> Result<()> {
    let roots = opts
        .devices_root
        .as_deref()
        .zip(opts.launchd_tmp_root.as_deref());
    let v = crate::device_state::disabled::verify_stock_with(runner, udid, roots)?;
    if let Some(msg) = v.failure(udid, already_booted) {
        bail!(msg);
    }
    Ok(())
}

/// After an external boot command (`sim-boot` or `XCLOOM_SIM_BOOT_CMD`): record the daemons
/// `launchd_sim` actually runs without, and verify them against protected/required daemons.
///
/// Hard-fails (shutting down the simulator when `owned` is true) if any always-protected daemon
/// is disabled, or if an explicitly requested plan (`plan.requested == true`) has a required
/// daemon disabled. Unexpected discrepancies on non-requested inferred plans, or an unreadable
/// `launchctl print-disabled` output, are recorded as warnings in `report.warnings` and
/// `report.slim_skipped_reason` rather than looping on boot-then-kill.
fn observe_and_verify_external_boot(
    runner: &mut dyn CommandRunner,
    report: &mut BootReport,
    opts: &BootOptions,
    owned: bool,
) -> Result<()> {
    let push_warning = |report: &mut BootReport, note: String| {
        report.warnings.push(note.clone());
        report.slim_skipped_reason = Some(match report.slim_skipped_reason.take() {
            Some(r) => format!("{r}; {note}"),
            None => note,
        });
    };
    match crate::device_state::disabled::runtime_disabled_with(runner, &report.udid) {
        Ok(disabled) => {
            report.slim_plan = Some(observed_slim_summary(&disabled));
            let violations = find_disabled_required_daemons(opts.slim_plan.as_ref(), &disabled);
            if !violations.is_empty() {
                let explicit_plan = opts.slim_plan.as_ref().is_some_and(|p| p.requested);
                let hard_violations: Vec<_> = violations
                    .iter()
                    .filter(|v| explicit_plan || v.is_always_protected())
                    .cloned()
                    .collect();
                if !hard_violations.is_empty() {
                    if owned {
                        let _ = runner.run(XCRUN, &simctl_args(&["shutdown", &report.udid]));
                    }
                    bail!(
                        "{}",
                        format_disabled_required_daemons_error(
                            &report.udid,
                            &report.boot_backend,
                            &hard_violations
                        )
                    );
                }
                push_warning(
                    report,
                    format_disabled_required_daemons_error(
                        &report.udid,
                        &report.boot_backend,
                        &violations,
                    ),
                );
            }
        }
        Err(err) => {
            push_warning(
                report,
                format!("could not read the disabled daemons after the boot: {err:#}"),
            );
        }
    }
    Ok(())
}

impl BootReport {
    /// One-line method summary used by the legacy `(udid, ms, method)` API.
    pub fn method_summary(&self) -> String {
        match &self.slim {
            Some(s) => format!(
                "{} (slim: {} stopped, {} not running, {} failed)",
                self.method,
                s.stopped.len(),
                s.not_running.len(),
                s.failed.len()
            ),
            None => self.method.clone(),
        }
    }
}

fn device_state_with(runner: &mut dyn CommandRunner, udid: &str) -> Result<Option<String>> {
    Ok(list_simulators_with(runner, false)?
        .into_iter()
        .find(|d| d.udid.eq_ignore_ascii_case(udid))
        .map(|d| d.state))
}

fn wait_until_booted_with(runner: &mut dyn CommandRunner, udid: &str) -> Result<()> {
    let max_polls = (HOOK_READY_TIMEOUT.as_millis() / HOOK_READY_POLL.as_millis()).max(1);
    let mut last_state = None;
    for poll in 0..max_polls {
        let state = device_state_with(runner, udid)?;
        if state.as_deref() == Some("Booted") {
            // Device is Booted: `bootstatus` without `-b` only waits for boot to finish (never boots).
            let bs = runner.run(XCRUN, &simctl_args(&["bootstatus", udid]))?;
            if !bs.success {
                bail!("simctl bootstatus failed on {udid}: {}", bs.stderr_text());
            }
            return Ok(());
        }
        last_state = state;
        if poll + 1 < max_polls {
            runner.pause(HOOK_READY_POLL);
        }
    }
    bail!(
        "simulator {udid} did not reach Booted within {}s after the external boot command (last state: {})",
        HOOK_READY_TIMEOUT.as_secs(),
        last_state.as_deref().unwrap_or("not listed")
    )
}

/// Boot `dev` through `runner` with strict single-owner `disabled.plist` hygiene:
/// - already `Booted` devices are left untouched (no reboot, no slimming, no status bar change),
///   because they may belong to another project;
/// - `opts.boot_cmd` (external hook) replaces `simctl boot`, waits for `Booted`, and never touches
///   `disabled.plist`;
/// - `opts.legacy_queue_bin` (`sim-boot` on `PATH`, when `!opts.prefer_builtin_slim`) delegates
///   queuing and slimming 100% to `sim-boot` and never touches `disabled.plist`;
/// - native `xcrun simctl boot` (also used directly when `opts.prefer_builtin_slim` is `true`)
///   serializes under `flock`, applies pre-boot `disabled.plist` when `opts.devices_root` and
///   `opts.launchd_tmp_root` are both `Some(...)` (restoring it on failed-boot rollback, shutdown,
///   lease release, reap, and `--stock` boots), and runs a single-query `launchctl list` +
///   `launchctl bootout` runtime sweep.
pub fn boot_device_with(
    runner: &mut dyn CommandRunner,
    dev: &SimulatorDevice,
    opts: &BootOptions,
) -> Result<BootReport> {
    let t0 = Instant::now();
    let udid = dev.udid.clone();
    // Only populate `slim_plan` when XCLoom's native builtin slim path actually applies it
    // (never claim a plan was applied on `already-booted`, `external-hook`, or `sim-boot` paths).
    let mut report = BootReport {
        udid: udid.clone(),
        slim_plan: None,
        ..BootReport::default()
    };

    let finish_already_booted = |runner: &mut dyn CommandRunner,
                                 mut report: BootReport,
                                 race_source: Option<&str>|
     -> Result<BootReport> {
        if opts.reject_already_booted {
            match race_source {
                Some(src) => bail!(
                    "simulator '{}' ({udid}) was already booted by another process ({src}); refusing to adopt or shut it down",
                    dev.name
                ),
                None => bail!(
                    "simulator '{}' ({udid}) is already booted (expected Shutdown); refusing to touch a simulator we did not boot",
                    dev.name
                ),
            }
        }
        report.method = "already-booted".to_string();
        report.boot_backend = "already-booted".to_string();
        report.already_booted = true;
        report.preboot_slim_applied = false;
        report.slim = None;
        report.slim_plan = None;
        report.slim_skipped_reason =
            Some("device was already booted; XCLoom does not modify a running simulator".into());
        if !opts.slim {
            // Read only: a running simulator cannot switch to stock, so a slim one is an error.
            verify_stock_boot_with(runner, &udid, opts, true)?;
            report.stock_verified = true;
        }
        report.elapsed_ms = t0.elapsed().as_millis();
        Ok(report)
    };

    if dev.state.eq_ignore_ascii_case("Booted") {
        return finish_already_booted(runner, report, None);
    }

    // Snapshot live `launchd_sim` before mutating `disabled.plist` or running any boot command:
    // if another process already booted this UDID after `list_simulators` ran, never adopt or shut
    // down its simulator.
    if runner.sim_boot_instance_info(&udid).is_some() {
        return finish_already_booted(runner, report, Some("launchd_sim already running"));
    }

    // A stock boot that turns out not to be stock is shut down again (unless another process
    // owned the boot) and reported as an error.
    let check_stock = |runner: &mut dyn CommandRunner, report: &mut BootReport, owned: bool| {
        if opts.slim {
            return Ok(());
        }
        if let Err(err) = verify_stock_boot_with(runner, &udid, opts, false) {
            if owned {
                let _ = runner.run(XCRUN, &simctl_args(&["shutdown", &udid]));
            }
            return Err(err);
        }
        report.stock_verified = true;
        Ok(())
    };

    let output_reports_already_booted = |out: &CmdOutput| -> bool {
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .to_ascii_lowercase();
        combined.contains("already booted")
            || combined.contains("current state: booted")
            || combined.contains("current state: booting")
            || combined.contains("unable to boot device in current state")
    };

    if let Some(ref template) = opts.boot_cmd {
        let argv = expand_boot_cmd_template(template, &udid);
        let out = runner
            .run(&argv[0], &argv[1..])
            .with_context(|| format!("running custom boot program {}", argv[0]))?;
        if output_reports_already_booted(&out) {
            return finish_already_booted(runner, report, Some("before boot command ran"));
        }
        if !out.success {
            bail!(
                "{SIM_BOOT_CMD_ENV} ({}) failed on {udid} (exit {:?}): {}",
                argv.join(" "),
                out.code,
                out.stderr_text()
            );
        }
        if let Err(err) = wait_until_booted_with(runner, &udid) {
            let _ = runner.run(XCRUN, &simctl_args(&["shutdown", &udid]));
            return Err(err);
        }
        report.method = "external-hook".to_string();
        report.boot_backend = "custom_sim_boot".to_string();
        report.slim_skipped_reason = Some(format!(
            "booted by {SIM_BOOT_CMD_ENV}/{SIM_BOOT_BIN_ENV}; daemon slimming is left to that command"
        ));
        if opts.slim {
            observe_and_verify_external_boot(runner, &mut report, opts, true)?;
        }
        check_stock(runner, &mut report, true)?;
    } else if let Some(queue_bin) = opts
        .legacy_queue_bin
        .as_ref()
        .filter(|_| opts.uses_host_queue())
    {
        // Escalate host `sim-boot` to `--stock` BEFORE booting whenever an inferred plan needs
        // evidenced non-`store` daemons or hit the 64-framework scan cap, so the boot stays in
        // the shared Mac queue and keeps every required daemon enabled on the first attempt.
        let needs_stock_for_plan = opts.slim
            && opts
                .slim_plan
                .as_ref()
                .is_some_and(plan_requires_non_store_for_host_queue);
        let invoke_stock = !opts.slim || needs_stock_for_plan;

        // When `sim-boot` owns a slim boot, leave `disabled.plist` to it. For a `--stock` boot on
        // a Shutdown simulator, clear persistent `com.apple.* => true` overrides left by prior
        // slim boots so all system daemons actually start under `--stock`.
        if invoke_stock
            && dev.state.eq_ignore_ascii_case("Shutdown")
            && let Some((devices_root, tmp_root)) = opts
                .devices_root
                .as_deref()
                .zip(opts.launchd_tmp_root.as_deref())
        {
            report.stock_cleared =
                clear_persistent_slim_overrides_for_stock_at(devices_root, tmp_root, &udid)?;
        }
        let mut args = Vec::new();
        if invoke_stock {
            args.push("--stock".to_string());
        }
        args.push(udid.clone());
        let program = queue_bin.to_string_lossy().to_string();
        let out = runner.run(&program, &args)?;
        if output_reports_already_booted(&out) {
            return finish_already_booted(runner, report, Some("before sim-boot ran"));
        }
        if !out.success {
            bail!("sim-boot failed on {udid}: {}", out.stderr_text());
        }
        report.boot_backend = "sim-boot".to_string();
        report.preboot_slim_applied = false;
        report.method = if invoke_stock {
            "sim-boot-queue-stock".to_string()
        } else {
            "sim-boot-queue".to_string()
        };
        report.slim_skipped_reason = Some(if !opts.slim {
            "stock boot requested via host `sim-boot` queue".into()
        } else if needs_stock_for_plan {
            "escalated host `sim-boot` queue to `--stock` so app-required non-store daemons stay enabled".into()
        } else {
            "booted by the host `sim-boot` queue, which owns daemon slimming".into()
        });
        if opts.slim {
            observe_and_verify_external_boot(runner, &mut report, opts, true)?;
        }
        check_stock(runner, &mut report, true)?;
    } else {
        let _lock = BootLock::acquire(opts.lock_dir.as_deref())?;
        if opts.lock_dir.is_some() {
            let ncpu = thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(8);
            let load_cap = (ncpu * 4).max(40) as f64;
            let wait_start = Instant::now();
            while xcloom_core::host_load::load_average_1m().unwrap_or(0.0) > load_cap
                && wait_start.elapsed() < Duration::from_secs(60)
            {
                runner.pause(Duration::from_millis(500));
            }
        }

        // Re-check after acquiring the boot lock in case another process booted this simulator
        // while we waited.
        if runner.sim_boot_instance_info(&udid).is_some() {
            return finish_already_booted(
                runner,
                report,
                Some("launchd_sim started while waiting"),
            );
        }

        let is_shutdown = dev.state.eq_ignore_ascii_case("Shutdown");
        let preboot_roots = opts
            .devices_root
            .as_deref()
            .zip(opts.launchd_tmp_root.as_deref());
        let mut preboot_slim_applied = false;
        if is_shutdown && let Some((devices_root, tmp_root)) = preboot_roots {
            if opts.slim {
                preboot_slim_applied = if let Some(ref plan) = opts.slim_plan {
                    apply_preboot_slim_plist_with_daemons_at(
                        devices_root,
                        tmp_root,
                        &udid,
                        &plan.disabled_daemons,
                    )?
                } else {
                    apply_preboot_slim_plist_at(devices_root, tmp_root, &udid)?
                };
            } else {
                report.stock_cleared =
                    clear_persistent_slim_overrides_for_stock_at(devices_root, tmp_root, &udid)?;
            }
        }

        let rollback_preboot_plist = || {
            if preboot_slim_applied && let Some((devices_root, tmp_root)) = preboot_roots {
                let _ = restore_preboot_slim_plist_at(devices_root, tmp_root, &udid);
            }
        };

        let boot = match runner.run(XCRUN, &simctl_args(&["boot", &udid])) {
            Ok(out) => out,
            Err(err) => {
                rollback_preboot_plist();
                return Err(err);
            }
        };
        if output_reports_already_booted(&boot) {
            rollback_preboot_plist();
            return finish_already_booted(runner, report, Some("before xcrun simctl boot ran"));
        }
        if !boot.success {
            rollback_preboot_plist();
            bail!("simctl boot failed on {udid}: {}", boot.stderr_text());
        }
        match runner.run(XCRUN, &simctl_args(&["bootstatus", &udid, "-b"])) {
            Ok(bs) if bs.success => {}
            Ok(bs) => {
                let _ = runner.run(XCRUN, &simctl_args(&["shutdown", &udid]));
                rollback_preboot_plist();
                bail!("simctl bootstatus failed on {udid}: {}", bs.stderr_text());
            }
            Err(err) => {
                let _ = runner.run(XCRUN, &simctl_args(&["shutdown", &udid]));
                rollback_preboot_plist();
                return Err(err);
            }
        }

        report.boot_backend = "xcrun_simctl_boot".to_string();
        report.preboot_slim_applied = preboot_slim_applied;
        if opts.slim {
            report.method = if preboot_slim_applied {
                "xcloom-flock+builtin-preboot-slim".to_string()
            } else {
                "xcloom-flock+builtin-slim".to_string()
            };
            report.slim = Some(if let Some(ref plan) = opts.slim_plan {
                apply_builtin_runtime_slim_with_daemons(runner, &udid, &plan.disabled_daemons)
            } else {
                apply_builtin_runtime_slim(runner, &udid)
            });
            report.slim_plan = opts.slim_plan.as_ref().map(AppSlimPlan::summary);
        } else {
            report.method = "xcloom-flock-stock".to_string();
            report.slim_skipped_reason = Some("stock boot requested".into());
            check_stock(runner, &mut report, true)?;
        }
    }

    if opts.deterministic_status_bar && dev.platform_family.supports_status_bar_override() {
        report.status_bar_overridden = override_status_bar_with(runner, &udid);
    }

    report.elapsed_ms = t0.elapsed().as_millis();
    Ok(report)
}

/// Apply the fixed screenshot status bar (`9:41`, full Wi-Fi and cellular bars, a full battery
/// without the charging bolt); returns whether `simctl status_bar override` succeeded.
/// `charged` draws a green charging bolt on iOS 26/27, which store screenshots must not show.
pub(crate) fn override_status_bar_with(runner: &mut dyn CommandRunner, udid: &str) -> bool {
    let args = simctl_args(&[
        "status_bar",
        udid,
        "override",
        "--time",
        "9:41",
        "--dataNetwork",
        "wifi",
        "--wifiMode",
        "active",
        "--wifiBars",
        "3",
        "--cellularMode",
        "active",
        "--cellularBars",
        "4",
        "--batteryState",
        "discharging",
        "--batteryLevel",
        "100",
    ]);
    runner.run(XCRUN, &args).is_ok_and(|o| o.success)
}

/// Apply the fixed `9:41` screenshot status bar on a booted simulator.
pub fn override_status_bar_941(udid: &str) -> Result<()> {
    set_status_bar_recorded(udid, true, || {
        override_status_bar_with(&mut SystemCommandRunner, udid)
    })
}

/// Change the status bar override through `change` and record it in the device state ledger,
/// reading the state before XCLoom's first change in this boot.
fn set_status_bar_recorded(
    udid: &str,
    overridden: bool,
    change: impl FnOnce() -> bool,
) -> Result<()> {
    use crate::device_state::{ledger::needs_original, record_change, DeviceField, FieldValue};
    let before = needs_original(udid, DeviceField::StatusBarOverridden)
        .then(|| {
            crate::device_state::read_device_state_with(
                &mut SystemCommandRunner,
                udid,
                &[DeviceField::StatusBarOverridden],
            )
            .status_bar_overridden
        })
        .flatten()
        .map(FieldValue::StatusBarOverridden);
    if !change() {
        let what = if overridden { "override" } else { "clear" };
        bail!("simctl status_bar {what} failed on {udid}");
    }
    record_change(
        udid,
        before,
        FieldValue::StatusBarOverridden(overridden),
        "status bar",
    );
    Ok(())
}

/// Clear any `simctl status_bar override` on a booted simulator; returns whether `clear` succeeded.
pub(crate) fn clear_status_bar_with(runner: &mut dyn CommandRunner, udid: &str) -> bool {
    let args = simctl_args(&["status_bar", udid, "clear"]);
    runner.run(XCRUN, &args).is_ok_and(|o| o.success)
}

/// Clear any active `simctl status_bar override` on a booted simulator.
pub fn clear_status_bar(udid: &str) -> Result<()> {
    set_status_bar_recorded(udid, false, || {
        clear_status_bar_with(&mut SystemCommandRunner, udid)
    })
}

/// Boot a simulator headlessly with an optional app-aware or policy-customized [`AppSlimPlan`].
pub fn boot_simulator_report_with_plan(
    udid_or_name: &str,
    slim: bool,
    deterministic_status_bar: bool,
    slim_plan: Option<AppSlimPlan>,
) -> Result<BootReport> {
    if !cfg!(target_os = "macos") {
        bail!("Apple Simulator management (`xcrun simctl`) requires macOS");
    }
    let mut opts = BootOptions::from_env(slim, deterministic_status_bar)?;
    opts.slim_plan = slim_plan;
    let dev = resolve_target_device(udid_or_name, false)?;
    boot_device_with(&mut SystemCommandRunner, &dev, &opts)
}

/// Boot a simulator headlessly (never opening `Simulator.app`) and report exactly what happened:
/// honors `XCLOOM_SIM_BOOT_CMD` / `XCLOOM_SIM_NO_SLIM` / `XCLOOM_SIM_PREFER_BUILTIN_SLIM`,
/// serializes native boots across processes, and lists which slimmed daemons were stopped or
/// failed.
pub fn boot_simulator_report(
    udid_or_name: &str,
    slim: bool,
    deterministic_status_bar: bool,
) -> Result<BootReport> {
    boot_simulator_report_with_plan(udid_or_name, slim, deterministic_status_bar, None)
}

/// Legacy tuple API: `(udid, elapsed_ms, method_summary)`. See [`boot_simulator_report`].
pub fn boot_simulator(
    udid_or_name: &str,
    slim: bool,
    deterministic_status_bar: bool,
) -> Result<(String, u128, String)> {
    let rep = boot_simulator_report(udid_or_name, slim, deterministic_status_bar)?;
    Ok((rep.udid.clone(), rep.elapsed_ms, rep.method_summary()))
}

/// Shut down `udid` via `runner`, then restore `disabled.plist` if XCLoom previously slimmed it
/// (no-op when no XCLoom backup or absence marker exists).
pub fn shutdown_simulator_with(
    runner: &mut dyn CommandRunner,
    udid: &str,
    devices_root: Option<&Path>,
    launchd_tmp_root: Option<&Path>,
) -> Result<()> {
    let out = runner
        .run(XCRUN, &simctl_args(&["shutdown", udid]))
        .with_context(|| format!("running xcrun simctl shutdown {udid}"))?;
    if !out.success && !out.stderr_text().contains("current state: Shutdown") {
        bail!("simctl shutdown failed on {udid}: {}", out.stderr_text());
    }
    if let (Some(dr), Some(tr)) = (devices_root, launchd_tmp_root) {
        let _ = restore_preboot_slim_plist_at(dr, tr, udid);
    }
    Ok(())
}

/// [`shutdown_simulator_as`] for the caller named by `XCLOOM_SIM_LEASE_TOKEN`, else this process.
pub fn shutdown_simulator(udid_or_name: &str) -> Result<String> {
    shutdown_simulator_as(udid_or_name, &crate::lease::Caller::resolve(None)?)
}

/// Shut down a simulator cleanly, unless someone other than `caller` holds an active lease on
/// it (`simulator_leased`). The device state XCLoom changed is put back first, the caller's own
/// lease record is released, and any XCLoom-created `disabled.plist` backup/marker is restored
/// so slimming never leaks onto the next boot of that simulator.
pub fn shutdown_simulator_as(udid_or_name: &str, caller: &crate::lease::Caller) -> Result<String> {
    if !cfg!(target_os = "macos") {
        bail!("Apple Simulator management (`xcrun simctl`) requires macOS");
    }
    let udid = resolve_target_udid(udid_or_name, false)?;
    crate::lease::shutdown_leased(&udid, caller)?;
    crate::capture::invalidate_native_capture(&udid);
    Ok(udid)
}

#[cfg(test)]
pub(crate) mod fake {
    use super::*;

    type Responder = Box<dyn FnMut(&str, &[String]) -> CmdOutput>;

    /// Recording [`CommandRunner`] that never spawns a process.
    pub struct FakeRunner {
        pub calls: Vec<Vec<String>>,
        pub pauses: usize,
        pre_boot_instance: Option<SimBootInstanceInfo>,
        respond: Responder,
    }

    impl FakeRunner {
        pub fn new(respond: impl FnMut(&str, &[String]) -> CmdOutput + 'static) -> Self {
            Self {
                calls: Vec::new(),
                pauses: 0,
                pre_boot_instance: None,
                respond: Box::new(respond),
            }
        }

        pub fn with_pre_boot_instance(mut self, info: SimBootInstanceInfo) -> Self {
            self.pre_boot_instance = Some(info);
            self
        }

        pub fn ran(&self, needle: &[&str]) -> bool {
            self.calls.iter().any(|c| {
                c.windows(needle.len())
                    .any(|w| w.iter().zip(needle).all(|(a, b)| a == b))
            })
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&mut self, program: &str, args: &[String]) -> Result<CmdOutput> {
            let mut call = vec![program.to_string()];
            call.extend(args.iter().cloned());
            self.calls.push(call);
            Ok((self.respond)(program, args))
        }

        fn pause(&mut self, _d: Duration) {
            self.pauses += 1;
        }

        fn sim_boot_instance_info(&mut self, _udid: &str) -> Option<SimBootInstanceInfo> {
            self.pre_boot_instance.clone()
        }
    }

    pub fn ok(stdout: &str) -> CmdOutput {
        CmdOutput {
            success: true,
            code: Some(0),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }

    /// `launchctl print-disabled system` output as an iOS 27.3 simulator prints it, with the
    /// paired-watch daemons `launchd_sim` lists as enabled and `disabled` marked disabled.
    pub fn print_disabled(disabled: &[&str]) -> CmdOutput {
        let mut out = String::from("\tdisabled services = {\n");
        for l in ["com.apple.companionmessagesd", "com.apple.pairedsyncd"] {
            out.push_str(&format!("\t\t\"{l}\" => enabled\n"));
        }
        for l in disabled {
            out.push_str(&format!("\t\t\"{l}\" => disabled\n"));
        }
        out.push_str("\t}\n");
        ok(&out)
    }

    pub fn fail(code: i32, stderr: &str) -> CmdOutput {
        CmdOutput {
            success: false,
            code: Some(code),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    pub fn devices_json(devs: &[(&str, &str, &str)]) -> String {
        let items: Vec<String> = devs
            .iter()
            .map(|(udid, name, state)| {
                format!(
                    r#"{{"udid":"{udid}","name":"{name}","state":"{state}","isAvailable":true,"deviceTypeIdentifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-17"}}"#
                )
            })
            .collect();
        format!(
            r#"{{"devices":{{"com.apple.CoreSimulator.SimRuntime.iOS-26-0":[{}]}}}}"#,
            items.join(",")
        )
    }
}
