//! Injectable simulator host operations ([`SimHost`]) and monotonic wait clocks ([`LeaseWaitClock`]).

use super::reaper::spawn_detached_lease_watchdog;
use super::record::SimLease;
use super::{now_epoch_secs, run_lease_shutdown_cmd, wait_briefly};
use crate::boot::{
    boot_device_with, list_simulators, AppSlimPlan, BootOptions, SimulatorDevice, SlimPlanSummary,
    SystemCommandRunner,
};
use crate::device_state::ResetReport;
use anyhow::Result;
use std::path::Path;
use std::time::{Duration, Instant};

/// Host operations a lease needs; injectable so tests never touch real simulators.
pub trait SimHost {
    fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>>;
    fn boot(&mut self, dev: &SimulatorDevice, slim: bool) -> Result<()>;
    fn boot_with_plan(
        &mut self,
        dev: &SimulatorDevice,
        slim: bool,
        _slim_plan: Option<&AppSlimPlan>,
    ) -> Result<()> {
        self.boot(dev, slim)
    }
    /// Boot `dev` with an optional [`AppSlimPlan`] and return the [`SlimPlanSummary`] actually
    /// applied by the boot backend (`None` on stock, external hook, or `sim-boot` paths).
    fn boot_with_plan_applied(
        &mut self,
        dev: &SimulatorDevice,
        slim: bool,
        slim_plan: Option<&AppSlimPlan>,
    ) -> Result<Option<SlimPlanSummary>> {
        self.boot_with_plan(dev, slim, slim_plan)?;
        Ok(if slim {
            slim_plan.map(AppSlimPlan::summary)
        } else {
            None
        })
    }
    fn shutdown(&mut self, udid: &str) -> Result<()>;
    fn spawn_watchdog(&mut self, lease_path: &Path, lease: &SimLease) -> Option<u32>;
    /// Slim categories whose Apple daemons are disabled on the booted device `udid`, as observed
    /// on the device (see [`crate::boot::sim_disabled_slim_categories`]).
    fn disabled_slim_categories(&mut self, udid: &str) -> Vec<String>;
    /// Bring the newly leased device `udid` to the clean-room baseline (see
    /// [`crate::device_state::reset_to_clean_baseline`]). Every lease goes through it.
    fn reset_to_clean_baseline(&mut self, udid: &str) -> ResetReport;
    /// Snapshot live `launchd_sim` instance info for `udid` before starting a cold boot so an
    /// already-running foreign simulator is never adopted or shut down on race.
    fn sim_boot_instance_info(&mut self, _udid: &str) -> Option<crate::boot::SimBootInstanceInfo> {
        None
    }
    /// Restore any XCLoom-owned pre-boot slim `disabled.plist` backup on an already-shut-down
    /// simulator (no-op for test fakes so tests never touch host CoreSimulator state).
    fn restore_preboot_slim_plist(&mut self, _udid: &str) {}
}

/// Convert a completed boot report's slim plan into the summary passed to [`lease_slim_from_boot`].
/// When the effective boot ran stock (`!opts_slim`, including `XCLOOM_SIM_NO_SLIM=1` overriding a
/// slim lease request), return an empty observed summary so the committed lease records
/// `slim = false` and `slim_plan = None`.
pub(crate) fn applied_plan_for_boot_report(
    opts_slim: bool,
    report_slim_plan: Option<SlimPlanSummary>,
) -> Option<SlimPlanSummary> {
    if !opts_slim {
        return Some(crate::boot::observed_slim_summary(
            &std::collections::BTreeSet::new(),
        ));
    }
    report_slim_plan
}

/// [`SimHost`] backed by `xcrun simctl` (and `XCLOOM_SIM_BOOT_CMD` when set).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSimHost;

impl SimHost for SystemSimHost {
    fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>> {
        list_simulators(false)
    }

    fn boot(&mut self, dev: &SimulatorDevice, slim: bool) -> Result<()> {
        self.boot_with_plan(dev, slim, None)
    }

    fn boot_with_plan(
        &mut self,
        dev: &SimulatorDevice,
        slim: bool,
        slim_plan: Option<&AppSlimPlan>,
    ) -> Result<()> {
        self.boot_with_plan_applied(dev, slim, slim_plan)
            .map(|_| ())
    }

    fn boot_with_plan_applied(
        &mut self,
        dev: &SimulatorDevice,
        slim: bool,
        slim_plan: Option<&AppSlimPlan>,
    ) -> Result<Option<SlimPlanSummary>> {
        // No status bar override: a lease starts from the clean-room baseline.
        let mut opts = BootOptions::from_env(slim, false)?;
        opts.reject_already_booted = true;
        opts.slim_plan = slim_plan.cloned();
        let report = boot_device_with(&mut SystemCommandRunner, dev, &opts)?;
        Ok(applied_plan_for_boot_report(opts.slim, report.slim_plan))
    }

    fn shutdown(&mut self, udid: &str) -> Result<()> {
        run_lease_shutdown_cmd(udid, None)
    }

    fn spawn_watchdog(&mut self, lease_path: &Path, lease: &SimLease) -> Option<u32> {
        spawn_detached_lease_watchdog(lease_path, lease)
    }

    fn disabled_slim_categories(&mut self, udid: &str) -> Vec<String> {
        crate::boot::sim_disabled_slim_categories(udid)
    }

    fn reset_to_clean_baseline(&mut self, udid: &str) -> ResetReport {
        crate::device_state::reset_to_clean_baseline(udid).unwrap_or_else(|err| ResetReport {
            errors: vec![format!("{err:#}")],
            ..ResetReport::default()
        })
    }

    fn sim_boot_instance_info(&mut self, udid: &str) -> Option<crate::boot::SimBootInstanceInfo> {
        crate::boot::query_sim_boot_instance_info(udid)
    }

    fn restore_preboot_slim_plist(&mut self, udid: &str) {
        let _ = crate::boot::restore_default_preboot_slim_plist(udid);
    }
}

/// Time source and retry wait hook for bounded `--wait-secs` lease queuing.
pub trait LeaseWaitClock {
    fn now_epoch_secs(&mut self) -> u64;
    fn elapsed(&mut self) -> Duration;
    fn wait(&mut self, dur: Duration);
    /// A progress line while waiting for the boot gate or a free simulator.
    fn report_wait(&mut self, _line: &str) {}
}

/// Production [`LeaseWaitClock`] using wall-clock epoch time, monotonic elapsed duration, and
/// `Condvar::wait_timeout` sleeps.
pub struct SystemLeaseClock {
    started: Instant,
}

impl Default for SystemLeaseClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemLeaseClock {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
        }
    }
}

impl LeaseWaitClock for SystemLeaseClock {
    fn now_epoch_secs(&mut self) -> u64 {
        now_epoch_secs()
    }

    fn elapsed(&mut self) -> Duration {
        self.started.elapsed()
    }

    fn wait(&mut self, dur: Duration) {
        if !dur.is_zero() {
            wait_briefly(dur);
        }
    }

    fn report_wait(&mut self, line: &str) {
        eprintln!("xcloom: {line}");
    }
}

pub(super) struct AnchoredLeaseClock {
    base_epoch_secs: u64,
    started: Instant,
}

impl AnchoredLeaseClock {
    pub(super) fn new(base_epoch_secs: u64) -> Self {
        Self {
            base_epoch_secs,
            started: Instant::now(),
        }
    }
}

impl LeaseWaitClock for AnchoredLeaseClock {
    fn now_epoch_secs(&mut self) -> u64 {
        self.base_epoch_secs
            .saturating_add(self.started.elapsed().as_secs())
    }

    fn elapsed(&mut self) -> Duration {
        self.started.elapsed()
    }

    fn wait(&mut self, dur: Duration) {
        if !dur.is_zero() {
            wait_briefly(dur);
        }
    }

    fn report_wait(&mut self, line: &str) {
        eprintln!("xcloom: {line}");
    }
}
