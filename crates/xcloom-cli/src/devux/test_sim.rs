//! Simulator for `xcloom test`: acquire it through the canonical boot path
//! (`xcloom_sim::boot::boot_device_with`, which honors `XCLOOM_SIM_BOOT_CMD` and a `sim-boot` queue
//! on `PATH`), remember whether this run booted it, and shut down only simulators this run booted.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use xcloom_sim::boot::{
    list_simulators, BootReport, CommandRunner, SimPlatformFamily, SimulatorDevice,
    SystemCommandRunner,
};
use xcloom_sim::lease::{
    foreign_lease_message, may_use, now_epoch_secs, read_lease_for_udid, release_lease_report,
    resolve_default_lease_owner, transfer_lease_owner, Caller, Decision, ReleaseOutcome,
};
use xcloom_sim::{lease_simulator_request, AppSlimPlan, LeaseRequest, SimLease, SlimPlanSummary};

const SHUTDOWN_VERIFY_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_VERIFY_POLL: Duration = Duration::from_millis(250);

/// What `xcloom test` did with the simulator, reported in `--json` output.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestSimulatorReport {
    pub udid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// `true` only when this run booted the simulator.
    pub booted_by_xcloom: bool,
    /// `already-booted`, `sim-boot`, `custom_sim_boot` (`XCLOOM_SIM_BOOT_CMD`/`_BIN`), or
    /// `xcrun_simctl_boot`.
    pub boot_backend: String,
    pub shut_down: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_running_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shutdown_error: Option<String>,
    /// Where the slim plan the simulator was leased with came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_source: Option<xcloom_sim::SlimPlanSource>,
    /// `true` when the simulator actually ran with slimmed daemons disabled (rather than stock
    /// or `XCLOOM_SIM_NO_SLIM=1`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub slim: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ownership {
    /// Booted or reused directly by `acquire_sim_for_direct_test` (direct engine).
    Direct,
    /// Acquired by this run through the simulator lease pool (released with its token).
    Lease(Caller),
    /// Reused an active lease the caller holds (its token via `--lease-token` /
    /// `XCLOOM_SIM_LEASE_TOKEN`, or an owner-bound lease of this process or an ancestor).
    /// Never released on drop or normal exit; released ONLY when the caller explicitly passes
    /// `--shutdown-after`.
    CallerOwnedLease(Caller),
}

/// A simulator held for one `xcloom test` pass. Dropping it without [`Self::finish`] shuts down
/// a simulator this run booted on a best-effort basis.
pub(crate) struct TestSimSession {
    pub(crate) udid: String,
    device_name: Option<String>,
    runtime: Option<String>,
    pub(crate) booted_by_us: bool,
    boot_backend: String,
    slim_plan: Option<SlimPlanSummary>,
    slim: bool,
    ownership: Ownership,
}

impl TestSimSession {
    #[cfg(test)]
    pub(crate) fn disarm(&mut self) {
        self.booted_by_us = false;
        self.ownership = Ownership::Direct;
    }

    fn from_boot(dev: &SimulatorDevice, report: &BootReport) -> Self {
        let slim = match report.slim_plan.as_ref() {
            Some(p) => p.disabled_daemon_count > 0,
            None => {
                report.preboot_slim_applied
                    || report.slim.as_ref().is_some_and(|s| !s.stopped.is_empty())
            }
        };
        Self {
            udid: dev.udid.clone(),
            device_name: (!dev.name.trim().is_empty()).then(|| dev.name.clone()),
            runtime: (!dev.runtime.trim().is_empty()).then(|| dev.runtime.clone()),
            booted_by_us: !report.already_booted,
            boot_backend: report.boot_backend.clone(),
            slim_plan: report.slim_plan.clone(),
            slim,
            ownership: Ownership::Direct,
        }
    }

    fn already_booted(dev: &SimulatorDevice) -> Self {
        Self {
            udid: dev.udid.clone(),
            device_name: (!dev.name.trim().is_empty()).then(|| dev.name.clone()),
            runtime: (!dev.runtime.trim().is_empty()).then(|| dev.runtime.clone()),
            booted_by_us: false,
            boot_backend: "already-booted".to_string(),
            slim_plan: None,
            slim: false,
            ownership: Ownership::Direct,
        }
    }

    /// Slim plan XCLoom actually applied while booting (`None` when the simulator was already
    /// running or an external boot command owned slimming).
    pub(crate) fn applied_slim_plan(&self) -> Option<SlimPlanSummary> {
        self.slim_plan.clone()
    }

    /// How the simulator was booted (`already-booted` for one the caller held warm).
    pub(crate) fn boot_backend(&self) -> &str {
        &self.boot_backend
    }

    /// The caller held this simulator's lease before the run (it is never released by it).
    pub(crate) fn is_caller_owned(&self) -> bool {
        matches!(self.ownership, Ownership::CallerOwnedLease(_))
    }

    /// Finish the test simulator session, honoring `--keep-sim` (keeping a newly leased simulator
    /// warm for subsequent test runs in the same shell/agent session) and `--shutdown-after`.
    ///
    /// If `--keep-sim` cannot transfer a lease for a simulator this run booted, shuts down that
    /// simulator BEFORE returning an error so no booted simulator is ever leaked.
    pub(crate) fn finish_with_keep(
        self,
        strict: bool,
        keep_sim: bool,
    ) -> Result<TestSimulatorReport> {
        self.finish_with_keep_with(
            strict,
            keep_sim,
            || resolve_default_lease_owner().owner_pid,
            transfer_lease_owner,
            release_lease_report,
            release_lease_report,
            |u| xcloom_sim::boot::shutdown_simulator(u).map(|_| ()),
            verify_shutdown,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_with_keep_with<FOwner, FTransfer, FRelId, FRelOwner, FShut, FVerify>(
        mut self,
        strict: bool,
        keep_sim: bool,
        resolve_owner_pid: FOwner,
        transfer_lease: FTransfer,
        release_by_identity: FRelId,
        release_caller_owned: FRelOwner,
        shutdown_direct: FShut,
        verify_fn: FVerify,
    ) -> Result<TestSimulatorReport>
    where
        FOwner: FnOnce() -> Option<u32>,
        FTransfer: FnOnce(&str, &Caller, u32, Option<u64>) -> Result<SimLease>,
        FRelId: FnOnce(&str, bool, &Caller) -> Result<ReleaseOutcome>,
        FRelOwner: FnOnce(&str, bool, &Caller) -> Result<ReleaseOutcome>,
        FShut: FnOnce(&str) -> Result<()>,
        FVerify: FnOnce(&str) -> Result<()>,
    {
        if keep_sim && !strict {
            let mut rep = TestSimulatorReport {
                udid: self.udid.clone(),
                device_name: self.device_name.clone(),
                runtime: self.runtime.clone(),
                booted_by_xcloom: self.booted_by_us,
                boot_backend: self.boot_backend.clone(),
                shut_down: false,
                slim: self.slim,
                ..TestSimulatorReport::default()
            };
            match self.ownership.clone() {
                Ownership::Lease(id) => {
                    let owner_pid = resolve_owner_pid().filter(|pid| *pid > 1);
                    let transfer_err = match owner_pid {
                        Some(pid) => match transfer_lease(&self.udid, &id, pid, Some(900)) {
                            Ok(lease) => {
                                rep.kept_running_reason = Some(format!(
                                    "kept simulator {} warm (--keep-sim; lease bound to owner pid {}, ttl={}s)",
                                    self.udid, pid, lease.ttl_secs
                                ));
                                self.booted_by_us = false;
                                self.ownership = Ownership::Direct;
                                return Ok(rep);
                            }
                            Err(err) => format!(
                                "failed to transfer --keep-sim lease for simulator {} to owner pid {pid}: {err:#}",
                                self.udid
                            ),
                        },
                        None => format!(
                            "cannot transfer --keep-sim lease for simulator {}: no long-lived parent process found (use `xcloom sim lease --ttl-only` or run from a persistent shell)",
                            self.udid
                        ),
                    };

                    let udid = self.udid.clone();
                    let booted = self.booted_by_us;
                    // Disarm before returning so Drop never double-releases.
                    self.booted_by_us = false;
                    self.ownership = Ownership::Direct;

                    if booted {
                        let shutdown_note = match release_by_identity(&udid, true, &id) {
                            Ok(out) if out.shut_down => "shut down simulator".to_string(),
                            Ok(_) => match shutdown_direct(&udid) {
                                Ok(()) => "shut down simulator".to_string(),
                                Err(se) => format!("fallback shutdown also failed: {se:#}"),
                            },
                            Err(re) => match shutdown_direct(&udid) {
                                Ok(()) => {
                                    format!("release failed ({re:#}); fallback shutdown succeeded")
                                }
                                Err(se) => {
                                    format!("release failed ({re:#}) and shutdown failed ({se:#})")
                                }
                            },
                        };
                        bail!("{transfer_err}; {shutdown_note} before returning error");
                    } else {
                        let _ = release_by_identity(&udid, false, &id);
                        bail!("{transfer_err}");
                    }
                }
                Ownership::CallerOwnedLease(_) => {
                    rep.kept_running_reason = Some(
                        "reused caller-owned warm simulator lease; kept running (--keep-sim)"
                            .to_string(),
                    );
                }
                Ownership::Direct => {
                    rep.kept_running_reason =
                        Some(format!("kept simulator {} running (--keep-sim)", self.udid));
                }
            }
            self.booted_by_us = false;
            self.ownership = Ownership::Direct;
            return Ok(rep);
        }
        Ok(self.finish_with(
            strict,
            release_by_identity,
            release_caller_owned,
            shutdown_direct,
            verify_fn,
        ))
    }

    pub(crate) fn finish_with<FRelId, FRelOwner, FShut, FVerify>(
        mut self,
        strict: bool,
        release_by_identity: FRelId,
        release_caller_owned: FRelOwner,
        shutdown_direct: FShut,
        verify_fn: FVerify,
    ) -> TestSimulatorReport
    where
        FRelId: FnOnce(&str, bool, &Caller) -> Result<ReleaseOutcome>,
        FRelOwner: FnOnce(&str, bool, &Caller) -> Result<ReleaseOutcome>,
        FShut: FnOnce(&str) -> Result<()>,
        FVerify: FnOnce(&str) -> Result<()>,
    {
        let mut rep = TestSimulatorReport {
            udid: self.udid.clone(),
            device_name: self.device_name.clone(),
            runtime: self.runtime.clone(),
            booted_by_xcloom: self.booted_by_us,
            boot_backend: self.boot_backend.clone(),
            slim: self.slim,
            ..TestSimulatorReport::default()
        };
        let result = self.shutdown_owned_with(
            strict,
            &mut rep,
            release_by_identity,
            release_caller_owned,
            shutdown_direct,
        );
        if let Err(err) = result.and_then(|()| {
            if strict && rep.shut_down {
                verify_fn(&self.udid)
            } else {
                Ok(())
            }
        }) {
            rep.shut_down = false;
            rep.shutdown_error = Some(format!("{err:#}"));
        }
        self.booted_by_us = false;
        self.ownership = Ownership::Direct;
        rep
    }

    fn shutdown_owned_with<FRelId, FRelOwner, FShut>(
        &self,
        strict: bool,
        rep: &mut TestSimulatorReport,
        release_by_identity: FRelId,
        release_caller_owned: FRelOwner,
        shutdown_direct: FShut,
    ) -> Result<()>
    where
        FRelId: FnOnce(&str, bool, &Caller) -> Result<ReleaseOutcome>,
        FRelOwner: FnOnce(&str, bool, &Caller) -> Result<ReleaseOutcome>,
        FShut: FnOnce(&str) -> Result<()>,
    {
        match &self.ownership {
            Ownership::Lease(id) => {
                let out = release_by_identity(&self.udid, true, id)?;
                rep.shut_down = out.shut_down;
                rep.kept_running_reason = out.kept_running_reason;
            }
            Ownership::CallerOwnedLease(id) if strict => {
                let out = release_caller_owned(&self.udid, true, id)?;
                rep.shut_down = out.shut_down;
                rep.kept_running_reason = out.kept_running_reason;
            }
            Ownership::CallerOwnedLease(_) => {
                rep.kept_running_reason = Some(
                    "reused caller-owned simulator lease; XCLoom leaves it running and preserves the lease"
                        .into(),
                );
            }
            Ownership::Direct if self.booted_by_us => {
                shutdown_direct(&self.udid)?;
                rep.shut_down = true;
            }
            Ownership::Direct => {
                rep.kept_running_reason = Some(
                    "simulator was already booted before this run; XCLoom leaves it running".into(),
                );
            }
        }
        Ok(())
    }
}

pub(crate) fn wait_until_shutdown_with<F, P>(
    udid: &str,
    timeout: Duration,
    poll_interval: Duration,
    mut query_state: F,
    mut pause: P,
) -> Result<()>
where
    F: FnMut(&str) -> Option<String>,
    P: FnMut(Duration),
{
    let mut elapsed = Duration::ZERO;
    let started = Instant::now();
    let mut last_state;
    loop {
        let state = query_state(udid);
        if state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("Shutdown"))
        {
            return Ok(());
        }
        last_state = state;
        let effective_elapsed = elapsed.max(started.elapsed());
        if effective_elapsed >= timeout {
            break;
        }
        let step = poll_interval.min(timeout.saturating_sub(effective_elapsed));
        if step.is_zero() {
            break;
        }
        pause(step);
        elapsed = elapsed.saturating_add(step);
    }
    match last_state {
        Some(state) => bail!(
            "simulator {udid} is '{state}' after waiting {}s for shutdown (expected Shutdown)",
            timeout.as_secs()
        ),
        None => bail!(
            "could not read the state of simulator {udid} after waiting {}s for shutdown",
            timeout.as_secs()
        ),
    }
}

fn verify_shutdown(udid: &str) -> Result<()> {
    wait_until_shutdown_with(
        udid,
        SHUTDOWN_VERIFY_TIMEOUT,
        SHUTDOWN_VERIFY_POLL,
        xcloom_sim::boot::query_sim_device_state,
        std::thread::sleep,
    )
}

impl Drop for TestSimSession {
    fn drop(&mut self) {
        match &self.ownership {
            Ownership::Lease(caller) => {
                let _ = release_lease_report(&self.udid, true, caller);
            }
            Ownership::CallerOwnedLease(_) => {
                // Never steal or release a caller-owned lease on drop.
            }
            Ownership::Direct if self.booted_by_us && !self.udid.is_empty() => {
                let _ = xcloom_sim::boot::shutdown_simulator(&self.udid);
            }
            Ownership::Direct => {}
        }
    }
}

fn find_exact_ios_simulator<'a>(
    ios_devs: &[&'a SimulatorDevice],
    wanted: &str,
) -> Option<&'a SimulatorDevice> {
    // Always check exact UDID match FIRST before falling back to exact device name.
    ios_devs
        .iter()
        .copied()
        .find(|d| d.udid.eq_ignore_ascii_case(wanted))
        .or_else(|| {
            ios_devs
                .iter()
                .copied()
                .find(|d| d.name.eq_ignore_ascii_case(wanted))
        })
}

fn is_already_booted_race_error(err: &anyhow::Error) -> bool {
    let low = format!("{err:#}").to_ascii_lowercase();
    low.contains("was already booted")
        || low.contains("already booted")
        || low.contains("refusing to adopt or shut it down")
}

pub(crate) fn acquire_sim_for_direct_test_with(
    runner: &mut dyn CommandRunner,
    explicit_udid: &str,
    boot_opts: &xcloom_sim::boot::BootOptions,
) -> Result<TestSimSession> {
    let mut opts = boot_opts.clone();
    opts.reject_already_booted = true;

    let devs = xcloom_sim::boot::list_simulators_with(runner, false)
        .context("listing available iOS Simulators via `xcrun simctl list`")?;
    let ios_devs: Vec<&SimulatorDevice> = devs
        .iter()
        .filter(|d| d.is_available && d.platform_family == SimPlatformFamily::Ios)
        .collect();
    if ios_devs.is_empty() {
        bail!(
            "no iOS Simulator runtime is installed (0 available iOS Simulators); run `xcodebuild -downloadPlatform iOS`, then retry"
        );
    }

    let wanted = explicit_udid.trim();
    if !wanted.is_empty() {
        let Some(dev) = find_exact_ios_simulator(&ios_devs, wanted) else {
            bail!("requested simulator '{wanted}' not found among available iOS Simulators");
        };
        if dev.state.eq_ignore_ascii_case("Booted") {
            return Ok(TestSimSession::already_booted(dev));
        }
        if !dev.state.eq_ignore_ascii_case("Shutdown") {
            bail!(
                "requested simulator '{}' ({}) is '{}' (expected Booted or Shutdown)",
                dev.name,
                dev.udid,
                dev.state
            );
        }
        let report = xcloom_sim::boot::boot_device_with(runner, dev, &opts)?;
        return Ok(TestSimSession::from_boot(dev, &report));
    }

    // Pick a Shutdown iPhone simulator (never stealing another project's booted simulator).
    // `list_simulators_with` orders newest runtime first; skip any candidate that races into
    // already-booted between listing and booting.
    let candidates: Vec<&SimulatorDevice> = ios_devs
        .into_iter()
        .filter(|d| d.name.contains("iPhone") && d.state.eq_ignore_ascii_case("Shutdown"))
        .collect();
    if candidates.is_empty() {
        bail!("no available Shutdown iPhone Simulator found; pass `--udid <UDID>`");
    }

    let mut last_race_err: Option<anyhow::Error> = None;
    for dev in candidates {
        match xcloom_sim::boot::boot_device_with(runner, dev, &opts) {
            Ok(report) => return Ok(TestSimSession::from_boot(dev, &report)),
            Err(err) if is_already_booted_race_error(&err) => {
                last_race_err = Some(err);
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_race_err.unwrap_or_else(|| {
        anyhow::anyhow!("no available Shutdown iPhone Simulator found; pass `--udid <UDID>`")
    }))
}

/// Direct engine: boot (or reuse) a simulator through the canonical boot path, honoring optional
/// `--device-type`, `--runtime`, and `--min-os` filters.
#[allow(dead_code)]
pub(crate) fn acquire_sim_for_direct_test_filtered(
    device_query: &str,
    runtime_filter: Option<&str>,
    min_os: Option<&str>,
    slim: bool,
    slim_plan: Option<AppSlimPlan>,
) -> Result<TestSimSession> {
    let mut opts = xcloom_sim::boot::BootOptions::from_env(slim, false)?;
    opts.reject_already_booted = true;
    opts.slim_plan = if slim { slim_plan } else { None };
    let q = device_query.trim();
    if runtime_filter.map(str::trim).is_none_or(str::is_empty)
        && min_os.map(str::trim).is_none_or(str::is_empty)
        && (q.is_empty()
            || xcloom_sim::validate_lease_udid(q).is_ok()
            || list_simulators(false)
                .ok()
                .is_some_and(|devs| devs.iter().any(|d| d.name.eq_ignore_ascii_case(q))))
    {
        return acquire_sim_for_direct_test_with(&mut SystemCommandRunner, q, &opts);
    }
    let devs = list_simulators(false)
        .context("listing available iOS Simulators via `xcrun simctl list`")?;
    let query = if q.is_empty() { "iPhone" } else { q };
    let candidates =
        xcloom_sim::select_shutdown_candidates_for_query(&devs, query, runtime_filter, min_os)?;
    if let Some(first) = candidates.first() {
        return acquire_sim_for_direct_test_with(&mut SystemCommandRunner, &first.udid, &opts);
    }
    // Fall back to exact name/UDID match (including already-booted devices).
    acquire_sim_for_direct_test_with(&mut SystemCommandRunner, q, &opts)
}

/// Seconds `test` and `run` wait, with a progress line every 10 s, when the simulator pool is
/// full or another process holds the boot gate.
pub(crate) const SIM_LEASE_WAIT_SECS: u64 = 600;

/// The pool [`LeaseRequest`] for `xcodebuild test` and `run`/`dev` (separated for
/// zero-subprocess testing). An explicit UDID leases exactly that device: a Shutdown one is
/// booted through the boot queue, a booted one is adopted (never shut down). Otherwise any
/// Shutdown iPhone is leased and booted.
pub(crate) fn build_sim_lease_request(
    explicit_udid: &str,
    slim: bool,
    slim_plan: Option<AppSlimPlan>,
    ttl_secs: u64,
) -> LeaseRequest {
    let wanted = explicit_udid.trim();
    let query = if wanted.is_empty() { "iPhone" } else { wanted };
    let mut req = LeaseRequest::new(query, Some(std::process::id()), ttl_secs);
    req.adopt_booted = !wanted.is_empty();
    req.slim = slim;
    req.slim_plan = if slim { slim_plan } else { None };
    req.wait_secs = SIM_LEASE_WAIT_SECS;
    req
}

/// `run` / `dev` on a simulator: `--device sim` (or empty) leases any Shutdown iPhone, a UDID
/// or device family/model leases a matching simulator through the pool, honoring `--runtime`,
/// `--min-os`, `--stock`, and `slim_plan` (the plan of the built app, see
/// [`xcloom_sim::resolve_slim_plan`]). With `reuse`, the token of a simulator lease the caller
/// still holds is renewed and reused instead of booting another one.
pub(crate) fn lease_sim_for_run_with_plan(
    device: &str,
    runtime_filter: Option<&str>,
    min_os: Option<&str>,
    slim: bool,
    slim_plan: Option<AppSlimPlan>,
    ttl_secs: u64,
    reuse: Option<xcloom_sim::lease::LeaseToken>,
) -> Result<SimLease> {
    let req = build_run_lease_request(
        device,
        runtime_filter,
        min_os,
        slim,
        slim_plan,
        ttl_secs,
        reuse,
    );
    let query = req.device_query.clone();
    lease_simulator_request(&req)
        .with_context(|| format!("leasing an iOS Simulator for `xcloom run` ({query})"))
}

/// The pool [`LeaseRequest`] of [`lease_sim_for_run_with_plan`] (separated for zero-subprocess
/// testing). `slim_plan` is dropped for `--stock` runs.
pub(crate) fn build_run_lease_request(
    device: &str,
    runtime_filter: Option<&str>,
    min_os: Option<&str>,
    slim: bool,
    slim_plan: Option<AppSlimPlan>,
    ttl_secs: u64,
    reuse: Option<xcloom_sim::lease::LeaseToken>,
) -> LeaseRequest {
    let low = device.trim().to_ascii_lowercase();
    let explicit = if low == "sim" || low == "simulator" {
        ""
    } else {
        device
    };
    let mut req = build_sim_lease_request(explicit, slim, slim_plan, ttl_secs);
    req.token = reuse;
    req.runtime_filter = runtime_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    req.min_os = min_os
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    req
}

fn session_from_pool_lease(lease: SimLease, slim: bool) -> TestSimSession {
    let id = Caller::Token(lease.token.clone());
    let actual_slim = lease.slim
        && lease
            .slim_plan
            .as_ref()
            .is_none_or(|p| p.disabled_daemon_count > 0);
    TestSimSession {
        boot_backend: if lease.booted_by_xcloom {
            xcloom_sim::boot::BootOptions::from_env(slim, false)
                .map(|o| o.boot_backend_name().to_string())
                .unwrap_or_default()
        } else {
            "already-booted".to_string()
        },
        booted_by_us: lease.booted_by_xcloom,
        slim_plan: lease.slim_plan,
        slim: actual_slim,
        device_name: (!lease.device_name.trim().is_empty()).then_some(lease.device_name),
        runtime: (!lease.runtime.trim().is_empty()).then_some(lease.runtime),
        udid: lease.udid,
        ownership: Ownership::Lease(id),
    }
}

/// Acquire a simulator for `xcodebuild test` with ownership-checked lease reuse and pool safety:
/// - When `explicit_udid` is non-empty:
///   1. Resolve exact UDID match first (falling back to exact device name only if no UDID matches).
///   2. Ask [`may_use`] about the pool lease for that exact UDID with `caller` (the token from
///      `--lease-token` / `XCLOOM_SIM_LEASE_TOKEN`, else this process):
///      - `Owner` on a `Booted` device -> reuse it as `CallerOwnedLease` after checking that its
///        slim mode fits this run. It keeps running and keeps its lease (released only with
///        `--shutdown-after`). A TTL-only lease is owned only through its token.
///      - `Foreign` -> fail closed (never share or shut down another holder's simulator).
///      - `Free` (no record, expired, owner exited) -> lease it through the pool so pool limits,
///        boot gate, and watchdog cleanup always apply.
/// - When `explicit_udid` is empty: auto-lease a free iPhone from the simulator pool.
#[allow(clippy::too_many_arguments)]
pub(crate) fn acquire_sim_for_xcodebuild_test_with<FList, FReadLease, FLease>(
    explicit_udid: &str,
    slim: bool,
    slim_plan: Option<AppSlimPlan>,
    now_secs: u64,
    caller: &Caller,
    list_devices: FList,
    read_lease: FReadLease,
    pool_lease: FLease,
) -> Result<TestSimSession>
where
    FList: FnOnce() -> Result<Vec<SimulatorDevice>>,
    FReadLease: FnOnce(&str) -> Result<Option<SimLease>>,
    FLease: FnOnce(&LeaseRequest) -> Result<SimLease>,
{
    let wanted = explicit_udid.trim();
    if !wanted.is_empty() {
        let devs =
            list_devices().context("listing available iOS Simulators via `xcrun simctl list`")?;
        let ios_devs: Vec<&SimulatorDevice> = devs
            .iter()
            .filter(|d| d.is_available && d.platform_family == SimPlatformFamily::Ios)
            .collect();
        let Some(dev) = find_exact_ios_simulator(&ios_devs, wanted) else {
            bail!("requested simulator '{wanted}' not found among available iOS Simulators");
        };
        let resolved_udid = dev.udid.clone();
        let existing = read_lease(&resolved_udid)?;
        match may_use(existing.as_ref(), caller, now_secs) {
            Decision::Owner => {
                let existing = existing.expect("Owner implies a lease record");
                if dev.state.eq_ignore_ascii_case("Booted") {
                    if !warm_lease_is_slim_compatible(&existing, slim, slim_plan.as_ref()) {
                        bail!(
                            "{}",
                            slim_mismatch_message(dev, &existing, slim, slim_plan.as_ref())
                        );
                    }
                    let actual_slim = existing.slim
                        && existing
                            .slim_plan
                            .as_ref()
                            .is_none_or(|p| p.disabled_daemon_count > 0);
                    return Ok(TestSimSession {
                        boot_backend: "already-booted".to_string(),
                        booted_by_us: false,
                        slim_plan: existing.slim_plan.clone(),
                        slim: actual_slim,
                        device_name: (!dev.name.trim().is_empty()).then(|| dev.name.clone()),
                        runtime: (!dev.runtime.trim().is_empty()).then(|| dev.runtime.clone()),
                        udid: resolved_udid,
                        ownership: Ownership::CallerOwnedLease(caller.pinned_to(&existing)),
                    });
                }
                bail!(
                    "simulator '{}' ({resolved_udid}) is leased by you but is '{}', not Booted; release it (`xcloom sim lease --release {resolved_udid} --lease-token <token>`) and lease it again (`xcloom sim lease --device-type {resolved_udid}`), or omit --udid",
                    dev.name,
                    dev.state
                );
            }
            Decision::Foreign { owner } => bail!(
                "simulator '{}' ({resolved_udid}): {} (omit --udid to lease a free simulator from the pool)",
                dev.name,
                foreign_lease_message(&resolved_udid, "test on", &owner)
            ),
            Decision::Free => {}
        }
        let mut req = build_sim_lease_request(&resolved_udid, slim, slim_plan, 600);
        req.adopt_booted = dev.state.eq_ignore_ascii_case("Booted");
        let query = req.device_query.clone();
        let lease = pool_lease(&req)
            .with_context(|| format!("leasing an iOS Simulator for `xcodebuild test` ({query})"))?;
        return Ok(session_from_pool_lease(lease, slim));
    }

    let req = build_sim_lease_request("", slim, slim_plan, 600);
    let query = req.device_query.clone();
    let lease = pool_lease(&req)
        .with_context(|| format!("leasing an iOS Simulator for `xcodebuild test` ({query})"))?;
    Ok(session_from_pool_lease(lease, slim))
}

/// Why a held simulator cannot be reused for this run's slim mode, and what to do instead.
fn slim_mismatch_message(
    dev: &SimulatorDevice,
    existing: &SimLease,
    requested_slim: bool,
    requested_plan: Option<&AppSlimPlan>,
) -> String {
    let have = if !existing.slim {
        "stock (all system daemons running)".to_string()
    } else {
        match existing.slim_plan.as_ref() {
            Some(p) if !p.disabled_categories.is_empty() => {
                format!("slim with {} disabled", p.disabled_categories.join(", "))
            }
            _ => "slim (background daemons disabled)".to_string(),
        }
    };
    let conflicts: Vec<&str> = match (existing.slim_plan.as_ref(), requested_plan) {
        (Some(have), Some(want)) => want
            .kept_categories
            .iter()
            .filter(|k| have.disabled_categories.iter().any(|d| d == &k.id))
            .map(|k| k.id.as_str())
            .collect(),
        _ => Vec::new(),
    };
    let want = if !requested_slim {
        "stock mode (`--stock`)".to_string()
    } else if conflicts.is_empty() {
        "a slim plan that keeps categories this simulator has disabled".to_string()
    } else {
        format!(
            "{} kept for this app, which this simulator has disabled",
            conflicts.join(", ")
        )
    };
    format!(
        "simulator '{}' ({}) is held by you but was booted {have}, and this test run needs {want}. \
         Reboot it to match while keeping your lease token, then run the test again:\n  {}\n\
         or omit --udid so xcloom test leases a matching simulator",
        dev.name,
        dev.udid,
        release_command(existing, requested_slim, &conflicts)
    )
}

/// The command that releases `existing` (shutting it down) and leases the same simulator again
/// with the same token, booted the way the test run needs: stock, or slim keeping `keep`.
fn release_command(existing: &SimLease, stock_wanted: bool, keep: &[&str]) -> String {
    let udid = &existing.udid;
    let token = &existing.token;
    let mode = if !stock_wanted {
        " --stock".to_string()
    } else if keep.is_empty() {
        String::new()
    } else {
        format!(" --keep-category {}", keep.join(","))
    };
    let ttl = if existing.owner_pid == 0 {
        format!(" --ttl-only --ttl-secs {}", existing.ttl_secs)
    } else {
        String::new()
    };
    format!(
        "xcloom sim lease --release {udid} --lease-token {token} && xcloom sim lease --device-type {udid}{mode}{ttl} --lease-token {token}"
    )
}

fn parse_os_version_tuple(raw: &str) -> Option<(u32, u32, u32)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    // Extract trailing numeric version from either "27.3" or
    // "com.apple.CoreSimulator.SimRuntime.iOS-27-3".
    let tail = s
        .rsplit("iOS-")
        .next()
        .or_else(|| s.rsplit("ios-").next())
        .unwrap_or(s);
    let mut nums = tail
        .split(['.', '-'])
        .filter(|p| !p.is_empty())
        .map(|p| p.parse::<u32>().ok());
    let major = nums.next()??;
    let minor = nums.next().flatten().unwrap_or(0);
    let patch = nums.next().flatten().unwrap_or(0);
    Some((major, minor, patch))
}

fn device_matches_warm_filter(
    dev: &SimulatorDevice,
    device_type: Option<&str>,
    runtime_filter: Option<&str>,
    min_os: Option<&str>,
) -> bool {
    if let Some(dt) = device_type.map(str::trim).filter(|s| !s.is_empty()) {
        let low = dt.to_ascii_lowercase();
        let name_low = dev.name.to_ascii_lowercase();
        let matched = match low.as_str() {
            "iphone" | "sim" | "simulator" => name_low.contains("iphone"),
            "ipad" => name_low.contains("ipad"),
            "iphone-se" => name_low.contains("iphone se"),
            "iphone-pro" => name_low.contains("iphone") && name_low.contains("pro"),
            "iphone-duo" => name_low.contains("duo"),
            _ => dev.udid.eq_ignore_ascii_case(dt) || name_low.contains(&low),
        };
        if !matched {
            return false;
        }
    }
    if let Some(rt) = runtime_filter
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("latest"))
    {
        let norm_rt = rt.replace('.', "-").to_ascii_lowercase();
        let dev_rt = dev.runtime.to_ascii_lowercase();
        if !dev_rt.contains(&norm_rt) && !dev_rt.contains(&rt.to_ascii_lowercase()) {
            return false;
        }
    }
    if let Some(min_str) = min_os.map(str::trim).filter(|s| !s.is_empty()) {
        let Some(min_v) = parse_os_version_tuple(min_str) else {
            return false;
        };
        let Some(dev_v) = parse_os_version_tuple(&dev.runtime) else {
            return false;
        };
        if dev_v < min_v {
            return false;
        }
    }
    true
}

/// Return `true` when an existing warm caller-owned simulator lease is compatible with the
/// requested slim mode and optional app-aware [`AppSlimPlan`].
pub(crate) fn warm_lease_is_slim_compatible(
    existing: &SimLease,
    requested_slim: bool,
    requested_plan: Option<&AppSlimPlan>,
) -> bool {
    // `--stock` requires all daemons running; a slim simulator is never compatible.
    if !requested_slim {
        return !existing.slim;
    }
    // A stock simulator has every daemon running, so it satisfies non-explicit slim runs.
    if !existing.slim {
        return !requested_plan.is_some_and(|p| p.requested);
    }
    let Some(req_plan) = requested_plan else {
        return true;
    };
    let Some(existing_plan) = existing.slim_plan.as_ref() else {
        // Without a recorded slim plan on the warm lease, refuse reuse when this run requires
        // specific kept categories or an explicit user slim plan.
        return !req_plan.requested && req_plan.kept_categories.is_empty();
    };
    // Every category this run must keep cannot have been disabled on the warm simulator,
    // and must have been kept when that simulator booted.
    for req_cat in &req_plan.kept_categories {
        if existing_plan
            .disabled_categories
            .iter()
            .any(|d| d == &req_cat.id)
        {
            return false;
        }
        if !existing_plan
            .kept_categories
            .iter()
            .any(|k| k.id == req_cat.id)
        {
            return false;
        }
    }
    if req_plan.requested && existing_plan.disabled_categories != req_plan.disabled_categories {
        return false;
    }
    true
}

/// Find a booted iOS Simulator already leased by this process or an ancestor (for example, kept
/// warm by an earlier `xcloom test --keep-sim` or `xcloom sim lease` in the same agent session).
/// Never adopts or touches a simulator leased by an unrelated process or booted outside XCLoom.
#[allow(dead_code)]
pub(crate) fn find_warm_caller_owned_sim_with<FList, FReadLease>(
    device_type: Option<&str>,
    runtime_filter: Option<&str>,
    now_secs: u64,
    caller: &Caller,
    list_devices: FList,
    read_lease: FReadLease,
) -> Result<Option<TestSimSession>>
where
    FList: FnOnce() -> Result<Vec<SimulatorDevice>>,
    FReadLease: FnMut(&str) -> Result<Option<SimLease>>,
{
    find_warm_caller_owned_sim_with_slim(
        device_type,
        runtime_filter,
        true,
        None,
        now_secs,
        caller,
        list_devices,
        read_lease,
    )
}

/// Like [`find_warm_caller_owned_sim_with`], additionally verifying that the warm simulator's
/// slim mode and [`SlimPlanSummary`] satisfy the requested `slim` / `slim_plan`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn find_warm_caller_owned_sim_with_slim<FList, FReadLease>(
    device_type: Option<&str>,
    runtime_filter: Option<&str>,
    requested_slim: bool,
    requested_plan: Option<&AppSlimPlan>,
    now_secs: u64,
    caller: &Caller,
    list_devices: FList,
    read_lease: FReadLease,
) -> Result<Option<TestSimSession>>
where
    FList: FnOnce() -> Result<Vec<SimulatorDevice>>,
    FReadLease: FnMut(&str) -> Result<Option<SimLease>>,
{
    find_warm_caller_owned_sim_with_filters(
        device_type,
        runtime_filter,
        None,
        requested_slim,
        requested_plan,
        now_secs,
        caller,
        list_devices,
        read_lease,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn find_warm_caller_owned_sim_with_filters<FList, FReadLease>(
    device_type: Option<&str>,
    runtime_filter: Option<&str>,
    min_os: Option<&str>,
    requested_slim: bool,
    requested_plan: Option<&AppSlimPlan>,
    now_secs: u64,
    caller: &Caller,
    list_devices: FList,
    mut read_lease: FReadLease,
) -> Result<Option<TestSimSession>>
where
    FList: FnOnce() -> Result<Vec<SimulatorDevice>>,
    FReadLease: FnMut(&str) -> Result<Option<SimLease>>,
{
    let devs =
        list_devices().context("listing available iOS Simulators via `xcrun simctl list`")?;
    for dev in devs.iter().filter(|d| {
        d.is_available
            && d.platform_family == SimPlatformFamily::Ios
            && d.state.eq_ignore_ascii_case("Booted")
            && device_matches_warm_filter(d, device_type, runtime_filter, min_os)
    }) {
        if let Some(existing) = read_lease(&dev.udid)?
            && may_use(Some(&existing), caller, now_secs).is_owner()
            && warm_lease_is_slim_compatible(&existing, requested_slim, requested_plan)
        {
            let actual_slim = existing.slim
                && existing
                    .slim_plan
                    .as_ref()
                    .is_none_or(|p| p.disabled_daemon_count > 0);
            return Ok(Some(TestSimSession {
                boot_backend: "already-booted".to_string(),
                booted_by_us: false,
                slim_plan: existing.slim_plan.clone(),
                slim: actual_slim,
                device_name: (!dev.name.trim().is_empty()).then(|| dev.name.clone()),
                runtime: (!dev.runtime.trim().is_empty()).then(|| dev.runtime.clone()),
                udid: dev.udid.clone(),
                ownership: Ownership::CallerOwnedLease(caller.pinned_to(&existing)),
            }));
        }
    }
    Ok(None)
}

/// Resolve effective slim mode honoring `XCLOOM_SIM_NO_SLIM=1` before warm-lease matching and
/// pool leasing so a stock environment override never reuses a warm slim simulator or records
/// a slim lease (even if an unrelated boot-hook env var is malformed).
fn resolve_effective_test_slim(requested_slim: bool) -> bool {
    requested_slim && !xcloom_sim::boot::sim_no_slim_env_enabled()
}

/// Acquire a simulator for `xcloom test` (both Direct Engine and `xcodebuild`) with warm
/// caller-owned simulator reuse, pool lease safety, and optional `--device-type`/`--runtime`/`--min-os`
/// filters. When `skip_warm_caller_lease` is `true` (used by `--rerun-failed-stock` pass 2),
/// bypasses pre-existing warm caller leases so the rerun never borrows or shuts down a simulator
/// the caller already held.
#[allow(clippy::too_many_arguments)]
pub(crate) fn lease_sim_for_direct_test(
    explicit_udid: &str,
    device_type: Option<&str>,
    runtime_filter: Option<&str>,
    min_os: Option<&str>,
    slim: bool,
    slim_plan: Option<AppSlimPlan>,
    lease_token: Option<&str>,
    skip_warm_caller_lease: bool,
) -> Result<TestSimSession> {
    lease_sim_for_xcodebuild_test(
        explicit_udid,
        device_type,
        runtime_filter,
        min_os,
        slim,
        slim_plan,
        lease_token,
        skip_warm_caller_lease,
    )
}

/// `xcodebuild` and Direct Engine test simulator acquisition: reuse an active caller-owned lease
/// (including a warm simulator kept alive via `--keep-sim`), fail closed on another owner's active
/// lease, or lease through the pool when unleased or when `--udid` is omitted.
#[allow(clippy::too_many_arguments)]
pub(crate) fn lease_sim_for_xcodebuild_test(
    explicit_udid: &str,
    device_type: Option<&str>,
    runtime_filter: Option<&str>,
    min_os: Option<&str>,
    slim: bool,
    slim_plan: Option<AppSlimPlan>,
    lease_token: Option<&str>,
    skip_warm_caller_lease: bool,
) -> Result<TestSimSession> {
    let effective_slim = resolve_effective_test_slim(slim);
    let caller = Caller::resolve(lease_token)?;
    lease_sim_for_test_with(
        TestSimLeaseParams {
            explicit_udid,
            device_type,
            runtime_filter,
            min_os,
            effective_slim,
            slim_plan,
            skip_warm_caller_lease,
        },
        now_epoch_secs(),
        &caller,
        || list_simulators(false),
        read_lease_with_observed_slim_plan,
        lease_simulator_request,
    )
}

pub(crate) struct TestSimLeaseParams<'a> {
    pub(crate) explicit_udid: &'a str,
    pub(crate) device_type: Option<&'a str>,
    pub(crate) runtime_filter: Option<&'a str>,
    pub(crate) min_os: Option<&'a str>,
    pub(crate) effective_slim: bool,
    pub(crate) slim_plan: Option<AppSlimPlan>,
    pub(crate) skip_warm_caller_lease: bool,
}

pub(crate) fn lease_sim_for_test_with<FList, FReadLease, FLease>(
    params: TestSimLeaseParams<'_>,
    now_secs: u64,
    caller: &Caller,
    mut list_devices: FList,
    mut read_lease: FReadLease,
    pool_lease: FLease,
) -> Result<TestSimSession>
where
    FList: FnMut() -> Result<Vec<SimulatorDevice>>,
    FReadLease: FnMut(&str) -> Result<Option<SimLease>>,
    FLease: FnOnce(&LeaseRequest) -> Result<SimLease>,
{
    let TestSimLeaseParams {
        explicit_udid,
        device_type,
        runtime_filter,
        min_os,
        effective_slim,
        slim_plan,
        skip_warm_caller_lease,
    } = params;
    let slim_plan = if effective_slim { slim_plan } else { None };
    if !skip_warm_caller_lease
        && explicit_udid.trim().is_empty()
        && let Ok(Some(warm)) = find_warm_caller_owned_sim_with_filters(
            device_type,
            runtime_filter,
            min_os,
            effective_slim,
            slim_plan.as_ref(),
            now_secs,
            caller,
            &mut list_devices,
            &mut read_lease,
        )
    {
        return Ok(warm);
    }
    let has_filters = device_type.map(str::trim).is_some_and(|s| !s.is_empty())
        || runtime_filter.map(str::trim).is_some_and(|s| !s.is_empty())
        || min_os.map(str::trim).is_some_and(|s| !s.is_empty());
    if explicit_udid.trim().is_empty() && has_filters {
        let query = device_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("iPhone");
        let mut req = build_sim_lease_request(query, effective_slim, slim_plan, 600);
        req.adopt_booted = false;
        req.runtime_filter = runtime_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        req.min_os = min_os
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let lease = pool_lease(&req)
            .with_context(|| format!("leasing an iOS Simulator for `xcloom test` ({query})"))?;
        return Ok(session_from_pool_lease(lease, effective_slim));
    }
    acquire_sim_for_xcodebuild_test_with(
        explicit_udid,
        effective_slim,
        slim_plan,
        now_secs,
        caller,
        list_devices,
        read_lease,
        pool_lease,
    )
}

/// The lease on `udid`, with the slim plan actually in effect on the device when its boot backend
/// (`sim-boot`, a boot hook) recorded none, so slim compatibility is judged on what is running.
pub(crate) fn read_lease_with_observed_slim_plan(udid: &str) -> Result<Option<SimLease>> {
    Ok(read_lease_for_udid(udid)?.map(|mut lease| {
        let observed = xcloom_sim::boot::sim_disabled_slim_categories(&lease.udid);
        lease.slim_plan = xcloom_sim::lease::effective_slim_plan(&lease, &observed);
        lease
    }))
}

impl super::StructuredTestReport {
    /// The `--json` and MCP document: the report, plus the shared `error {code, message,
    /// exit_code}` object when the run failed (exit code 1). Results that do not cover every
    /// expected test fail with `test_report_incomplete`, also when no test failed.
    pub(crate) fn to_json_document(&self) -> anyhow::Result<serde_json::Value> {
        let mut doc = serde_json::to_value(self)?;
        if let Some(ref reason) = self.completeness.report_incomplete {
            doc["error"] = crate::output::json_error_object(
                super::test_reporting::TEST_REPORT_INCOMPLETE,
                reason,
                crate::output::EXIT_FAILURE,
            );
        } else if !self.ok {
            let message = if self.failed > 0 {
                format!("{} of {} test(s) failed", self.failed, self.executed)
            } else {
                self.diagnostics
                    .iter()
                    .find(|d| d.severity == "error")
                    .map(|d| d.message.clone())
                    .unwrap_or_else(|| "test run failed".to_string())
            };
            doc["error"] = crate::output::json_error_object(
                "test_failed",
                &message,
                crate::output::EXIT_FAILURE,
            );
        }
        Ok(doc)
    }

    /// Attach what happened to the simulator. A failed shutdown is a warning, or an error that
    /// fails the run with `strict` (`--shutdown-after`).
    pub(crate) fn record_simulator(&mut self, sim: TestSimulatorReport, strict: bool) {
        if let Some(ref err) = sim.shutdown_error {
            self.diagnostics
                .push(xcloom_core::diagnostics::CompilerDiagnostic {
                    severity: if strict { "error" } else { "warning" }.to_string(),
                    file: None,
                    line: None,
                    column: None,
                    message: format!("simulator {} was not shut down: {err}", sim.udid),
                    snippet: None,
                });
        }
        if !self.simulator_ok_with(Some(&sim), strict) {
            self.ok = false;
        }
        self.simulator = Some(sim);
    }

    /// `false` only when `--shutdown-after` was requested and the shutdown failed.
    pub(crate) fn simulator_ok(&self, strict: bool) -> bool {
        self.simulator_ok_with(self.simulator.as_ref(), strict)
    }

    fn simulator_ok_with(&self, sim: Option<&TestSimulatorReport>, strict: bool) -> bool {
        !(strict && sim.is_some_and(|s| s.shutdown_error.is_some()))
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use std::cell::Cell;
    use xcloom_sim::{KeptCategory, SlimPlanSummary};

    #[test]
    fn run_lease_request_carries_the_app_plan_unless_stock() {
        let plan = xcloom_sim::AppSlimPlan {
            mode: "app_bundle".into(),
            kept_categories: vec![KeptCategory {
                id: "widgets".into(),
                reasons: vec!["Demo.app: links WidgetKit.framework".into()],
            }],
            disabled_categories: vec!["icloud".into()],
            ..Default::default()
        };
        let req = build_run_lease_request(
            "sim",
            Some("27.1"),
            None,
            true,
            Some(plan.clone()),
            900,
            None,
        );
        assert_eq!(req.device_query, "iPhone");
        assert_eq!(req.runtime_filter.as_deref(), Some("27.1"));
        assert_eq!(req.slim_plan.as_ref(), Some(&plan));
        assert!(req.slim);
        // `--stock` drops the plan; the old entry point still leases with the default profile.
        let stock = build_run_lease_request("sim", None, None, false, Some(plan), 900, None);
        assert!(!stock.slim && stock.slim_plan.is_none());
        let default = build_run_lease_request("iPhone 17", None, None, true, None, 900, None);
        assert!(default.slim && default.slim_plan.is_none());
        assert_eq!(default.device_query, "iPhone 17");
    }

    #[test]
    fn a_slim_mismatch_names_the_command_that_fixes_it() {
        let mut lease = sample_lease("SIM-HELD-1", 0, true, None);
        lease.token = xcloom_sim::lease::LeaseToken::parse("tok123").unwrap();
        // Stock wanted: release with the token, lease the same device stock with the same token.
        let cmd = release_command(&lease, false, &[]);
        assert_eq!(
            cmd,
            "xcloom sim lease --release SIM-HELD-1 --lease-token tok123 && xcloom sim lease --device-type SIM-HELD-1 --stock --ttl-only --ttl-secs 1000 --lease-token tok123"
        );
        // Slim, but keeping what the app needs; an owner-process lease has no --ttl-only.
        let mut owned = lease.clone();
        owned.owner_pid = 4242;
        assert_eq!(
            release_command(&owned, true, &["maps_bg", "widgets"]),
            "xcloom sim lease --release SIM-HELD-1 --lease-token tok123 && xcloom sim lease --device-type SIM-HELD-1 --keep-category maps_bg,widgets --lease-token tok123"
        );
        // Every flag in it parses.
        for part in cmd.split(" && ") {
            let argv: Vec<&str> = part.split_whitespace().collect();
            <crate::Cli as clap::Parser>::try_parse_from(argv).unwrap();
        }
    }

    fn sample_lease(
        udid: &str,
        owner_pid: u32,
        slim: bool,
        slim_plan: Option<SlimPlanSummary>,
    ) -> SimLease {
        SimLease {
            udid: udid.to_string(),
            device_name: "iPhone 17 Pro".to_string(),
            runtime: "com.apple.CoreSimulator.SimRuntime.iOS-26-0".to_string(),
            platform_family: SimPlatformFamily::Ios,
            owner_pid,
            owner_start_time: None,
            acquired_at_epoch_secs: 1000,
            heartbeat_at_epoch_secs: 1000,
            expires_at_epoch_secs: 2000,
            ttl_secs: 1000,
            reaper_pid: None,
            booted_by_xcloom: true,
            adopted: false,
            slim,
            slim_plan,
            ..SimLease::default()
        }
    }

    fn sample_booted_device(udid: &str) -> SimulatorDevice {
        SimulatorDevice {
            udid: udid.to_string(),
            name: "iPhone 17 Pro".to_string(),
            state: "Booted".to_string(),
            is_available: true,
            runtime: "com.apple.CoreSimulator.SimRuntime.iOS-26-0".to_string(),
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro".to_string(),
        }
    }

    #[test]
    fn finish_with_keep_shuts_down_booted_sim_when_lease_transfer_fails() {
        let lease = sample_lease("SIM-BOOTED-1", std::process::id(), true, None);
        let id = Caller::Token(xcloom_sim::LeaseToken::generate());
        let sess = TestSimSession {
            udid: lease.udid.clone(),
            device_name: Some(lease.device_name.clone()),
            runtime: Some(lease.runtime.clone()),
            booted_by_us: true,
            boot_backend: "sim-boot".to_string(),
            slim_plan: None,
            slim: true,
            ownership: Ownership::Lease(id),
        };
        let released_with_shutdown = Cell::new(None);
        let err = sess
            .finish_with_keep_with(
                false,
                true,
                || Some(4242),
                |_, _, _, _| bail!("mock lease transfer failure"),
                |_, shutdown, _| {
                    released_with_shutdown.set(Some(shutdown));
                    Ok(ReleaseOutcome {
                        udid: "SIM-BOOTED-1".into(),
                        released: true,
                        shut_down: shutdown,
                        kept_running_reason: None,
                        ..Default::default()
                    })
                },
                |_, _, _| unreachable!(),
                |_| Ok(()),
                |_| Ok(()),
            )
            .unwrap_err();
        assert_eq!(
            released_with_shutdown.get(),
            Some(true),
            "booted simulator must be shut down before returning transfer error"
        );
        assert!(format!("{err:#}").contains("mock lease transfer failure"));
        assert!(format!("{err:#}").contains("shut down simulator"));

        // Non-booted simulator (already booted before our run) must NOT be shut down on failure.
        let non_booted = TestSimSession {
            udid: "SIM-EXISTING-2".into(),
            device_name: Some("iPhone 17 Pro".into()),
            runtime: Some("iOS.27.3".into()),
            booted_by_us: false,
            boot_backend: "already-booted".to_string(),
            slim_plan: None,
            slim: false,
            ownership: Ownership::Lease(Caller::Pid(lease.owner_pid)),
        };
        let released_existing = Cell::new(None);
        let err2 = non_booted
            .finish_with_keep_with(
                false,
                true,
                || None,
                |_, _, _, _| unreachable!(),
                |_, shutdown, _| {
                    released_existing.set(Some(shutdown));
                    Ok(ReleaseOutcome {
                        udid: "SIM-EXISTING-2".into(),
                        released: true,
                        shut_down: false,
                        kept_running_reason: None,
                        ..Default::default()
                    })
                },
                |_, _, _| unreachable!(),
                |_| panic!("must not shut down simulator not booted by us"),
                |_| Ok(()),
            )
            .unwrap_err();
        assert_eq!(released_existing.get(), Some(false));
        assert!(format!("{err2:#}").contains("no long-lived parent process"));
    }

    #[test]
    fn warm_caller_owned_sim_checks_slim_and_slim_plan_compatibility() {
        let dev = sample_booted_device("SIM-WARM-1");
        let warm_slim_plan = SlimPlanSummary {
            mode: "app_bundle".into(),
            target_path: None,
            kept_categories: vec![KeptCategory {
                id: "storekit".into(),
                reasons: vec!["StoreKit".into()],
            }],
            disabled_categories: vec!["push".into(), "mapkit".into()],
            disabled_daemon_count: 10,
            analysis_ms: 5,
        };
        let live_pid = std::process::id();
        let slim_lease = sample_lease("SIM-WARM-1", live_pid, true, Some(warm_slim_plan));

        // 1. `--stock` (requested_slim = false) must NOT adopt a warm slim simulator.
        let for_stock = find_warm_caller_owned_sim_with_slim(
            None,
            None,
            false,
            None,
            1100,
            &Caller::Pid(live_pid),
            || Ok(vec![dev.clone()]),
            |_| Ok(Some(slim_lease.clone())),
        )
        .unwrap();
        assert!(for_stock.is_none(), "--stock must reject a warm slim sim");

        // 2. App needing `push` (disabled on warm slim sim) must NOT reuse it.
        let push_plan = AppSlimPlan {
            mode: "app_bundle".into(),
            kept_categories: vec![KeptCategory {
                id: "push".into(),
                reasons: vec!["aps-environment".into()],
            }],
            disabled_categories: vec!["mapkit".into()],
            ..Default::default()
        };
        let mismatched = find_warm_caller_owned_sim_with_slim(
            None,
            None,
            true,
            Some(&push_plan),
            1100,
            &Caller::Pid(live_pid),
            || Ok(vec![dev.clone()]),
            |_| Ok(Some(slim_lease.clone())),
        )
        .unwrap();
        assert!(
            mismatched.is_none(),
            "warm sim that disabled a required category must be rejected"
        );

        // 3. App needing only `storekit` (kept by warm slim sim) reuses it cleanly.
        let compat_plan = AppSlimPlan {
            mode: "app_bundle".into(),
            kept_categories: vec![KeptCategory {
                id: "storekit".into(),
                reasons: vec!["StoreKit".into()],
            }],
            disabled_categories: vec!["push".into(), "mapkit".into()],
            ..Default::default()
        };
        let mut matched = find_warm_caller_owned_sim_with_slim(
            None,
            None,
            true,
            Some(&compat_plan),
            1100,
            &Caller::Pid(live_pid),
            || Ok(vec![dev]),
            |_| Ok(Some(slim_lease.clone())),
        )
        .unwrap()
        .expect("compatible warm slim sim should be reused");
        assert_eq!(matched.udid, "SIM-WARM-1");
        matched.disarm();
    }

    #[test]
    fn skip_warm_caller_lease_isolates_stock_rerun_from_preexisting_warm_stock_sim() {
        let live_pid = std::process::id();
        let warm_stock_dev = sample_booted_device("SIM-CALLER-WARM-STOCK");
        let warm_stock_lease = sample_lease("SIM-CALLER-WARM-STOCK", live_pid, false, None);
        let fresh_stock_lease = sample_lease("SIM-FRESH-STOCK-PASS2", live_pid, false, None);

        // 1. Default (`skip_warm_caller_lease = false`) reuses caller's warm stock simulator.
        let mut reused = lease_sim_for_test_with(
            TestSimLeaseParams {
                explicit_udid: "",
                device_type: Some("iPhone 17 Pro"),
                runtime_filter: Some("iOS.26.0"),
                min_os: None,
                effective_slim: false,
                slim_plan: None,
                skip_warm_caller_lease: false,
            },
            1100,
            &Caller::Pid(live_pid),
            || Ok(vec![warm_stock_dev.clone()]),
            |_| Ok(Some(warm_stock_lease.clone())),
            |_| panic!("should have reused warm stock lease when skip_warm_caller_lease=false"),
        )
        .unwrap();
        assert_eq!(reused.udid, "SIM-CALLER-WARM-STOCK");
        assert!(reused.is_caller_owned());
        reused.disarm();

        // 2. Pass-2 stock rerun (`skip_warm_caller_lease = true`) bypasses caller's warm stock
        //    simulator and leases a fresh Shutdown simulator from the pool, clearing slim_plan.
        let mut captured_req: Option<LeaseRequest> = None;
        let fresh = lease_sim_for_test_with(
            TestSimLeaseParams {
                explicit_udid: "",
                device_type: Some("iPhone 17 Pro"),
                runtime_filter: Some("iOS.26.0"),
                min_os: None,
                effective_slim: false,
                slim_plan: Some(AppSlimPlan::default()),
                skip_warm_caller_lease: true,
            },
            1100,
            &Caller::Pid(live_pid),
            || Ok(vec![warm_stock_dev.clone()]),
            |_| Ok(Some(warm_stock_lease.clone())),
            |req| {
                captured_req = Some(req.clone());
                Ok(fresh_stock_lease.clone())
            },
        )
        .unwrap();
        let req = captured_req.expect("pool_lease must be called when skipping warm caller lease");
        assert!(!req.slim);
        assert!(req.slim_plan.is_none());
        assert!(!req.adopt_booted);
        assert_eq!(req.device_query, "iPhone 17 Pro");
        assert_eq!(req.runtime_filter.as_deref(), Some("iOS.26.0"));
        assert_eq!(fresh.udid, "SIM-FRESH-STOCK-PASS2");
        assert!(!fresh.is_caller_owned());

        // Shutting down pass 2 (`strict = true`) releases only the fresh temporary lease and never
        // touches `SIM-CALLER-WARM-STOCK`.
        let released_udid = std::cell::RefCell::new(String::new());
        let rep = fresh
            .finish_with_keep_with(
                true,
                false,
                || None,
                |_, _, _, _| unreachable!(),
                |u, shutdown, _| {
                    *released_udid.borrow_mut() = u.to_string();
                    assert!(shutdown);
                    Ok(ReleaseOutcome {
                        udid: u.to_string(),
                        released: true,
                        shut_down: true,
                        kept_running_reason: None,
                        ..Default::default()
                    })
                },
                |_, _, _| panic!("must never release caller-owned warm simulator"),
                |_| Ok(()),
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(released_udid.borrow().as_str(), "SIM-FRESH-STOCK-PASS2");
        assert_eq!(rep.device_name.as_deref(), Some("iPhone 17 Pro"));
        assert_eq!(
            rep.runtime.as_deref(),
            Some("com.apple.CoreSimulator.SimRuntime.iOS-26-0")
        );
        assert!(!rep.slim);
    }

    #[test]
    fn from_boot_counts_preboot_slim_when_slim_plan_is_none() {
        let dev = sample_booted_device("SIM-PREBOOT-1");
        let rep = BootReport {
            udid: dev.udid.clone(),
            already_booted: false,
            boot_backend: "xcrun_simctl_boot".into(),
            preboot_slim_applied: true,
            slim_plan: None,
            slim: None,
            ..Default::default()
        };
        let mut sess = TestSimSession::from_boot(&dev, &rep);
        assert!(
            sess.slim,
            "preboot_slim_applied=true with slim_plan=None must mark session as slim"
        );
        assert_eq!(sess.device_name.as_deref(), Some("iPhone 17 Pro"));
        assert_eq!(
            sess.runtime.as_deref(),
            Some("com.apple.CoreSimulator.SimRuntime.iOS-26-0")
        );
        sess.disarm();
    }

    #[test]
    fn resolve_effective_test_slim_honors_no_slim_even_with_malformed_boot_cmd() {
        let mut env = xcloom_test_support::EnvGuard::new();
        env.set("XCLOOM_SIM_NO_SLIM", "1");
        env.set(
            "XCLOOM_SIM_BOOT_CMD",
            "[\"/nonexistent/missing-placeholder\"]",
        );
        assert!(
            !resolve_effective_test_slim(true),
            "XCLOOM_SIM_NO_SLIM=1 must force stock even when XCLOOM_SIM_BOOT_CMD is invalid"
        );
        env.remove("XCLOOM_SIM_NO_SLIM");
        assert!(resolve_effective_test_slim(true));
        assert!(!resolve_effective_test_slim(false));
    }
}
