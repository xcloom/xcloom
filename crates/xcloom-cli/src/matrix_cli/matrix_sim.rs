//! Simulators of a single-shard `xcloom matrix` sweep.
//!
//! The main simulator is, in order: a booted simulator the caller already holds (its lease token
//! from `--lease-token` / `XCLOOM_SIM_LEASE_TOKEN`, the token `xcloom run` kept in
//! `.xcloom/hot-session.json`, or a lease owned by this process or an ancestor) whose slim plan
//! keeps what the app needs; with `--keep-sim`, a pool lease handed to the parent process after the
//! sweep, as `xcloom test --keep-sim` does; else a simulator leased and booted for this run and
//! shut down after it. The compact SE-class simulator reuses a Shutdown SE simulator and creates a
//! temporary one only when none is free.

use super::{MatrixOptions, SimLeaseGuard, SimLeaseTarget};
use crate::devux::test_sim::{
    acquire_sim_for_xcodebuild_test_with, find_warm_caller_owned_sim_with_filters,
    lease_sim_for_direct_test, read_lease_with_observed_slim_plan, TestSimSession,
};
use anyhow::{Context, Result};
use std::path::Path;
use xcloom_sim::device_state::{DeviceField, ScopedDeviceState};
use xcloom_sim::lease::{may_use, Caller, Decision};
use xcloom_sim::{AppSlimPlan, CompactSimulatorInfo, SimLease, SlimPlanSummary};

/// Device state a sweep changes on the simulator outside the app: the `9:41` status bar of
/// screen captures. Put back on a simulator the sweep does not shut down.
const SWEEP_CHANGED_FIELDS: [DeviceField; 1] = [DeviceField::StatusBarOverridden];

/// Who may hold the warm simulator a sweep reuses, in the order they are tried: the explicit or
/// environment token (as `xcloom test` resolves it), else the token `xcloom run` kept in the hot
/// session, then this process and its ancestors.
pub(crate) fn warm_callers(
    explicit: Option<&str>,
    env: Option<&str>,
    hot_session_token: Option<&str>,
    pid: u32,
) -> Result<Vec<Caller>> {
    let first = Caller::resolve_with(explicit, env, pid)?;
    if first.token().is_some() {
        return Ok(vec![first]);
    }
    let mut out = Vec::new();
    if let Some(tok) = hot_session_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|t| xcloom_sim::lease::LeaseToken::parse(t).ok())
    {
        out.push(Caller::Token(tok));
    }
    out.push(first);
    Ok(out)
}

/// `--keep-sim` keeps the one simulator of a single-shard sweep; a sweep over several
/// simulators (`--parallel` above 1, `--devices`) refuses it instead of ignoring it.
pub(crate) fn validate_keep_sim(opts: &MatrixOptions) -> Result<()> {
    if !opts.keep_sim {
        return Ok(());
    }
    if opts.parallel > 1 {
        anyhow::bail!(
            "xcloom matrix --keep-sim keeps one simulator; it cannot be combined with --parallel {} (use --parallel 1)",
            opts.parallel
        );
    }
    if opts.devices.len() > 1 {
        anyhow::bail!(
            "xcloom matrix --keep-sim keeps one simulator; it cannot be combined with --devices ({} devices)",
            opts.devices.len()
        );
    }
    Ok(())
}

/// Where the main simulator of a single-shard sweep comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MainSimSource {
    /// Look for a warm simulator the caller holds first.
    WarmThenLease,
    /// `--udid` names the simulator: lease exactly that one (the guard path reuses a booted
    /// simulator only through its own checks).
    Explicit,
}

/// A warm simulator is looked for unless `--udid` names one.
pub(crate) fn main_sim_source(explicit_udid: Option<&str>) -> MainSimSource {
    if explicit_udid.map(str::trim).is_some_and(|s| !s.is_empty()) {
        MainSimSource::Explicit
    } else {
        MainSimSource::WarmThenLease
    }
}

/// A held session and the device state to put back on it. Fields drop in declaration order, so
/// `scope` (which restores the status bar when dropped) must stay above `session` (which shuts
/// down a simulator this run booted when dropped); `session_hold_restores_before_it_ends` pins it.
struct SessionHold<D, S> {
    scope: D,
    session: S,
}

enum Holder {
    /// The caller's warm simulator, or a pool lease kept warm with `--keep-sim`.
    Session(SessionHold<ScopedDeviceState, TestSimSession>),
    /// Leased and booted for this run; shut down on release.
    Guard(SimLeaseGuard),
}

/// Whether the simulator stays up after the sweep: only for `--keep-sim` and a capture that
/// completed (layout findings included). A failed or canceled capture shuts down what this run
/// booted; a simulator the caller held stays up either way (its lease decides).
pub(crate) fn keep_after_capture<T>(keep_sim: bool, capture: &Result<T>) -> bool {
    keep_sim && capture.is_ok()
}

/// The capture result with the release outcome: the release error alone when only it failed,
/// and both when both did (the capture error, with the release error as context).
pub(crate) fn capture_with_release<T>(
    capture: Result<T>,
    release: Result<Option<String>>,
) -> Result<(T, Option<String>)> {
    match (capture, release) {
        (Ok(cap), Ok(kept)) => Ok((cap, kept)),
        (Ok(_), Err(rel)) => Err(rel),
        (Err(cap), Ok(_)) => Err(cap),
        (Err(cap), Err(rel)) => Err(cap.context(format!(
            "xcloom matrix capture failed, and releasing the simulator afterwards also failed: {rel:#}"
        ))),
    }
}

/// Whether an explicit `--udid` names a simulator under someone's live lease (the caller's or
/// another holder's). Such a simulator goes through `xcloom test`'s check: reused when the
/// caller holds it and it is booted, refused otherwise. A free one is leased for this run.
pub(crate) fn explicit_udid_is_held(
    existing: Option<&SimLease>,
    caller: &Caller,
    now: u64,
) -> bool {
    !matches!(may_use(existing, caller, now), Decision::Free)
}

/// `reused_warm` of a session: it ran on a simulator that was already booted, or one the caller
/// held, so the report never says `already-booted` without `reused_warm`.
pub(crate) fn session_reused_warm(boot_backend: &str, caller_owned: bool) -> bool {
    caller_owned || boot_backend == "already-booted"
}

/// `--keep-sim` keeps the main simulator; a sweep whose cells all run on the compact SE
/// simulator (released after the sweep) has none to keep.
pub(crate) fn validate_keep_sim_cells(keep_sim: bool, main_cell_count: usize) -> Result<()> {
    if keep_sim && main_cell_count == 0 {
        anyhow::bail!(
            "xcloom matrix --keep-sim keeps the main simulator, but every requested state runs on the compact iPhone SE simulator, which is released after the sweep; add a non-compact state or drop --keep-sim"
        );
    }
    Ok(())
}

/// The main simulator of a single-shard sweep.
pub(crate) struct MainSim {
    holder: Holder,
    udid: String,
    device_name: String,
    boot_backend: String,
    created_temporary: bool,
    slim_plan: Option<SlimPlanSummary>,
    reused_warm: bool,
}

impl MainSim {
    /// Acquire the main simulator for `opts` (see the module docs).
    pub(crate) fn acquire(
        opts: &MatrixOptions,
        target: &SimLeaseTarget,
        plan: Option<&AppSlimPlan>,
        repo_real: &Path,
    ) -> Result<Self> {
        let slim = !opts.stock;
        let wanted_plan = plan.filter(|_| slim);
        if main_sim_source(opts.udid.as_deref()) == MainSimSource::WarmThenLease {
            let hot = crate::hot_reload_cli::load_hot_session_state(repo_real)
                .and_then(|s| s.sim_lease_token);
            let env = std::env::var(xcloom_sim::lease::ENV_SIM_LEASE_TOKEN).ok();
            let callers = warm_callers(
                opts.lease_token.as_deref(),
                env.as_deref(),
                hot.as_deref(),
                std::process::id(),
            )?;
            for caller in &callers {
                // A listing or lease-record error falls through to a fresh lease, as in
                // `xcloom test`.
                let warm = find_warm_caller_owned_sim_with_filters(
                    opts.device_type.as_deref(),
                    opts.runtime.as_deref(),
                    opts.min_os.as_deref(),
                    slim,
                    wanted_plan,
                    xcloom_sim::lease::now_epoch_secs(),
                    caller,
                    || xcloom_sim::boot::list_simulators(false),
                    read_lease_with_observed_slim_plan,
                );
                if let Ok(Some(session)) = warm {
                    return Ok(Self::from_session(session));
                }
            }
        }
        if let Some(udid) = opts
            .udid
            .as_deref()
            .map(str::trim)
            .filter(|u| xcloom_sim::validate_lease_udid(u).is_ok())
        {
            let caller = Caller::resolve(opts.lease_token.as_deref())?;
            let now = xcloom_sim::lease::now_epoch_secs();
            let existing = read_lease_with_observed_slim_plan(udid)?;
            if explicit_udid_is_held(existing.as_ref(), &caller, now) {
                let session = acquire_sim_for_xcodebuild_test_with(
                    udid,
                    slim,
                    wanted_plan.cloned(),
                    now,
                    &caller,
                    || xcloom_sim::boot::list_simulators(false),
                    read_lease_with_observed_slim_plan,
                    xcloom_sim::lease_simulator_request,
                )
                .context("using the simulator --udid names for xcloom matrix")?;
                return Ok(Self::from_session(session));
            }
        }
        if opts.keep_sim {
            let session = lease_sim_for_direct_test(
                opts.udid.as_deref().unwrap_or(""),
                opts.device_type.as_deref(),
                opts.runtime.as_deref(),
                opts.min_os.as_deref(),
                slim,
                wanted_plan.cloned(),
                opts.lease_token.as_deref(),
                false,
            )
            .context("leasing an iOS Simulator to keep warm for xcloom matrix --keep-sim")?;
            return Ok(Self::from_session(session));
        }
        let guard = SimLeaseGuard::acquire_for_target(target, plan.cloned())
            .context("acquiring iOS Simulator for xcloom matrix")?;
        Ok(Self {
            udid: guard.udid().to_string(),
            device_name: guard.device_name().to_string(),
            boot_backend: guard.boot_backend().to_string(),
            created_temporary: guard.created_temporary(),
            slim_plan: guard.slim_plan().cloned(),
            reused_warm: false,
            holder: Holder::Guard(guard),
        })
    }

    fn from_session(session: TestSimSession) -> Self {
        let mut scope = ScopedDeviceState::begin(&session.udid, false);
        // The sweep sets the status bar itself; remember it now so it goes back afterwards.
        scope.remember(&SWEEP_CHANGED_FIELDS);
        scope.note_changed(&SWEEP_CHANGED_FIELDS);
        let device_name = xcloom_sim::boot::list_simulators(false)
            .ok()
            .and_then(|devs| {
                devs.into_iter()
                    .find(|d| d.udid == session.udid)
                    .map(|d| d.name)
            })
            .unwrap_or_default();
        Self {
            udid: session.udid.clone(),
            device_name,
            boot_backend: session.boot_backend().to_string(),
            created_temporary: false,
            slim_plan: session.applied_slim_plan(),
            reused_warm: session_reused_warm(session.boot_backend(), session.is_caller_owned()),
            holder: Holder::Session(SessionHold { scope, session }),
        }
    }

    pub(crate) fn udid(&self) -> &str {
        &self.udid
    }

    pub(crate) fn device_name(&self) -> &str {
        &self.device_name
    }

    pub(crate) fn boot_backend(&self) -> &str {
        &self.boot_backend
    }

    pub(crate) fn created_temporary(&self) -> bool {
        self.created_temporary
    }

    /// The slim plan in effect on the simulator: what XCLoom applied, or what it observed after a
    /// boot by a host queue; `None` for a stock simulator.
    pub(crate) fn slim_plan(&self) -> Option<&SlimPlanSummary> {
        self.slim_plan.as_ref()
    }

    /// `true` when the sweep ran on a simulator the caller already held.
    pub(crate) fn reused_warm(&self) -> bool {
        self.reused_warm
    }

    /// End the sweep's hold: put back the device state on a simulator that stays up, keep a
    /// `--keep-sim` lease warm for the parent process, or shut down what this run booted.
    /// Returns why the simulator was left running, when it was.
    pub(crate) fn release(self, keep_sim: bool) -> Result<Option<String>> {
        match self.holder {
            Holder::Guard(guard) => guard
                .release()
                .context("shutting down leased simulator after xcloom matrix")
                .map(|()| None),
            Holder::Session(SessionHold { mut scope, session }) => {
                let restore = scope.restore_now();
                let rep = session.finish_with_keep(false, keep_sim)?;
                restore?;
                if let Some(err) = rep.shutdown_error {
                    anyhow::bail!(
                        "releasing simulator {} after xcloom matrix: {err}",
                        rep.udid
                    );
                }
                Ok(rep.kept_running_reason)
            }
        }
    }
}

/// The compact SE-class simulator: `--compact-udid`, else a Shutdown SE simulator on this Mac,
/// else a temporary one (deleted on release).
pub(crate) fn acquire_compact_sim(
    opts: &MatrixOptions,
    plan: Option<&AppSlimPlan>,
) -> Result<(SimLeaseGuard, CompactSimulatorInfo)> {
    let target = compact_sim_target(opts);
    let guard =
        SimLeaseGuard::acquire_for_target(&target, plan.cloned()).with_context(|| match target
            .udid
            .as_deref()
        {
            Some(u) => format!("acquiring compact simulator {u} for xcloom matrix"),
            None => "acquiring an iPhone SE simulator for the compact matrix cell".to_string(),
        })?;
    let mut info = xcloom_sim::CompactSimulator::existing(guard.udid())
        .info()
        .clone();
    info.created = guard.created_temporary();
    Ok((guard, info))
}

/// The lease target of the compact simulator (pure): the `--compact-udid` simulator, else any
/// `iphone-se` model within the sweep's runtime filters.
pub(crate) fn compact_sim_target(opts: &MatrixOptions) -> SimLeaseTarget {
    match opts.compact_udid.as_deref().map(str::trim) {
        Some(u) if !u.is_empty() => SimLeaseTarget {
            udid: Some(u.to_string()),
            device_type: None,
            runtime: None,
            min_os: None,
            stock: opts.stock,
        },
        _ => SimLeaseTarget {
            udid: None,
            device_type: Some("iphone-se".to_string()),
            runtime: opts.runtime.clone(),
            min_os: opts.min_os.clone(),
            stock: opts.stock,
        },
    }
}

#[cfg(test)]
#[path = "matrix_sim_tests.rs"]
mod tests;
