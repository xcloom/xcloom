//! What `sim lease` hands to its caller: the lease plus the simulator state a caller would
//! otherwise inherit silently from whoever used the device before.

use super::{lease_simulator_request_with_reset, LeaseRequest, SimLease};
use crate::device_state::{DisabledEntry, ResetReport};
use anyhow::Result;
use serde::{Deserialize, Serialize};

/// Apple daemons disabled on the simulator by someone other than XCLoom.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseDrift {
    /// Disabled in a `disabled.plist` layer without an XCLoom record (for example by `simslim`
    /// through `sim-boot`), with the layer.
    pub foreign_disabled: Vec<DisabledEntry>,
}

/// A lease plus the state of the simulator it covers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseHandover {
    #[serde(flatten)]
    pub lease: SimLease,
    /// Slim categories whose daemons are disabled on this simulator, read from its
    /// `disabled.plist` (whoever slimmed it). `widgets` here means no Live Activities, widgets
    /// or Lock Screen posters; lease with `--for <app>` or `--keep-category widgets` to keep them.
    pub disabled_categories: Vec<String>,
    /// The reset to the clean-room baseline ([`crate::device_state::clean_baseline`]): which
    /// fields differed and were reset, and the state after it. The lease stays valid when a
    /// field could not be reset (`errors`).
    pub device_state: ResetReport,
    pub drift: LeaseDrift,
}

/// Lease a simulator (which resets it to the clean-room baseline) and report what it runs
/// without.
pub fn lease_simulator_for_handover(req: &LeaseRequest) -> Result<LeaseHandover> {
    let (lease, reset) = lease_simulator_request_with_reset(req)?;
    Ok(handover_with(
        lease,
        reset,
        crate::boot::sim_disabled_slim_categories,
        crate::boot::foreign_disabled_daemons,
    ))
}

/// The slim plan in effect on `lease`'s simulator: the plan XCLoom recorded, or, for a slim lease
/// booted by `sim-boot` or a boot hook (which record none), the categories `observed_disabled`
/// (read from the device's `disabled.plist`) turns off, with every other category kept.
pub fn effective_slim_plan(
    lease: &SimLease,
    observed_disabled: &[String],
) -> Option<crate::boot::SlimPlanSummary> {
    if !lease.slim || lease.slim_plan.is_some() {
        return lease.slim_plan.clone();
    }
    let kept_categories = crate::boot::SLIM_CATEGORIES
        .iter()
        .filter(|c| !observed_disabled.iter().any(|d| d == c.id))
        .map(|c| crate::boot::KeptCategory {
            id: c.id.to_string(),
            reasons: vec!["not disabled in this simulator's disabled.plist".to_string()],
        })
        .collect();
    Some(crate::boot::SlimPlanSummary {
        mode: "observed".to_string(),
        target_path: None,
        kept_categories,
        disabled_categories: observed_disabled.to_vec(),
        disabled_daemon_count: 0,
        analysis_ms: 0,
    })
}

pub(crate) fn handover_with<FCat, FForeign>(
    lease: SimLease,
    mut device_state: ResetReport,
    disabled_categories: FCat,
    foreign_disabled: FForeign,
) -> LeaseHandover
where
    FCat: FnOnce(&str) -> Vec<String>,
    FForeign: FnOnce(&str) -> Vec<DisabledEntry>,
{
    let foreign = foreign_disabled(&lease.udid);
    device_state
        .state
        .disabled_daemons
        .extend(foreign.iter().map(|e| e.label.clone()));
    LeaseHandover {
        disabled_categories: disabled_categories(&lease.udid),
        device_state,
        drift: LeaseDrift {
            foreign_disabled: foreign,
        },
        lease,
    }
}

#[cfg(test)]
#[path = "handover_tests.rs"]
mod tests;
