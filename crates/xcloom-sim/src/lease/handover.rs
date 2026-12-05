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
mod tests {
    use super::*;
    use crate::boot::SimPlatformFamily;

    fn lease() -> SimLease {
        SimLease {
            udid: "11111111-2222-3333-4444-555555555555".into(),
            device_name: "iPhone 18 Pro".into(),
            runtime: "iOS 27.3".into(),
            platform_family: SimPlatformFamily::Ios,
            owner_pid: 0,
            owner_start_time: None,
            acquired_at_epoch_secs: 1,
            heartbeat_at_epoch_secs: 1,
            expires_at_epoch_secs: 901,
            ttl_secs: 900,
            reaper_pid: None,
            booted_by_xcloom: true,
            adopted: false,
            slim: true,
            slim_plan: None,
            ..SimLease::default()
        }
    }

    #[test]
    fn handover_reports_the_reset_disabled_categories_and_drift() {
        use crate::device_state::{DeviceUiState, DisabledLayer};
        let h = handover_with(
            lease(),
            ResetReport {
                reset: vec!["appearance".into(), "content_size".into()],
                state: DeviceUiState {
                    appearance: Some("light".into()),
                    content_size: Some("large".into()),
                    ..DeviceUiState::default()
                },
                ..ResetReport::default()
            },
            |_| vec!["widgets".into()],
            |_| {
                vec![DisabledEntry {
                    label: "com.apple.chronod".into(),
                    layer: DisabledLayer::LaunchdTmp,
                }]
            },
        );
        let v = serde_json::to_value(&h).unwrap();
        // Existing lease fields stay at the top level of the JSON.
        assert_eq!(v["owner_pid"], 0);
        assert_eq!(v["ttl_secs"], 900);
        assert_eq!(v["disabled_categories"][0], "widgets");
        assert_eq!(v["device_state"]["reset"][1], "content_size");
        assert_eq!(v["device_state"]["state"]["content_size"], "large");
        assert_eq!(
            v["device_state"]["state"]["disabled_daemons"][0],
            "com.apple.chronod"
        );
        assert_eq!(
            v["drift"]["foreign_disabled"][0]["label"],
            "com.apple.chronod"
        );
        assert_eq!(v["drift"]["foreign_disabled"][0]["layer"], "launchd_tmp");
        assert!(v["device_state"].get("errors").is_none());
    }
}
