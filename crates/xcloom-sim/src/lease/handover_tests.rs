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
