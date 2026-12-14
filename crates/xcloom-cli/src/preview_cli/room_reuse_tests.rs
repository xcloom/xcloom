use super::*;
use xcloom_core::edge_tunnel::patch_chain::BaselineUuid;
use xcloom_pack::live_preview::full_ota::PendingInstall;

#[test]
fn a_full_ota_build_is_recorded_once_installed() {
    const UUID_A: &str = "1A2B3C4D-0000-1111-2222-333344445555";
    const UUID_B: &str = "9F8E7D6C-0000-1111-2222-333344445555";
    let a = RoomBuild::new(
        BaselineUuid::parse(UUID_A).unwrap(),
        "com.example.app.dev",
        None,
    );
    let installed = |uuid: &str| FullOtaState::Installed {
        install_id: "install-1".into(),
        baseline_uuid: BaselineUuid::parse(uuid).unwrap(),
        bundle_build_id: None,
    };
    let published = FullOtaState::Published {
        epoch: 1,
        pending: PendingInstall {
            new_baseline_uuid: a.baseline_uuid.clone(),
            new_bundle_build_id: None,
            manifest_url: "https://relay.example/manifest.plist".into(),
        },
        since_ms: 0,
    };
    assert_eq!(installed_room_build(Some(&a), &installed(UUID_A)), Some(&a));
    assert_eq!(installed_room_build(Some(&a), &installed(UUID_B)), None);
    assert_eq!(installed_room_build(None, &installed(UUID_A)), None);
    assert_eq!(installed_room_build(Some(&a), &published), None);
    assert_eq!(installed_room_build(Some(&a), &FullOtaState::Idle), None);
}
