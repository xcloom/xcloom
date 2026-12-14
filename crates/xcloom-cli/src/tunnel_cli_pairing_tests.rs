use super::*;
use xcloom_core::edge_tunnel::TunnelKeyPair;
use xcloom_sim::tunnel_room::{
    generate_recoverable_host_keypair, save_host_created_tunnel_room_at, NewTunnelRoom,
};

fn saved_room(dir: &std::path::Path) -> (TunnelStatePaths, String) {
    let paths = TunnelStatePaths::under(dir);
    let (scalar, _) = generate_recoverable_host_keypair();
    let room_id = "rm_prompt01".to_string();
    let pair_secret = "0f".repeat(32);
    save_host_created_tunnel_room_at(
        &paths.rooms_dir,
        &NewTunnelRoom {
            relay_url: "https://relay.example.com",
            host_relay_url: None,
            room_id: &room_id,
            room_token: "rtk_prompt01",
            host_scalar: &scalar,
            pair_secret: &pair_secret,
            local_hub: false,
            create_room_token: None,
        },
    )
    .unwrap();
    (paths, room_id)
}

#[tokio::test]
async fn prompter_approves_on_y_through_the_room_approval_and_never_blocks() {
    let td = tempfile::tempdir().unwrap();
    let (paths, room_id) = saved_room(td.path());
    let device_pub = TunnelKeyPair::generate().public_key_x963_b64();
    let device_fp = tunnel_key_fingerprint(&device_pub).unwrap();

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let mut prompter = DeviceApprovalPrompter::with_answers(rx);

    let err = prompter
        .check(&paths, &room_id, &device_pub, None)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("XCLOOM-TUNNEL-DEVICE-UNCONFIRMED")
            && format!("{err:#}").contains("xcloom tunnel approve"),
        "{err:#}"
    );
    assert!(prompter.state.awaiting_answer());

    tx.send("y".into()).unwrap();
    assert!(prompter.wait_for_answer().await);
    let fp = prompter
        .check(&paths, &room_id, &device_pub, None)
        .await
        .expect("`y` approves the announced device");
    assert_eq!(fp, device_fp);

    let (_tx2, rx2) = tokio::sync::mpsc::unbounded_channel();
    let mut fresh = DeviceApprovalPrompter::with_answers(rx2);
    assert_eq!(
        fresh
            .check(&paths, &room_id, &device_pub, None)
            .await
            .unwrap(),
        device_fp
    );
}

#[tokio::test]
async fn prompter_decline_leaves_the_device_unapproved() {
    let td = tempfile::tempdir().unwrap();
    let (paths, room_id) = saved_room(td.path());
    let device_pub = TunnelKeyPair::generate().public_key_x963_b64();

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let mut prompter = DeviceApprovalPrompter::with_answers(rx);
    assert!(prompter
        .check(&paths, &room_id, &device_pub, None)
        .await
        .is_err());
    tx.send("n".into()).unwrap();
    assert!(prompter.wait_for_answer().await);
    let err = prompter
        .check(&paths, &room_id, &device_pub, None)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("was not approved"), "{err:#}");
    assert!(
        !prompter.wait_for_answer().await,
        "no question stays open after a decline"
    );
}

#[tokio::test]
async fn prompter_does_not_wait_when_no_question_is_open() {
    let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let mut prompter = DeviceApprovalPrompter::with_answers(rx);
    assert!(
        !prompter.wait_for_answer().await,
        "waiting without an announced device must return at once"
    );
}
