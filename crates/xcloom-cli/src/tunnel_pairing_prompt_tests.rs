use super::*;
use crate::tunnel_cli::{NewTunnelRoom, TunnelStatePaths};
use xcloom_core::edge_tunnel::TunnelKeyPair;

#[test]
fn yes_answers_are_y_or_yes_in_any_case() {
    for yes in ["y", "Y", "yes", "YES", "Yes", " y \n", "yEs\r\n"] {
        assert!(is_yes_answer(yes), "{yes:?}");
    }
    for no in ["", "n", "no", "N", "yy", "ye", "yes please", "1", "approve"] {
        assert!(!is_yes_answer(no), "{no:?}");
    }
}

#[test]
fn prompt_announces_a_device_once_and_binds_the_answer_to_it() {
    let mut p = PendingApprovalPrompt::default();
    assert_eq!(
        p.answer("y"),
        ApprovalPromptStep::Silent,
        "a line typed before any device paired approves nothing"
    );
    assert_eq!(p.confirm("AAAA BBBB CCCC DDDD"), None);

    assert_eq!(
        p.device_unapproved("AAAA BBBB CCCC DDDD", true),
        ApprovalPromptStep::Announce {
            fingerprint: "AAAA BBBB CCCC DDDD".into(),
            ask: true
        }
    );
    assert!(p.awaiting_answer());
    assert_eq!(
        p.device_unapproved("AAAA BBBB CCCC DDDD", true),
        ApprovalPromptStep::Silent,
        "every later poll of the same device stays quiet"
    );
    assert_eq!(p.confirm("AAAA BBBB CCCC DDDD"), None);

    assert_eq!(
        p.answer("y\n"),
        ApprovalPromptStep::Approve {
            fingerprint: "AAAA BBBB CCCC DDDD".into()
        }
    );
    assert!(!p.awaiting_answer());
    assert_eq!(p.confirm("AAAA BBBB CCCC DDDD"), Some(true));
    assert_eq!(
        p.confirm("1111 2222 3333 4444"),
        None,
        "the answer applies only to the announced device"
    );
    assert_eq!(p.answer("y"), ApprovalPromptStep::Silent);

    p.device_approved();
    assert_eq!(p.confirm("AAAA BBBB CCCC DDDD"), None);
}

#[test]
fn declined_device_is_not_asked_again_and_a_new_device_is() {
    let mut p = PendingApprovalPrompt::default();
    let _ = p.device_unapproved("AAAA BBBB CCCC DDDD", true);
    assert_eq!(
        p.answer("n"),
        ApprovalPromptStep::Decline {
            fingerprint: "AAAA BBBB CCCC DDDD".into()
        }
    );
    assert_eq!(p.confirm("AAAA BBBB CCCC DDDD"), Some(false));
    assert_eq!(
        p.device_unapproved("AAAA BBBB CCCC DDDD", true),
        ApprovalPromptStep::Silent
    );
    assert_eq!(
        p.device_unapproved("1111 2222 3333 4444", false),
        ApprovalPromptStep::Announce {
            fingerprint: "1111 2222 3333 4444".into(),
            ask: false
        },
        "without a TTY the device is still announced (approve hint only)"
    );
}

#[test]
fn approval_elsewhere_clears_an_open_question() {
    let mut p = PendingApprovalPrompt::default();
    let _ = p.device_unapproved("AAAA BBBB CCCC DDDD", true);
    p.device_approved();
    assert!(!p.awaiting_answer());
    assert_eq!(
        p.answer("y"),
        ApprovalPromptStep::Silent,
        "a late `y` after `xcloom tunnel approve` approves nothing"
    );
}

fn saved_room(dir: &std::path::Path) -> (TunnelStatePaths, String) {
    let paths = TunnelStatePaths::under(dir);
    let (scalar, _) = crate::tunnel_cli::generate_recoverable_host_keypair();
    let room_id = "rm_prompt01".to_string();
    let pair_secret = "0f".repeat(32);
    crate::tunnel_cli::save_host_created_tunnel_room_at(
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

    // No answer yet: the check returns the unconfirmed error at once (the live loop keeps going).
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

    // Saved with the room: a fresh prompter with no answers sees the device as approved.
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
