use super::*;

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

#[test]
fn resolved_host_key_debug_redacts_scalar() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let key = resolve_host_keypair(&paths, true).unwrap();
    let hex_scalar = hex::encode(key.scalar_bytes());
    let dbg = format!("{key:?}");
    assert!(!dbg.contains(&hex_scalar), "Debug leaked scalar: {dbg}");
    assert!(dbg.contains("[REDACTED]"), "{dbg}");
}
