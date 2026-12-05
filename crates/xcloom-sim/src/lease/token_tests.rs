use super::*;
use crate::lease::{GuardedLease, SimLeaseStatePhase};

const NOW: u64 = 1_800_000_000;

fn lease(owner_pid: u32, token: &LeaseToken, expires_at: u64) -> SimLease {
    SimLease {
        udid: "11111111-2222-4333-8444-555555555555".into(),
        owner_pid,
        acquired_at_epoch_secs: NOW - 10,
        heartbeat_at_epoch_secs: NOW - 10,
        expires_at_epoch_secs: expires_at,
        ttl_secs: 900,
        token: token.clone(),
        ..SimLease::default()
    }
}

fn exited_pid() -> u32 {
    let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    pid
}

#[test]
fn may_use_decision_table() {
    let mine = LeaseToken::generate();
    let theirs = LeaseToken::generate();
    let me = std::process::id();
    let live = NOW + 600;

    // No record at all.
    assert_eq!(may_use(None, &Caller::Pid(me), NOW), Decision::Free);
    assert_eq!(
        may_use(None, &Caller::Token(mine.clone()), NOW),
        Decision::Free
    );

    // Own token on a TTL-only lease, and on an owner-bound lease.
    let ttl_only = lease(0, &mine, live);
    assert_eq!(
        may_use(Some(&ttl_only), &Caller::Token(mine.clone()), NOW),
        Decision::Owner
    );
    let bound = lease(1, &mine, live);
    assert_eq!(
        may_use(Some(&bound), &Caller::Token(mine.clone()), NOW),
        Decision::Owner
    );

    // Someone else's token.
    assert!(matches!(
        may_use(Some(&ttl_only), &Caller::Token(theirs.clone()), NOW),
        Decision::Foreign { .. }
    ));

    // No token on a TTL-only lease: refused, and the message says how to prove ownership.
    match may_use(Some(&ttl_only), &Caller::Pid(me), NOW) {
        Decision::Foreign { owner } => assert!(owner.contains("--lease-token"), "{owner}"),
        other => panic!("TTL-only lease without token must be foreign, got {other:?}"),
    }

    // No token, owner process is the caller or its ancestor.
    let own_pid = lease(me, &theirs, live);
    assert_eq!(
        may_use(Some(&own_pid), &Caller::Pid(me), NOW),
        Decision::Owner
    );
    let parent = unsafe { libc::getppid() } as u32;
    let parent_owned = lease(parent, &theirs, live);
    assert_eq!(
        may_use(Some(&parent_owned), &Caller::Pid(me), NOW),
        Decision::Owner
    );
    // ...but not a live process outside the caller's ancestry (launchd is excluded).
    let launchd_owned = lease(1, &theirs, live);
    assert_eq!(
        may_use(Some(&launchd_owned), &Caller::Pid(me), NOW),
        Decision::Foreign {
            owner: "owner pid 1".into()
        }
    );

    // Expired or owner-exited leases are free for anyone.
    let expired = lease(0, &mine, NOW - 1);
    assert_eq!(
        may_use(Some(&expired), &Caller::Token(theirs.clone()), NOW),
        Decision::Free
    );
    let exited = lease(exited_pid(), &mine, live);
    assert_eq!(
        may_use(Some(&exited), &Caller::Pid(me), NOW),
        Decision::Free
    );

    // A guard lease is token-only even for its own process.
    let mut guarded = lease(me, &mine, live);
    guarded.guard = Some(GuardedLease {
        phase: SimLeaseStatePhase::Booted,
        lease_started_at_unix_sec: NOW - 10,
        boot_cmd_pid: None,
        boot_cmd_start_time: None,
        watchdog_pid: None,
        watchdog_start_time: None,
    });
    assert!(matches!(
        may_use(Some(&guarded), &Caller::Pid(me), NOW),
        Decision::Foreign { .. }
    ));
    assert_eq!(
        may_use(Some(&guarded), &Caller::Token(mine.clone()), NOW),
        Decision::Owner
    );

    // A record written before tokens existed never matches a presented token.
    let legacy = lease(1, &LeaseToken::default(), live);
    assert!(matches!(
        may_use(Some(&legacy), &Caller::Token(mine), NOW),
        Decision::Foreign { .. }
    ));
}

#[test]
fn caller_resolution_prefers_flag_then_env_then_pid() {
    let flag = LeaseToken::generate();
    let env = LeaseToken::generate();
    assert_eq!(
        Caller::resolve_with(Some(flag.as_str()), Some(env.as_str()), 42).unwrap(),
        Caller::Token(flag.clone())
    );
    assert_eq!(
        Caller::resolve_with(None, Some(env.as_str()), 42).unwrap(),
        Caller::Token(env)
    );
    assert_eq!(
        Caller::resolve_with(Some("  "), None, 42).unwrap(),
        Caller::Pid(42)
    );
    assert!(Caller::resolve_with(Some("not a token!"), None, 42).is_err());
    assert!(Caller::resolve_with(None, Some("bad token"), 42).is_err());
    // Tokens are compared case-insensitively (hex).
    assert_eq!(
        LeaseToken::parse(&flag.as_str().to_ascii_uppercase()).unwrap(),
        flag
    );
}

#[test]
fn ancestor_walk_stops_at_launchd_and_follows_parents() {
    let parents = |pid: u32| match pid {
        300 => Some(200),
        200 => Some(100),
        100 => Some(1),
        _ => None,
    };
    assert!(is_pid_self_or_ancestor_of_with(300, 300, parents));
    assert!(is_pid_self_or_ancestor_of_with(100, 300, parents));
    assert!(!is_pid_self_or_ancestor_of_with(1, 300, parents));
    assert!(!is_pid_self_or_ancestor_of_with(400, 300, parents));
    assert!(!is_pid_self_or_ancestor_of_with(0, 300, parents));
}
