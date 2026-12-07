use super::*;
use proptest::prelude::*;
use xcloom_core::edge_tunnel::patch_chain::BaselineUuid;

const T0: u64 = 1_796_560_000_000;

fn facts(epoch: &str) -> SessionFacts {
    SessionFacts {
        process_epoch: epoch.into(),
        lifecycle: Lifecycle::Active,
        clean_exit: false,
        debugger_attached: false,
        launched_in_background: false,
        baseline_uuid: BaselineUuid::from_bytes([1; 16]),
        bundle_build_id: Some("42".into()),
        bundle_container: "/var/containers/Bundle/Application/A".into(),
        os_version: "27.1 (25B5)".into(),
        boottime_sec: 1_796_000_000,
        launched_at_ms: T0,
        last_main_heartbeat_ms: Some(T0 + 9_000),
        last_alive_ms: Some(T0 + 9_400),
        phys_footprint_bytes: Some(300 << 20),
        available_memory_bytes: Some(500 << 20),
        applied_gen: 3,
    }
}

fn curr() -> SessionFacts {
    SessionFacts {
        launched_at_ms: T0 + 60_000,
        last_main_heartbeat_ms: None,
        last_alive_ms: None,
        ..facts("curr")
    }
}

fn verdict(prev: SessionFacts, term: Option<Termination>, host: &HostContext) -> PreviousSession {
    classify_previous_session(&prev, &curr(), term.as_ref(), host)
}

fn fg(suspected: Suspected, during_launch: bool, gap: Option<u64>) -> PreviousSession {
    PreviousSession::ForegroundTermination {
        suspected,
        during_launch,
        main_thread_gap_ms: gap,
    }
}

#[test]
fn classification_table() {
    let none = HostContext::default();
    let sig = Some(Termination::Signal {
        signal: 11,
        code: 1,
        addr: 0,
    });
    let p = facts("prev");
    let cases: Vec<(
        &str,
        SessionFacts,
        Option<Termination>,
        HostContext,
        PreviousSession,
    )> = vec![
        (
            "vanished while active",
            p.clone(),
            None,
            none.clone(),
            fg(Suspected::Unknown, false, Some(400)),
        ),
        (
            "recorded signal",
            p.clone(),
            sig.clone(),
            none.clone(),
            PreviousSession::Crashed,
        ),
        // A crash stays a crash even when an install followed it.
        (
            "crash then reinstall",
            SessionFacts {
                bundle_container: "/other".into(),
                ..p.clone()
            },
            sig,
            none.clone(),
            PreviousSession::Crashed,
        ),
        (
            "exit()",
            SessionFacts {
                clean_exit: true,
                ..p.clone()
            },
            None,
            none.clone(),
            not(NotReported::CleanExit),
        ),
        (
            "willTerminate",
            SessionFacts {
                lifecycle: Lifecycle::Terminating,
                ..p.clone()
            },
            None,
            none.clone(),
            not(NotReported::CleanExit),
        ),
        (
            "Xcode stop",
            SessionFacts {
                debugger_attached: true,
                ..p.clone()
            },
            None,
            none.clone(),
            not(NotReported::DebuggerAttached),
        ),
        (
            "new build",
            SessionFacts {
                baseline_uuid: BaselineUuid::from_bytes([2; 16]),
                ..p.clone()
            },
            None,
            none.clone(),
            not(NotReported::Reinstalled),
        ),
        (
            "resource-only repack",
            SessionFacts {
                bundle_build_id: Some("41".into()),
                ..p.clone()
            },
            None,
            none.clone(),
            not(NotReported::Reinstalled),
        ),
        (
            "same build reinstalled",
            SessionFacts {
                bundle_container: "/var/containers/Bundle/Application/B".into(),
                ..p.clone()
            },
            None,
            none.clone(),
            not(NotReported::Reinstalled),
        ),
        (
            "iOS update",
            SessionFacts {
                os_version: "27.2 (25C1)".into(),
                ..p.clone()
            },
            None,
            none.clone(),
            not(NotReported::OsUpdated),
        ),
        (
            "reboot",
            SessionFacts {
                boottime_sec: 1,
                ..p.clone()
            },
            None,
            none.clone(),
            not(NotReported::Rebooted),
        ),
        (
            "host terminate",
            p.clone(),
            None,
            HostContext {
                kills: vec![HostKill { at_ms: T0 + 10_000 }],
            },
            not(NotReported::HostKilled),
        ),
        (
            "host kill of an older process",
            p.clone(),
            None,
            HostContext {
                kills: vec![HostKill { at_ms: T0 - 1 }],
            },
            fg(Suspected::Unknown, false, Some(400)),
        ),
        (
            "relaunch after a silent death",
            p.clone(),
            None,
            HostContext {
                kills: vec![HostKill {
                    at_ms: T0 + 9_400 + 60_000,
                }],
            },
            fg(Suspected::Unknown, false, Some(400)),
        ),
        (
            "kill while launching",
            SessionFacts {
                lifecycle: Lifecycle::Launching,
                last_main_heartbeat_ms: None,
                last_alive_ms: None,
                ..p.clone()
            },
            None,
            HostContext {
                kills: vec![HostKill { at_ms: T0 + 2_000 }],
            },
            not(NotReported::HostKilled),
        ),
        (
            "kill while launching with host clock behind device within skew",
            SessionFacts {
                lifecycle: Lifecycle::Launching,
                last_main_heartbeat_ms: None,
                last_alive_ms: None,
                ..p.clone()
            },
            None,
            HostContext {
                kills: vec![HostKill {
                    at_ms: T0 - KILL_SKEW_MS,
                }],
            },
            not(NotReported::HostKilled),
        ),
        (
            "kill before launching beyond skew",
            SessionFacts {
                lifecycle: Lifecycle::Launching,
                last_main_heartbeat_ms: None,
                last_alive_ms: None,
                ..p.clone()
            },
            None,
            HostContext {
                kills: vec![HostKill {
                    at_ms: T0 - KILL_SKEW_MS - 1,
                }],
            },
            fg(Suspected::Unknown, true, None),
        ),
        (
            "kill while launching with host clock ahead of next launch within skew",
            SessionFacts {
                lifecycle: Lifecycle::Launching,
                last_main_heartbeat_ms: None,
                last_alive_ms: None,
                ..p.clone()
            },
            None,
            HostContext {
                kills: vec![HostKill {
                    at_ms: T0 + 60_000 + KILL_SKEW_MS,
                }],
            },
            not(NotReported::HostKilled),
        ),
        (
            "kill after next launch beyond skew",
            SessionFacts {
                lifecycle: Lifecycle::Launching,
                last_main_heartbeat_ms: None,
                last_alive_ms: None,
                ..p.clone()
            },
            None,
            HostContext {
                kills: vec![HostKill {
                    at_ms: T0 + 60_000 + KILL_SKEW_MS + 1,
                }],
            },
            fg(Suspected::Unknown, true, None),
        ),
        (
            "suspended in background",
            SessionFacts {
                lifecycle: Lifecycle::Background,
                ..p.clone()
            },
            None,
            none.clone(),
            not(NotReported::Background),
        ),
        (
            "swiped in app switcher",
            SessionFacts {
                lifecycle: Lifecycle::Inactive,
                ..p.clone()
            },
            None,
            none.clone(),
            not(NotReported::Inactive),
        ),
        (
            "silent push launch",
            SessionFacts {
                lifecycle: Lifecycle::Launching,
                launched_in_background: true,
                ..p.clone()
            },
            None,
            none.clone(),
            not(NotReported::LaunchedInBackground),
        ),
        (
            "killed during launch",
            SessionFacts {
                lifecycle: Lifecycle::Launching,
                last_main_heartbeat_ms: None,
                last_alive_ms: None,
                ..p.clone()
            },
            None,
            none.clone(),
            fg(Suspected::Unknown, true, None),
        ),
        (
            "main thread stalled",
            SessionFacts {
                last_main_heartbeat_ms: Some(T0 + 1_000),
                last_alive_ms: Some(T0 + 9_000),
                ..p.clone()
            },
            None,
            none.clone(),
            fg(Suspected::Hang, false, Some(8_000)),
        ),
        (
            "little memory left",
            SessionFacts {
                available_memory_bytes: Some(10 << 20),
                ..p.clone()
            },
            None,
            none.clone(),
            fg(Suspected::Memory, false, Some(400)),
        ),
        (
            "stall wins over memory",
            SessionFacts {
                available_memory_bytes: Some(10 << 20),
                last_main_heartbeat_ms: Some(T0),
                ..p
            },
            None,
            none,
            fg(Suspected::Hang, false, Some(9_400)),
        ),
    ];
    for (name, prev, term, host, want) in cases {
        assert_eq!(verdict(prev, term, &host), want, "{name}");
    }
}

fn lifecycle() -> impl Strategy<Value = Lifecycle> {
    prop_oneof![
        Just(Lifecycle::Launching),
        Just(Lifecycle::Active),
        Just(Lifecycle::Inactive),
        Just(Lifecycle::Background),
        Just(Lifecycle::Terminating),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]
    /// A vanished process is reported only when every exclusion is absent and it was active or
    /// launching in the foreground; a recorded termination is always a crash.
    #[test]
    fn exclusions_always_win_over_a_foreground_termination(
        lc in lifecycle(),
        clean in any::<bool>(),
        dbg in any::<bool>(),
        bg_launch in any::<bool>(),
        new_container in any::<bool>(),
        new_build in any::<bool>(),
        new_os in any::<bool>(),
        rebooted in any::<bool>(),
        host_kill in any::<bool>(),
        recorded in any::<bool>(),
        alive_gap in 0u64..20_000,
    ) {
        let prev = SessionFacts {
            lifecycle: lc,
            clean_exit: clean,
            debugger_attached: dbg,
            launched_in_background: bg_launch,
            bundle_container: if new_container { "/b".into() } else { "/var/containers/Bundle/Application/A".into() },
            bundle_build_id: Some(if new_build { "43" } else { "42" }.into()),
            os_version: if new_os { "28.0".into() } else { "27.1 (25B5)".into() },
            boottime_sec: if rebooted { 7 } else { 1_796_000_000 },
            last_alive_ms: Some(T0 + 1_000 + alive_gap),
            last_main_heartbeat_ms: Some(T0 + 1_000),
            ..facts("prev")
        };
        // The host kill lands just after the last sign of life.
        let host = HostContext { kills: if host_kill { vec![HostKill { at_ms: T0 + 1_000 + alive_gap + 500 }] } else { vec![] } };
        let term = recorded.then_some(Termination::Signal { signal: 6, code: 0, addr: 0 });
        let v = verdict(prev, term, &host);
        if recorded {
            prop_assert_eq!(v, PreviousSession::Crashed);
        } else {
            let excluded = clean || dbg || new_container || new_build || new_os || rebooted || host_kill
                || matches!(lc, Lifecycle::Background | Lifecycle::Inactive | Lifecycle::Terminating)
                || (lc == Lifecycle::Launching && bg_launch);
            prop_assert_eq!(v.is_reported(), !excluded, "{:?}", v);
            if let PreviousSession::ForegroundTermination { suspected, .. } = v {
                prop_assert_eq!(suspected == Suspected::Hang, alive_gap >= HANG_GAP_MS);
            }
        }
    }
}
