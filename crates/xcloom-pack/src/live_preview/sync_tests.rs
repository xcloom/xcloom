use super::*;
use proptest::prelude::*;

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn uuid(n: u8) -> BaselineUuid {
    BaselineUuid::from_bytes([n; 16])
}

fn device(baseline: u8, applied_gen: u64, epoch: &str, foreground: bool) -> DeviceState {
    DeviceState {
        schema_version: 1,
        install_id: "install".into(),
        process_epoch: epoch.into(),
        baseline_uuid: uuid(baseline),
        applied_gen,
        foreground,
        foreign_patches: false,
        bundle_build_id: None,
    }
}

fn chain(gens: &[u64]) -> DesiredChain {
    let mut c = DesiredChain::new(uuid(1));
    for &g in gens {
        let meta = c.plan_append(g, SHA, 10, &SyncPolicy::default()).unwrap();
        c.append(&meta, 10);
    }
    c
}

fn sent_gens(action: &SyncAction) -> Vec<u64> {
    match action {
        SyncAction::Send { links } => links.iter().map(|l| l.generation).collect(),
        other => panic!("expected Send, got {other:?}"),
    }
}

#[test]
fn reconcile_table() {
    let p = SyncPolicy::default();
    let c = chain(&[3, 5, 9]);
    let empty = DesiredChain::new(uuid(1));
    let fg = |applied| device(1, applied, "e1", true);
    // (name, chain, reported, expected)
    let cases: Vec<(&str, &DesiredChain, Option<DeviceState>, SyncAction)> = vec![
        ("no report yet", &c, None, SyncAction::WaitForDevice),
        ("in sync", &c, Some(fg(9)), SyncAction::InSync),
        (
            "empty chain, fresh app",
            &empty,
            Some(fg(0)),
            SyncAction::InSync,
        ),
        (
            "other build installed",
            &c,
            Some(device(2, 0, "e1", true)),
            SyncAction::NeedsFullOta(FullOtaNeed::BaselineMismatch {
                device: uuid(2),
                desired: uuid(1),
            }),
        ),
        (
            "device runs a patch this host never made",
            &c,
            Some(fg(4)),
            SyncAction::NeedsFullOta(FullOtaNeed::UnknownAppliedGen {
                applied_gen: 4,
                latest_gen: 9,
            }),
        ),
        (
            "backgrounded and behind",
            &c,
            Some(device(1, 3, "e1", false)),
            SyncAction::WaitForForeground,
        ),
        // A backgrounded app that is up to date is simply in sync.
        (
            "backgrounded in sync",
            &c,
            Some(device(1, 9, "e1", false)),
            SyncAction::InSync,
        ),
        (
            "a patch pushed outside the chain",
            &c,
            Some(DeviceState {
                foreign_patches: true,
                ..fg(9)
            }),
            SyncAction::NeedsFullOta(FullOtaNeed::ForeignPatches),
        ),
    ];
    for (name, ch, rep, want) in cases {
        assert_eq!(reconcile(ch, rep.as_ref(), None, &p, 0), want, "{name}");
    }
    // Behind: every missing link, in order, each extending the previous one.
    for (applied, want) in [(0, vec![3, 5, 9]), (3, vec![5, 9]), (5, vec![9])] {
        let action = reconcile(&c, Some(&fg(applied)), None, &p, 0);
        assert_eq!(sent_gens(&action), want, "applied {applied}");
        let SyncAction::Send { links } = action else {
            unreachable!()
        };
        assert_eq!(links[0].parent_gen, applied);
        for w in links.windows(2) {
            assert_eq!(w[1].parent_gen, w[0].generation);
        }
    }
}

#[test]
fn retries_back_off_then_fail_and_any_change_resets_the_count() {
    let p = SyncPolicy {
        max_delivery_attempts: 3,
        retry_base_ms: 100,
        retry_max_ms: 250,
        ..SyncPolicy::default()
    };
    let c = chain(&[1, 2]);
    let d = device(1, 1, "e1", true);
    let a1 = DeliveryAttempts::record(None, &d, &c, 1_000);
    assert_eq!(a1.attempts, 1);
    assert_eq!(
        reconcile(&c, Some(&d), Some(&a1), &p, 1_050),
        SyncAction::RetryAt { at_ms: 1_100 }
    );
    assert_eq!(
        sent_gens(&reconcile(&c, Some(&d), Some(&a1), &p, 1_100)),
        vec![2]
    );
    let a2 = DeliveryAttempts::record(Some(&a1), &d, &c, 1_100);
    assert_eq!(a2.attempts, 2);
    // Second wait doubles: 200 ms.
    assert_eq!(
        reconcile(&c, Some(&d), Some(&a2), &p, 1_299),
        SyncAction::RetryAt { at_ms: 1_300 }
    );
    let a3 = DeliveryAttempts::record(Some(&a2), &d, &c, 1_300);
    assert_eq!(
        reconcile(&c, Some(&d), Some(&a3), &p, 9_999),
        SyncAction::DeliveryFailed {
            generation: 2,
            attempts: 3
        }
    );
    // A restarted app, a device that moved, or a longer chain is a new gap.
    let restarted = device(1, 1, "e2", true);
    assert_eq!(
        sent_gens(&reconcile(&c, Some(&restarted), Some(&a3), &p, 9_999)),
        vec![2]
    );
    assert_eq!(
        DeliveryAttempts::record(Some(&a3), &restarted, &c, 0).attempts,
        1
    );
    let longer = chain(&[1, 2, 3]);
    assert_eq!(
        sent_gens(&reconcile(&longer, Some(&d), Some(&a3), &p, 9_999)),
        vec![2, 3]
    );
    assert_eq!(p.retry_delay_ms(10), 250, "capped");
}

#[test]
fn chain_refuses_stale_generations_and_stops_at_its_bounds() {
    let p = SyncPolicy {
        max_chain_len: 2,
        max_chain_bytes: 25,
        ..SyncPolicy::default()
    };
    let mut c = DesiredChain::new(uuid(1));
    let m = c.plan_append(4, SHA, 10, &p).unwrap();
    assert_eq!((m.generation, m.parent_gen), (4, 0));
    c.append(&m, 10);
    assert_eq!(
        c.plan_append(4, SHA, 1, &p),
        Err(ChainRefusal::StaleGeneration {
            generation: 4,
            latest: 4
        })
    );
    assert_eq!(
        c.plan_append(5, SHA, 16, &p),
        Err(ChainRefusal::Full { len: 1, bytes: 10 })
    );
    let m = c.plan_append(6, SHA, 15, &p).unwrap();
    c.append(&m, 15);
    assert_eq!(
        c.plan_append(7, SHA, 0, &p),
        Err(ChainRefusal::Full { len: 2, bytes: 25 })
    );
    assert!(ChainRefusal::Full { len: 2, bytes: 25 }
        .reason()
        .starts_with("patch_chain_limit"));
}

#[test]
fn a_refused_patch_and_everything_built_on_it_leave_the_chain() {
    let mut c = chain(&[2, 4, 7, 8]);
    c.drop_from(7);
    assert_eq!(c.latest_gen(), 4);
    // The next patch extends what the device has.
    let m = c.plan_append(9, SHA, 1, &SyncPolicy::default()).unwrap();
    assert_eq!(m.parent_gen, 4);
    c.drop_from(1);
    assert!(c.links.is_empty());
}

#[test]
fn desired_chain_round_trips_with_wire_field_names() {
    let c = chain(&[3]);
    let v = serde_json::to_value(&c).unwrap();
    assert_eq!(v["links"][0]["gen"], 3);
    assert_eq!(v["links"][0]["parent_gen"], 0);
    assert_eq!(serde_json::from_value::<DesiredChain>(v).unwrap(), c);
}

/// A lossy, restarting device: each step either drops the send, applies a prefix of it, kills
/// the process (which replays its persisted chain or loses it after three crashes), or the host
/// compiles another patch. Whatever happens, (1) every send starts at what the device has and is
/// contiguous, so the device never skips a link, and (2) once the network behaves, reconcile
/// reaches `InSync` within one send.
#[derive(Debug, Clone)]
enum Step {
    Deliver { applied: usize },
    Drop,
    Restart { lose_chain: bool },
    NewPatch,
}

fn step_strategy() -> impl Strategy<Value = Step> {
    prop_oneof![
        (0usize..4).prop_map(|applied| Step::Deliver { applied }),
        Just(Step::Drop),
        any::<bool>().prop_map(|lose_chain| Step::Restart { lose_chain }),
        Just(Step::NewPatch),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]
    #[test]
    fn delivery_converges_and_never_skips_a_link(steps in proptest::collection::vec(step_strategy(), 1..40)) {
        let p = SyncPolicy { max_delivery_attempts: u32::MAX, retry_base_ms: 0, ..SyncPolicy::default() };
        let mut c = chain(&[1]);
        let mut next_gen = 2u64;
        let mut epoch = 0u32;
        let mut dev = device(1, 0, "e0", true);
        let mut attempts: Option<DeliveryAttempts> = None;
        for (now, s) in steps.into_iter().enumerate() {
            let now = now as u64;
            match s {
                Step::NewPatch => {
                    if let Ok(m) = c.plan_append(next_gen, SHA, 1, &p) {
                        c.append(&m, 1);
                    }
                    next_gen += 2;
                }
                Step::Restart { lose_chain } => {
                    epoch += 1;
                    dev.process_epoch = format!("e{epoch}");
                    if lose_chain {
                        dev.applied_gen = 0;
                    }
                }
                Step::Drop | Step::Deliver { .. } => {
                    let action = reconcile(&c, Some(&dev), attempts.as_ref(), &p, now);
                    if let SyncAction::Send { links } = action {
                        prop_assert_eq!(links[0].parent_gen, dev.applied_gen);
                        for w in links.windows(2) {
                            prop_assert_eq!(w[1].parent_gen, w[0].generation);
                        }
                        attempts = Some(DeliveryAttempts::record(attempts.as_ref(), &dev, &c, now));
                        if let Step::Deliver { applied } = s {
                            // The device applies links one at a time, checking each parent.
                            for l in links.iter().take(applied) {
                                prop_assert_eq!(l.parent_gen, dev.applied_gen);
                                dev.applied_gen = l.generation;
                            }
                        }
                    }
                }
            }
        }
        // A clean network: one send brings it up to date.
        if let SyncAction::Send { links } = reconcile(&c, Some(&dev), attempts.as_ref(), &p, u64::MAX) {
            for l in &links {
                prop_assert_eq!(l.parent_gen, dev.applied_gen);
                dev.applied_gen = l.generation;
            }
        }
        prop_assert_eq!(reconcile(&c, Some(&dev), None, &p, u64::MAX), SyncAction::InSync);
    }
}
