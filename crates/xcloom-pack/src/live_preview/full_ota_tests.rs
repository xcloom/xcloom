use super::*;
use proptest::prelude::*;

const TIMEOUT: u64 = 1_000;

fn uuid(n: u8) -> BaselineUuid {
    BaselineUuid::from_bytes([n; 16])
}

fn report(baseline: u8) -> FullOtaEvent {
    FullOtaEvent::DeviceReported(DeviceState {
        schema_version: 1,
        install_id: "inst".into(),
        process_epoch: "e".into(),
        baseline_uuid: uuid(baseline),
        applied_gen: 0,
        foreground: true,
        foreign_patches: false,
        bundle_build_id: None,
    })
}

fn published(epoch: u64, baseline: u8) -> FullOtaEvent {
    FullOtaEvent::Published {
        epoch,
        new_baseline_uuid: uuid(baseline),
        new_bundle_build_id: None,
        manifest_url: "https://example.invalid/m.plist".into(),
    }
}

/// Run events at the given times; return the final state and the emitted state names in order.
fn run(events: Vec<(u64, FullOtaEvent)>) -> (FullOtaState, Vec<OtaStateName>, usize) {
    let mut st = FullOtaState::Idle;
    let mut names = Vec::new();
    let mut installs = 0;
    for (now, ev) in events {
        let (next, effects) = step(st, ev, TIMEOUT, now);
        st = next;
        for e in effects {
            match e {
                FullOtaEffect::Emit(u) => names.push(u.state),
                FullOtaEffect::Installed { .. } => installs += 1,
            }
        }
    }
    (st, names, installs)
}

use OtaStateName::{Building, Failed, Installed, Prompted, Published};

#[test]
fn success_needs_the_device_to_report_the_new_build() {
    let (st, names, installs) = run(vec![
        (0, FullOtaEvent::BuildStarted { epoch: 4 }),
        (10, published(4, 2)),
        (20, FullOtaEvent::PromptResult { result: Ok(()) }),
        // The old build reconnecting is not an install.
        (30, report(1)),
        (40, report(2)),
    ]);
    assert_eq!(names, vec![Building, Published, Prompted, Installed]);
    assert_eq!(installs, 1);
    assert!(
        matches!(st, FullOtaState::Installed { ref baseline_uuid, .. } if *baseline_uuid == uuid(2))
    );
}

#[test]
fn resource_only_rebuild_with_same_lc_uuid_requires_matching_bundle_build_id() {
    let report_with_build = |baseline: u8, build_id: Option<&str>| {
        FullOtaEvent::DeviceReported(DeviceState {
            schema_version: 1,
            install_id: "inst".into(),
            process_epoch: "e".into(),
            baseline_uuid: uuid(baseline),
            applied_gen: 0,
            foreground: true,
            foreign_patches: false,
            bundle_build_id: build_id.map(str::to_string),
        })
    };
    let (st, names, installs) = run(vec![
        (0, FullOtaEvent::BuildStarted { epoch: 5 }),
        (
            10,
            FullOtaEvent::Published {
                epoch: 5,
                new_baseline_uuid: uuid(1),
                new_bundle_build_id: Some("nonce-new-2".into()),
                manifest_url: "https://example.invalid/m.plist".into(),
            },
        ),
        (20, FullOtaEvent::PromptResult { result: Ok(()) }),
        // Same LC_UUID from old un-upgraded app must NOT mark Installed!
        (30, report_with_build(1, Some("nonce-old-1"))),
        (35, report_with_build(1, None)),
    ]);
    assert_eq!(names, vec![Building, Published, Prompted]);
    assert_eq!(installs, 0);
    assert!(matches!(st, FullOtaState::Prompted { .. }));

    // Only once the phone actually installs the repackaged bundle and reports nonce-new-2.
    let (next, effects) = step(st, report_with_build(1, Some("nonce-new-2")), TIMEOUT, 40);
    assert!(matches!(next, FullOtaState::Installed { .. }));
    assert!(effects
        .iter()
        .any(|e| matches!(e, FullOtaEffect::Installed { .. })));
}

#[test]
fn failures_are_reported_and_a_late_install_still_counts() {
    // Build failure: nothing pending, a later report of anything does not install.
    let (st, names, installs) = run(vec![
        (0, FullOtaEvent::BuildStarted { epoch: 1 }),
        (
            5,
            FullOtaEvent::BuildFailed {
                epoch: 1,
                phase: OtaFailPhase::Build,
                reason: "swiftc failed".into(),
            },
        ),
        (6, report(2)),
    ]);
    assert_eq!((names, installs), (vec![Building, Failed], 0));
    assert!(matches!(
        st,
        FullOtaState::Failed {
            phase: OtaFailPhase::Build,
            pending: None,
            ..
        }
    ));

    // Prompt not taken: failed(notify), then the user installs from the QR code anyway.
    let (_, names, installs) = run(vec![
        (0, FullOtaEvent::BuildStarted { epoch: 1 }),
        (1, published(1, 3)),
        (
            2,
            FullOtaEvent::PromptResult {
                result: Err("device offline".into()),
            },
        ),
        (3, report(3)),
    ]);
    assert_eq!(
        (names, installs),
        (vec![Building, Published, Failed, Installed], 1)
    );

    // Nobody installs: a timeout, measured from the prompt, then a late install.
    let (st, names, installs) = run(vec![
        (0, FullOtaEvent::BuildStarted { epoch: 1 }),
        (100, published(1, 3)),
        (200, FullOtaEvent::PromptResult { result: Ok(()) }),
        (1_199, FullOtaEvent::Tick),
        (1_200, FullOtaEvent::Tick),
        (1_300, FullOtaEvent::Tick),
    ]);
    assert_eq!(names, vec![Building, Published, Prompted, Failed]);
    assert_eq!(installs, 0);
    assert_eq!(
        st.pending_install().map(|p| p.new_baseline_uuid.clone()),
        Some(uuid(3))
    );
    let (st, effects) = step(st, report(3), TIMEOUT, 5_000);
    assert!(matches!(st, FullOtaState::Installed { .. }));
    assert!(effects
        .iter()
        .any(|e| matches!(e, FullOtaEffect::Installed { .. })));
}

#[test]
fn a_newer_build_supersedes_and_stale_results_are_ignored() {
    let (st, names, installs) = run(vec![
        (0, FullOtaEvent::BuildStarted { epoch: 1 }),
        (1, published(1, 2)),
        (2, FullOtaEvent::BuildStarted { epoch: 7 }),
        // Results for the superseded epoch, and the superseded build being installed.
        (3, published(1, 2)),
        (
            4,
            FullOtaEvent::BuildFailed {
                epoch: 1,
                phase: OtaFailPhase::Publish,
                reason: "x".into(),
            },
        ),
        (5, report(2)),
        (6, published(7, 4)),
        (7, report(4)),
    ]);
    assert_eq!(
        names,
        vec![Building, Published, Building, Published, Installed]
    );
    assert_eq!(installs, 1);
    assert!(
        matches!(st, FullOtaState::Installed { ref baseline_uuid, .. } if *baseline_uuid == uuid(4))
    );
}

fn event_strategy() -> impl Strategy<Value = FullOtaEvent> {
    prop_oneof![
        (1u64..4).prop_map(|epoch| FullOtaEvent::BuildStarted { epoch }),
        (1u64..4).prop_map(|epoch| FullOtaEvent::BuildFailed {
            epoch,
            phase: OtaFailPhase::Build,
            reason: "x".into()
        }),
        (1u64..4, 1u8..4).prop_map(|(epoch, b)| published(epoch, b)),
        any::<bool>().prop_map(|ok| FullOtaEvent::PromptResult {
            result: if ok { Ok(()) } else { Err("x".into()) }
        }),
        (1u8..4).prop_map(report),
        Just(FullOtaEvent::Tick),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]
    /// Success is never claimed without the device: every `Installed` effect is caused by a
    /// device report of exactly the build that was published and still pending.
    #[test]
    fn installed_only_follows_a_matching_device_report(
        events in proptest::collection::vec(event_strategy(), 1..30)
    ) {
        let mut st = FullOtaState::Idle;
        for (now, ev) in events.into_iter().enumerate() {
            let pending = st.pending_install().cloned();
            let reported = match &ev {
                FullOtaEvent::DeviceReported(d) => Some(d.baseline_uuid.clone()),
                _ => None,
            };
            let (next, effects) = step(st, ev, TIMEOUT, now as u64 * 300);
            for e in &effects {
                if let FullOtaEffect::Installed { baseline_uuid, .. } = e {
                    prop_assert_eq!(Some(baseline_uuid), reported.as_ref());
                    prop_assert_eq!(Some(baseline_uuid), pending.as_ref().map(|p| &p.new_baseline_uuid));
                }
            }
            let became_installed = matches!(next, FullOtaState::Installed { .. })
                && effects.iter().any(|e| matches!(e, FullOtaEffect::Installed { .. }));
            if matches!(next, FullOtaState::Installed { .. }) && !became_installed {
                // Staying installed is fine; entering it without the effect is not.
                prop_assert!(effects.is_empty());
            }
            st = next;
        }
    }
}
