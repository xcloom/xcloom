use super::*;
use crate::PrebakedPcmSeedOutcome;
use std::path::PathBuf;

#[test]
fn pcm_outcomes_map_to_audit_states() {
    let miss = PrebakedPcmSeedOutcome::Missed {
        reason: "deployment_target_mismatch".into(),
    };
    let p = PerfAuditPcm::from_seed_outcome(Some(&miss), "26.0");
    assert_eq!(p.outcome, "miss");
    assert_eq!(p.reason.as_deref(), Some("deployment_target_mismatch"));
    assert_eq!(p.deployment_target, "26.0");

    let hit = PrebakedPcmSeedOutcome::Seeded {
        source_slot_dir: PathBuf::from("/x/prebaked/slot-abc"),
        cloned_buckets: 3,
        cloned_swiftmodules: 0,
    };
    let p = PerfAuditPcm::from_seed_outcome(Some(&hit), "26.0");
    assert_eq!(p.outcome, "hit");
    assert_eq!(p.slot_id.as_deref(), Some("slot-abc"));
    assert!(p.reason.is_none());

    let off = PrebakedPcmSeedOutcome::Missed {
        reason: "disabled_by_env".into(),
    };
    assert_eq!(
        PerfAuditPcm::from_seed_outcome(Some(&off), "17.0").outcome,
        "disabled"
    );
    assert_eq!(
        PerfAuditPcm::from_seed_outcome(None, "17.0").outcome,
        "warm"
    );
    assert_eq!(
        PerfAuditPcm::from_seed_outcome(Some(&PrebakedPcmSeedOutcome::AlreadyWarm), "17.0").outcome,
        "warm"
    );
}

#[test]
fn finalize_emits_sorted_codes_only_for_measured_slow_paths() {
    let mut a = PerfAudit {
        pcm: Some(PerfAuditPcm {
            outcome: "miss".into(),
            slot_id: None,
            reason: Some("manifest_missing".into()),
            deployment_target: "26.0".into(),
            prewarm_ms: 900,
            buckets_built: 1,
            primary_buckets_built: None,
            aux_dep_buckets_built: None,
        }),
        swift: Some(PerfAuditSwift {
            perfile_o_hits: 27,
            perfile_o_misses: 1,
            skipped_local_only_targets: vec!["Zed".into(), "Alpha".into(), "Zed".into()],
        }),
        dispatch: Some(PerfAuditDispatch {
            mode: "poll".into(),
            standby_promoted: None,
            ssh_handoff_ms: None,
        }),
        spm: Some(PerfAuditSpm {
            mode: "cache_hit".into(),
            restore_ms: Some(10),
            xcodebuild_ms: Some(1200),
        }),
        ..Default::default()
    };
    a.finalize();
    assert_eq!(
        a.fallbacks,
        vec![
            "dispatch_poll_mode",
            "local_only_unpushed_target:Alpha",
            "local_only_unpushed_target:Zed",
            "pcm_miss:manifest_missing",
            "spm_xcodebuild_on_warm_lockfile",
        ]
    );

    // Fast paths and unmeasured sections produce no codes; finalize is idempotent.
    let mut quiet = PerfAudit {
        pcm: Some(PerfAuditPcm::from_seed_outcome(None, "26.0")),
        swift: Some(PerfAuditSwift::default()),
        spm: Some(PerfAuditSpm {
            mode: "cache_hit".into(),
            restore_ms: Some(5),
            xcodebuild_ms: None,
        }),
        dispatch: Some(PerfAuditDispatch {
            mode: "unknown".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    quiet.finalize();
    quiet.finalize();
    assert!(quiet.fallbacks.is_empty());
    assert!(PerfAudit::default().is_empty());
}

/// A-2: Direct fallbacks add one name-free code per category, and the serialized record
/// (which leaves the machine) carries neither the target names nor the reasons.
#[test]
fn direct_fallbacks_add_codes_but_never_serialize_names_or_reasons() {
    let fb = |target: &str, category, reason: &str| DirectFallback {
        target: target.into(),
        category,
        reason: reason.into(),
    };
    let mut a = PerfAudit {
        direct_fallbacks: vec![
            fb(
                "SecretMacros",
                DirectFallbackCategory::HostMacro,
                "/Users/x/repo: boom",
            ),
            fb("OtherMacros", DirectFallbackCategory::HostMacro, "probe"),
            fb(
                "LegacyKit",
                DirectFallbackCategory::DelegatedTarget,
                "[build-rule] x",
            ),
            fb(
                "App",
                DirectFallbackCategory::ExplicitModules,
                "scan failed",
            ),
        ],
        ..Default::default()
    };
    assert!(!a.is_empty());
    a.finalize();
    assert_eq!(
        a.fallbacks,
        [
            "delegated_target_fallback",
            "explicit_modules_fallback",
            "host_macro_fallback"
        ]
    );
    let json = serde_json::to_string(&a).unwrap();
    for leaked in [
        "SecretMacros",
        "LegacyKit",
        "/Users/x",
        "direct_fallbacks",
        "scan failed",
    ] {
        assert!(!json.contains(leaked), "{leaked} in {json}");
    }
    let mut back: PerfAudit = serde_json::from_str(&json).unwrap();
    assert!(back.direct_fallbacks.is_empty());
    assert_eq!(back.fallbacks, a.fallbacks);
    // Finalizing the read-back record again (the cluster does) keeps the Direct codes, but
    // not codes the measured sections no longer produce.
    back.fallbacks.push("dispatch_poll_mode".into());
    back.finalize();
    assert_eq!(back.fallbacks, a.fallbacks);
}

#[test]
fn seed_context_mismatch_counts_only_the_app_targets_own_buckets() {
    // (buckets_built, primary_buckets_built, expected codes)
    let cases: [(usize, Option<usize>, &[&str]); 3] = [
        // App target hit the seed; a dependency built with other settings made one bucket.
        (1, Some(0), &[]),
        // The app target built its own bucket, so its context was not seeded.
        (2, Some(1), &["pcm_seed_context_mismatch"]),
        // Reports without the split keep the old rule on the total.
        (1, None, &["pcm_seed_context_mismatch"]),
    ];
    for (total, primary, want) in cases {
        let mut pcm = PerfAuditPcm::from_seed_outcome(
            Some(&PrebakedPcmSeedOutcome::Seeded {
                source_slot_dir: PathBuf::from("/baked/slot-a"),
                cloned_buckets: 1,
                cloned_swiftmodules: 0,
            }),
            "26.0",
        );
        pcm.record_buckets_built(total, primary);
        assert_eq!(pcm.aux_dep_buckets_built, primary.map(|p| total - p));
        let mut a = PerfAudit {
            pcm: Some(pcm),
            ..Default::default()
        };
        a.finalize();
        assert_eq!(a.fallbacks, want, "total={total} primary={primary:?}");
    }
}

#[test]
fn only_a_failed_app_upload_is_a_fallback() {
    for (outcome, reason, want) in [
        ("uploaded", None, vec![]),
        ("skipped", Some("read_only_cache"), vec![]),
        (
            "failed",
            Some("auth_denied"),
            vec!["app_tree_upload_failed:auth_denied".to_string()],
        ),
    ] {
        let mut a = PerfAudit {
            app_upload: Some(PerfAuditAppUpload {
                outcome: outcome.into(),
                reason: reason.map(str::to_string),
                ..Default::default()
            }),
            ..Default::default()
        };
        a.finalize();
        assert_eq!(a.fallbacks, want, "{outcome}");
        assert!(!a.is_empty());
    }
}

#[test]
fn audit_round_trips_through_json_and_omits_unmeasured_sections() {
    let mut a = PerfAudit {
        cas: Some(PerfAuditCas {
            pull_ms: Some(268),
            push_mode: Some("sync".into()),
            push_ms: None,
        }),
        ..Default::default()
    };
    a.finalize();
    let v = serde_json::to_value(&a).unwrap();
    assert!(v.get("pcm").is_none());
    assert_eq!(v["cas"]["pull_ms"], 268);
    assert_eq!(v["fallbacks"], serde_json::json!([]));
    assert!(v.get("silly_fallbacks").is_none(), "{v}");
    let back: PerfAudit = serde_json::from_value(v).unwrap();
    assert_eq!(back, a);
    // Reports written before the rename still load.
    let old: PerfAudit =
        serde_json::from_value(serde_json::json!({"silly_fallbacks": ["pcm_miss:x"]})).unwrap();
    assert_eq!(old.fallbacks, ["pcm_miss:x"]);
}
