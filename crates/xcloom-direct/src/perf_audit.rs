//! Structured `perf_audit` record for one build: which slow paths ran and why.
//!
//! The Direct Engine fills `pcm` and `swift`; the worker adds `dispatch`, `source`, `spm`, and
//! `cas`. [`PerfAudit::finalize`] derives `fallbacks`, a sorted, de-duplicated list of
//! machine-readable codes, from the measured sections only. A section the caller did not measure
//! stays `None` and never produces a code.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Outcome of seeding the shared Clang module cache from a pre-baked SDK `.pcm` store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfAuditPcm {
    /// `hit` (seeded from a pre-baked slot), `warm` (module cache was already warm, no seed
    /// needed), `miss` (no usable slot), or `disabled` (`XCLOOM_PREBAKED_PCM_DIR=off`).
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub deployment_target: String,
    /// Wall time of the cold SDK `.pcm` prewarm that ran because the seed did not apply
    /// (`0` when no prewarm ran).
    #[serde(default)]
    pub prewarm_ms: u64,
    /// Clang module-cache buckets (one per compiler context) that this build created from
    /// scratch, across all targets.
    #[serde(default)]
    pub buckets_built: usize,
    /// Buckets created while the app target itself compiled. Non-zero after a `hit` means the
    /// seeded slot did not match the app target's context. An upper bound when other targets
    /// compiled at the same time, since their new buckets are counted too. `None` when the
    /// engine did not measure it (older reports).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_buckets_built: Option<usize>,
    /// The rest of `buckets_built`: contexts of dependencies built with other settings (Swift
    /// language mode, preprocessor definitions), which the app target's seed does not cover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aux_dep_buckets_built: Option<usize>,
}

/// Swift compile cache coverage for this build.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfAuditSwift {
    pub perfile_o_hits: usize,
    pub perfile_o_misses: usize,
    /// Swift targets whose whole-target result was stored only in the local `swift-inc-local`
    /// bucket (dirty `swiftc -incremental` state), so another machine cannot reuse it.
    #[serde(default)]
    pub skipped_local_only_targets: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfAuditDispatch {
    /// `XCLOOM_DISPATCH_MODE` as set by the host that started this VM, or `unknown`.
    pub mode: String,
    pub standby_promoted: Option<bool>,
    pub ssh_handoff_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfAuditSource {
    /// How the sources arrived: `r2_fetch` (downloaded over the network) or the mode name of a
    /// pre-staged local cache the runner hydrated them from.
    pub mode: String,
    pub inline_delta_applied: bool,
    /// Blobs downloaded during source sync; `None` when the sync path does not count them.
    pub blobs_fetched: Option<u64>,
    pub ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfAuditSpm {
    /// `cache_hit`, `cache_miss`, or `unknown` (no SwiftPM cache lookup ran).
    pub mode: String,
    pub restore_ms: Option<u64>,
    /// Time spent in `xcodebuild -resolvePackageDependencies`; `None` when not measured.
    pub xcodebuild_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfAuditCas {
    pub pull_ms: Option<u64>,
    pub push_mode: Option<String>,
    pub push_ms: Option<u64>,
}

/// File-level `.app` upload over Direct-CAS on `--download-app` builds; the `.app.zip` is always
/// uploaded too and stays the fallback.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfAuditAppUpload {
    /// `uploaded`, `skipped` (by policy: read-only cache, Direct-CAS off), or `failed`.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub files: usize,
    pub unique_blobs: usize,
    pub uploaded_blobs: usize,
    pub uploaded_raw_bytes: u64,
    pub ms: u64,
}

/// One target the Direct engine built a slower way than its fast path, and why.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DirectFallback {
    pub target: String,
    pub category: DirectFallbackCategory,
    pub reason: String,
}

/// The fast path a [`DirectFallback`] left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectFallbackCategory {
    /// A Swift target compiled with the implicit module cache after explicit-module planning
    /// failed (`XCLOOM_DIRECT_EXPLICIT_MODULES=1`, experimental).
    ExplicitModules,
    /// A SwiftPM macro built with `swift build` instead of the direct host compiler.
    HostMacro,
    /// A dependency target built by `xcodebuild` (Layer 2 hybrid delegation).
    DelegatedTarget,
}

impl DirectFallbackCategory {
    pub const ALL: [Self; 3] = [
        Self::ExplicitModules,
        Self::HostMacro,
        Self::DelegatedTarget,
    ];

    /// The name-free code [`PerfAudit::finalize`] records for this category.
    pub fn code(self) -> &'static str {
        match self {
            Self::ExplicitModules => "explicit_modules_fallback",
            Self::HostMacro => "host_macro_fallback",
            Self::DelegatedTarget => "delegated_target_fallback",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfAudit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcm: Option<PerfAuditPcm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swift: Option<PerfAuditSwift>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch: Option<PerfAuditDispatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<PerfAuditSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spm: Option<PerfAuditSpm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas: Option<PerfAuditCas>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_upload: Option<PerfAuditAppUpload>,
    /// Codes of the slow paths this build took that a fast path should have covered. Serialized
    /// as `fallbacks`; reports written before the rename say `silly_fallbacks`, which is still
    /// read. The cluster adds the old key back for the control plane (`finish_perf_audit`).
    #[serde(default, alias = "silly_fallbacks")]
    pub fallbacks: Vec<String>,
    /// This build run's Direct engine fallbacks with target and reason, which the local build
    /// report prints as its `fallbacks` array. Not serialized: `perf_audit` leaves the machine
    /// (control plane, observability) and these name tenant targets and carry raw tool errors;
    /// [`Self::finalize`] records one name-free code per category in `fallbacks` instead.
    #[serde(skip)]
    pub direct_fallbacks: Vec<DirectFallback>,
}

impl PerfAuditPcm {
    /// Map a seed attempt to its audit record. `None` means no seed was attempted because the
    /// module cache was already warm.
    pub fn from_seed_outcome(
        outcome: Option<&crate::PrebakedPcmSeedOutcome>,
        deployment_target: &str,
    ) -> Self {
        use crate::PrebakedPcmSeedOutcome as O;
        let (kind, slot_id, reason) = match outcome {
            None | Some(O::AlreadyWarm) => ("warm", None, None),
            Some(O::Seeded {
                source_slot_dir, ..
            }) => (
                "hit",
                source_slot_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(str::to_string),
                None,
            ),
            Some(O::Missed { reason }) if reason == "disabled_by_env" => {
                ("disabled", None, Some(reason.clone()))
            }
            Some(O::Missed { reason }) => ("miss", None, Some(reason.clone())),
        };
        Self {
            outcome: kind.to_string(),
            slot_id,
            reason,
            deployment_target: deployment_target.to_string(),
            prewarm_ms: 0,
            buckets_built: 0,
            primary_buckets_built: None,
            aux_dep_buckets_built: None,
        }
    }

    /// Split `buckets_built` (`total`) into the app target's part and the dependencies' part.
    pub fn record_buckets_built(&mut self, total: usize, primary: Option<usize>) {
        self.buckets_built = total;
        self.primary_buckets_built = primary.map(|p| p.min(total));
        self.aux_dep_buckets_built = self.primary_buckets_built.map(|p| total - p);
    }
}

impl PerfAudit {
    /// Recompute `fallbacks` from the measured sections (sorted, de-duplicated). Direct
    /// fallback codes already in `fallbacks` are kept: `direct_fallbacks` is not serialized, so
    /// a record read back from JSON (the cluster's `finish_perf_audit` merges the worker's
    /// record) has only the codes an earlier `finalize` wrote.
    pub fn finalize(&mut self) {
        let mut codes: BTreeSet<String> = self
            .fallbacks
            .iter()
            .filter(|c| DirectFallbackCategory::ALL.iter().any(|d| d.code() == *c))
            .cloned()
            .collect();
        if let Some(ref pcm) = self.pcm {
            if pcm.outcome == "miss" || pcm.outcome == "disabled" {
                let reason = pcm.reason.as_deref().unwrap_or("unknown");
                codes.insert(format!("pcm_miss:{reason}"));
            }
            // Only the app target's own context counts; reports without the split fall back to
            // the total.
            let primary = pcm.primary_buckets_built.unwrap_or(pcm.buckets_built);
            if pcm.outcome == "hit" && primary > 0 {
                codes.insert("pcm_seed_context_mismatch".to_string());
            }
        }
        if let Some(ref swift) = self.swift {
            for t in &swift.skipped_local_only_targets {
                codes.insert(format!("local_only_unpushed_target:{t}"));
            }
        }
        if let Some(ref spm) = self.spm
            && spm.mode == "cache_hit"
            && spm.xcodebuild_ms.is_some_and(|ms| ms > 0)
        {
            codes.insert("spm_xcodebuild_on_warm_lockfile".to_string());
        }
        if let Some(ref d) = self.dispatch
            && d.mode == "poll"
        {
            codes.insert("dispatch_poll_mode".to_string());
        }
        if let Some(ref up) = self.app_upload
            && up.outcome == "failed"
        {
            let reason = up.reason.as_deref().unwrap_or("unknown");
            codes.insert(format!("app_tree_upload_failed:{reason}"));
        }
        for f in &self.direct_fallbacks {
            codes.insert(f.category.code().to_string());
        }
        self.fallbacks = codes.into_iter().collect();
    }

    pub fn is_empty(&self) -> bool {
        self.pcm.is_none()
            && self.swift.is_none()
            && self.dispatch.is_none()
            && self.source.is_none()
            && self.spm.is_none()
            && self.cas.is_none()
            && self.app_upload.is_none()
            && self.direct_fallbacks.is_empty()
    }
}

#[cfg(test)]
mod tests {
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
            PerfAuditPcm::from_seed_outcome(Some(&PrebakedPcmSeedOutcome::AlreadyWarm), "17.0")
                .outcome,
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
}
