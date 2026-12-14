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
#[path = "perf_audit_tests.rs"]
mod tests;
