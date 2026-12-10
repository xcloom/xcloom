//! Shared plain-old-data types for Direct Engine parity inspection and fallback reporting.
//!
//! Hosted in `xcloom-core` so `xcloom-pack::verify_parity` and `xcloom-direct` operate directly
//! on the concrete types without generic bridge traits or cyclic crate dependencies.

use serde::{Deserialize, Serialize};

/// Canonical 5-bucket Direct Engine setting ownership classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SettingOwnershipBucket {
    Modeled,
    Indirect,
    NoProductEffect,
    Guarded,
    Unmodeled,
}

/// One target build setting classified by Direct Engine ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingOwnershipEntry {
    pub target: String,
    pub setting: String,
    pub value: String,
    pub ownership: SettingOwnershipBucket,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xcspec_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub triggers_fallback: bool,
}

/// Aggregate counts across the 5 setting ownership buckets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingOwnershipCounts {
    pub modeled: usize,
    pub indirect: usize,
    pub no_product_effect: usize,
    pub guarded: usize,
    pub unmodeled: usize,
}

impl SettingOwnershipCounts {
    pub fn record(&mut self, bucket: SettingOwnershipBucket) {
        match bucket {
            SettingOwnershipBucket::Modeled => self.modeled += 1,
            SettingOwnershipBucket::Indirect => self.indirect += 1,
            SettingOwnershipBucket::NoProductEffect => self.no_product_effect += 1,
            SettingOwnershipBucket::Guarded => self.guarded += 1,
            SettingOwnershipBucket::Unmodeled => self.unmodeled += 1,
        }
    }

    pub fn total(&self) -> usize {
        self.modeled + self.indirect + self.no_product_effect + self.guarded + self.unmodeled
    }
}

/// Xcode `.xcspec` option type and allowed enumeration values used by `--redact-report`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcspecOptionTypeInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub option_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
}

/// Exhaustive 3-category PR attribution telling coding agents where a Direct Engine fallback fix
/// belongs.
///
/// Single source of truth consumed by `xcloom verify parity`, `xcloom build --dry-run --json`,
/// preflight diagnostics, and `skills/xcloom/references/build-and-cluster.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackAttribution {
    /// Missing Apple-spec coverage, Xcode `.xcspec` drift, or Direct Engine gap: fix in XCLoom.
    XcloomPr,
    /// Declarative `.xcloom.json` or CLI onboarding choice (scheme/workspace selection,
    /// `project_generator`, `workspace_root`, signing inputs, or explicit `xcodebuild` policy):
    /// fix in a thin `.xcloom.json` PR in the app repository.
    AppXcloomJsonPr,
    /// Repo-private side-effect script, external build system, CocoaPods bootstrap, missing host
    /// Xcode component, or `--untrusted-pr` script restriction: stays documented and run in the
    /// app repository outside XCLoom.
    AppRepoDocs,
}

impl FallbackAttribution {
    pub const ALL: [Self; 3] = [Self::XcloomPr, Self::AppXcloomJsonPr, Self::AppRepoDocs];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XcloomPr => "xcloom_pr",
            Self::AppXcloomJsonPr => "app_xcloom_json_pr",
            Self::AppRepoDocs => "app_repo_docs",
        }
    }
}

/// Structured fallback entry emitted in `fallbacks[]` JSON reports (`verify parity`,
/// `build --dry-run --json`, and Direct preflight reports).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StructuredFallback {
    pub code: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub reason: String,
    pub attribution: FallbackAttribution,
    pub owner_action: String,
}
