use crate::car::CarSummary;
use crate::dead_strip::{DeadStripAudit, MachoDeadStripFacts};
use crate::macho_deep::MachoBinaryAudit;
use crate::reachability::MachoReachabilityGraph;
use crate::symbols::SymbolAttributionSummary;
use crate::thinning::ThinningEstimate;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSizeEntry {
    pub path: String,
    pub category: String,
    pub uncompressed_bytes: u64,
    pub compressed_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub sha256: String,
    pub each_bytes: u64,
    pub wasted_bytes: u64,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ColdStartAudit {
    pub total_static_initializers: usize,
    pub total_objc_nonlazy_load_classes: usize,
    pub total_objc_classes: usize,
    pub embedded_dynamic_libraries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrayInsight {
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub estimated_savings_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrayReport {
    pub target_path: String,
    pub app_name: String,
    pub bundle_id: String,
    pub short_version: String,
    pub build_version: String,
    /// Total install size in bytes (alias of `uncompressed_bytes` for consistent JSON queries).
    #[serde(default)]
    pub total_bytes: u64,
    pub uncompressed_bytes: u64,
    pub compressed_bytes: u64,
    /// `true` when `compressed_bytes` (and the thinned figures derived from it) come from fixed
    /// per-file-type ratios rather than a ZIP's recorded sizes: every target except an `.ipa`.
    #[serde(default)]
    pub compressed_is_estimate: bool,
    /// Estimated download for one iPhone after App Thinning; `None` when it cannot be
    /// estimated (see `thinned_unavailable_reason`).
    pub thinned_compressed_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinning: Option<ThinningEstimate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinned_unavailable_reason: Option<String>,
    pub categories: Vec<(String, u64)>,
    pub binaries: Vec<MachoBinaryAudit>,
    pub asset_catalogs: BTreeMap<String, CarSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_attribution: Option<SymbolAttributionSummary>,
    pub duplicates: Vec<DuplicateGroup>,
    pub cold_start: ColdStartAudit,
    #[serde(default)]
    pub dead_strip: DeadStripAudit,
    pub insights: Vec<XrayInsight>,
    pub top_files: Vec<FileSizeEntry>,
    #[serde(default, skip_serializing)]
    pub all_file_sizes: BTreeMap<String, u64>,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrayDiffReport {
    pub baseline_uncompressed_bytes: u64,
    pub candidate_uncompressed_bytes: u64,
    pub delta_uncompressed_bytes: i64,
    pub delta_uncompressed_pct: f64,
    pub baseline_compressed_bytes: u64,
    pub candidate_compressed_bytes: u64,
    pub delta_compressed_bytes: i64,
    /// Either side's compressed size is an estimate (see [`XrayReport::compressed_is_estimate`]).
    #[serde(default)]
    pub compressed_is_estimate: bool,
    pub baseline_thinned_compressed_bytes: Option<u64>,
    pub candidate_thinned_compressed_bytes: Option<u64>,
    /// `None` when either side has no thinned estimate.
    pub delta_thinned_compressed_bytes: Option<i64>,
    pub baseline_static_initializers: usize,
    pub candidate_static_initializers: usize,
    pub module_deltas: Vec<(String, i64)>,
    pub symbol_deltas: Vec<(String, i64)>,
    pub top_file_deltas: Vec<(String, i64)>,
}

pub(crate) struct AnalyzedItem {
    pub(crate) entry: FileSizeEntry,
    pub(crate) macho: Option<MachoBinaryAudit>,
    pub(crate) car: Option<(String, CarSummary)>,
    /// An `Assets.car` that failed to parse.
    pub(crate) car_parse_failed: bool,
    pub(crate) sym_attr: Option<SymbolAttributionSummary>,
    pub(crate) dead_facts: Option<MachoDeadStripFacts>,
    pub(crate) reach_graph: Option<MachoReachabilityGraph>,
    pub(crate) imported_syms: Option<HashSet<String>>,
    pub(crate) plist_tokens: Option<HashSet<String>>,
}
