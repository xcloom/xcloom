//! Binary size, Mach-O reachability, dead-code, Assets.car, thinning, and startup order-file
//! auditor for Apple `.ipa`, `.xcarchive`, `.app`, and Mach-O artifacts.
//!
//! Owns: artifact ingestion, Mach-O section/symbol/reachability audits, linkmap attribution,
//! App Thinning estimates, startup order-file generation/verification, and PR diff reports.
//! Does not own: building artifacts (`xcloom-direct`) or simulator execution (`xcloom-sim`).
//! Depends on: `xcloom-core`, `xcloom-car`, `xcloom-sym`.

mod analyze;
pub mod arm64;
pub mod car;
pub mod code_size;
pub mod dead_strip;
mod diff;
mod ingest;
mod insights;
pub mod macho_deep;
mod model;
pub mod order_file;
pub mod order_verify;
pub mod reachability;
pub mod report;
mod strip_audit;
pub mod symbols;
pub mod thinning;

#[cfg(test)]
pub(crate) use analyze::sibling_dsym_bundles;
pub use analyze::{
    analyze_target, analyze_target_with_inputs, analyze_target_with_linkmap, XrayInputs,
};
pub use arm64::{
    decode_arm64_stream_targets, decode_arm64_word, Arm64DecodedTarget, Arm64TargetKind,
};
pub use car::AssetKind;
pub use dead_strip::{DeadFunctionEntry, DeadStripAudit, UnusedResourceEntry};
pub use diff::diff_reports;
#[cfg(test)]
pub(crate) use insights::generate_insights;
pub use macho_deep::{
    inspect_macho_deep, inspect_macho_file_build_versions, MachoBinaryAudit,
    MachoSliceBuildVersion, MachoSliceSize, SymtabBreakdown,
};
pub use model::{
    ColdStartAudit, DuplicateGroup, FileSizeEntry, XrayDiffReport, XrayInsight, XrayReport,
};
pub use order_file::{
    generate_startup_order_file, parse_apple_sample_output, profile_process_order,
    resolve_raw_pc_trace, sanitizer_coverage_build_flags, write_order_probe_c,
    LiveSampleOrderOptions, OrderBuildFlags, SampleContext, TracedOrderReport,
    MIN_SAMPLED_ORDER_SYMBOLS, XCLOOM_ORDER_PROBE_C,
};
pub use order_verify::{
    analyze_linkmap_file_order_contribution, analyze_linkmap_order_contribution,
    build_alternating_schedule, classify_linkmap_object, parse_order_file_symbols,
    render_linkmap_leaderboard_markdown, render_order_verify_json, render_order_verify_markdown,
    verify_macho_order_layout, verify_order_file_ab, AbArm, AbRoundMeasurement, AbScheduleStep,
    AbVerifyTarget, HotSymbolContribution, LaunchRusageSample, LinkMapOrderAnalysis,
    MachoOrderLayoutCheck, OrderFileEntry, OrderVerifyOptions, OrderVerifyReport,
    OrderVerifyStatus, PackageLaunchContribution, PackageOwnerKind,
};
pub use reachability::{
    analyze_macho_reachability, evaluate_reachability_graph, extract_macho_reachability_graph,
    MachoReachabilityGraph, ReachabilitySummary,
};
pub use thinning::{ThinningEstimate, THINNING_DEVICE};

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
