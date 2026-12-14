//! Direct Engine test-suite execution and bundle filter planning.
//!
//! Owns the single canonical production test-bundle runner (`run_direct_bundles_for_test_suite`
//! and `run_direct_test_suite`) along with test identifier normalization and target-alias filter
//! planning. Simulator leasing and StoreKit staging are injected by callers so `xcloom-direct`
//! never depends on `xcloom-sim` in production.

mod filters;
mod runner;
#[cfg(test)]
mod tests;

pub use filters::{
    normalize_test_identifier, normalize_test_identifier_with_target, plan_direct_bundle_filters,
    split_filter_csv, validate_direct_bundle_filter_targets, DirectBundleFilterPlan,
    DirectBundleMeta,
};
pub use runner::{
    direct_test_dyld_paths, run_direct_bundles_for_test_suite, run_direct_test_suite,
    DirectSuiteRun, DirectTestRunOptions, DirectTestRunResult,
};
