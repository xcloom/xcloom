//! Selective test targeting (`--affected`), prior-failure re-runs (`--only-failed`),
//! honest flake retries (`--retry-flakes`), and durable per-selection test history for
//! `xcloom test` and MCP `xcloom_test`.

mod affected_scope;
mod filters;
mod git_affected;
mod log_parse;
mod mcp_args;
mod report;
mod run;
mod test_dry_run;
mod xcodebuild_args;

pub(crate) use affected_scope::AffectedSelection;
pub(crate) use filters::{
    effective_direct_filter_specs, effective_runner_filters, format_swiftpm_filter_arg,
    format_xcodebuild_filter_args,
};
#[cfg(test)]
pub(crate) use filters::{
    intersect_affected_and_user_filters, resolve_filter_token, resolve_user_filters,
    zero_tests_selected_message, FilterTokenResolution,
};
pub(crate) use git_affected::swift_testing_index_for_repo;
#[cfg(test)]
pub(crate) use git_affected::{rebase_changed_files, scheme_testable_names};
#[cfg(test)]
pub(crate) use log_parse::parse_test_pass_result;
pub(crate) use log_parse::{
    append_issue_detail, parse_test_pass_result_with_meta, RunnerLogContext,
};
pub(crate) use mcp_args::test_args_from_mcp;
pub(crate) use report::render_test_human_report;
#[cfg(test)]
pub(crate) use report::{apply_slim_suspect_report, flake_status_banner};
pub(crate) use run::execute_test_with_extras;
#[cfg(test)]
use run::{
    build_stock_rerun_args, format_simulator_identity, merge_retry_failures, record_pass_failures,
    report_ran_in_slim_mode, runner_reported_unknown_test_target, EarlierPassProblems,
};
pub(crate) use xcloom_direct::normalize_test_identifier_with_target;
#[cfg(test)]
use xcloom_direct::{
    plan_direct_bundle_filters, validate_direct_bundle_filter_targets, DirectBundleFilterPlan,
    DirectBundleMeta,
};
pub(crate) use xcodebuild_args::{
    build_xcodebuild_build_for_testing_args, build_xcodebuild_test_args,
    build_xcodebuild_test_without_building_args,
};

use anyhow::{bail, Result};
use std::path::PathBuf;

/// Upper bound on `--retry-flakes` / MCP `retry_flakes` retries (`0..=10`).
pub(crate) const MAX_RETRY_FLAKES: u32 = 10;

/// Enforce the `0..=10` retry bound shared by CLI and MCP `xcloom_test`.
pub(crate) fn validate_retry_flakes(n: u32) -> Result<u32> {
    if n > MAX_RETRY_FLAKES {
        bail!("retry_flakes must be between 0 and {MAX_RETRY_FLAKES} (got {n})");
    }
    Ok(n)
}

/// Resolve the XCLoom local cache base directory (see [`xcloom_core::cache_root::cache_root`]).
pub(crate) fn resolve_test_cache_base() -> PathBuf {
    xcloom_core::cache_root::cache_root()
}

/// A diagnostic about the test run as a whole (no source location).
pub(crate) fn test_level_diagnostic(
    severity: &str,
    message: String,
) -> xcloom_core::diagnostics::CompilerDiagnostic {
    xcloom_core::diagnostics::CompilerDiagnostic {
        severity: severity.to_string(),
        file: None,
        line: None,
        column: None,
        message,
        snippet: None,
    }
}

#[cfg(test)]
mod filter_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod issue_detail_tests;
