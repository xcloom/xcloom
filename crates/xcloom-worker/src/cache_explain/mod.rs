//! Cache-miss attribution for local builds (`xcloom build --local --explain-cache`).
//!
//! Evidence, never guesses:
//! * the `xcodebuild` log: every executed task block, its `Cache hit` / `Cache miss` line and the
//!   cache key printed by `COMPILATION_CACHE_ENABLE_DIAGNOSTIC_REMARKS`, plus the
//!   `-showBuildTimingSummary` table (task-seconds per task type);
//! * the embedded CAS: a Swift/Clang cache key is itself a CAS object whose tree holds the
//!   compiler command line, so the command line behind a miss can be compared argument by
//!   argument with the one behind the previous key of the same task;
//! * a ledger shared by all worktrees of one repository (`cache-explain/<family>.json`) holding
//!   the last key and primary-input digest of every cacheable task, and the last environment
//!   fingerprint of each worktree.
//!
//! A miss that none of the rules can prove is reported as `unknown`, with its share.

mod decoder;
mod direct;
mod explain;
mod ledger;
mod parser;
mod render;
#[cfg(test)]
mod tests;
mod types;

pub use decoder::{
    command_line_delta, is_cas_object_id, mask_cas_object_ids, read_l1_object, KeyDecoder,
};
pub use direct::{
    build_direct_breakdown_attribution, build_direct_breakdown_attribution_with_status,
    build_direct_breakdown_attribution_with_truncation, diff_direct_action_breakdowns,
    diff_single_direct_action, diff_single_direct_action_with_prior_status, direct_ledger_path,
    enrich_direct_cache_report_and_explain, enrich_direct_cache_report_and_explain_with_input,
    DirectActionDiff, DirectActionLedger, DirectBreakdownAttribution, DirectCacheExplainInput,
    DirectLedgerAccess, DirectLedgerLoadStatus, DirectMissField, LedgerUnavailable,
    MAX_DIRECT_LEDGER_ACTIONS, MAX_DIRECT_LEDGER_BYTES, REASON_ACTION_BREAKDOWNS_TRUNCATED,
    REASON_ENV_CHANGED, REASON_LEDGER_UNAVAILABLE, REASON_NORMALIZED_ARGV_CHANGED,
    REASON_PCM_HASH_CHANGED, REASON_SOURCE_INPUTS_CHANGED, REASON_TOOL_VER_CHANGED,
    REASON_UPSTREAM_ABI_CHANGED,
};
pub use explain::{explain, explain_read_only};
pub(crate) use ledger::fast_git_common_dir;
pub use ledger::{
    cache_why_record_path, default_local_cache_base, env_digest, env_digest_normalized,
    filter_report_for_target, ledger_path, repo_family_id, run_cache_why, snapshot_prior_ledger,
    write_cache_why_record, Ledger, LedgerEntry,
};
pub use parser::{parse_xcodebuild_log, primary_source, task_identity, uncacheable_category};
pub use render::{format_human, print_explain_report, priors_fix_notices};
pub use types::{
    sha256_hex, CacheWhyUnavailable, ExplainInputs, ParsedLog, Roots, TaskBlock, TimingRow,
    CACHE_WHY_FILENAME, CACHE_WHY_PRIOR_LEDGER_FILENAME, MAX_DECODED_GROUPS, REASON_ABSOLUTE_PATH,
    REASON_EVICTED, REASON_FIRST_SEEN, REASON_INPUT_CHANGED, REASON_SAME_MODULE_CHANGED,
    REASON_SETTINGS_CHANGED, REASON_UNKNOWN, REASON_UPSTREAM_CHANGED,
};
