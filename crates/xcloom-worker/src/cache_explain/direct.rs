//! Direct Engine `ActionKeyBreakdown` integration for `xcloom cache-why` / `--explain-cache`.
//!
//! Functional core (`diff_direct_action_breakdowns`, `build_direct_breakdown_attribution`) is
//! strictly pure and zero-I/O. Persistence (`DirectActionLedger`) stores bounded per-action
//! breakdowns per repository family so sibling worktrees and consecutive builds attribute Direct
//! CAS misses to exact changed fields (`tool_ver`, `normalized_argv`, `env`, `source_inputs`,
//! `upstream_abi`, `pcm_hash`).

use super::ledger::repo_family_id;
use super::render::advice_with_ledger_status;
use super::types::{REASON_EVICTED, REASON_FIRST_SEEN, REASON_UNKNOWN};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use xcloom_direct::direct_macos::{ActionCacheOutcome, ActionKeyBreakdown, ActionKind};

pub const REASON_TOOL_VER_CHANGED: &str = "tool_ver_changed";
pub const REASON_NORMALIZED_ARGV_CHANGED: &str = "normalized_argv_changed";
pub const REASON_ENV_CHANGED: &str = "env_changed";
pub const REASON_SOURCE_INPUTS_CHANGED: &str = "source_inputs_changed";
pub const REASON_UPSTREAM_ABI_CHANGED: &str = "upstream_abi_changed";
pub const REASON_PCM_HASH_CHANGED: &str = "pcm_hash_changed";
pub const REASON_ACTION_BREAKDOWNS_TRUNCATED: &str = "action_breakdowns_truncated";
pub const REASON_LEDGER_UNAVAILABLE: &str = "ledger_unavailable";

/// Typed reason why no prior [`DirectActionLedger`] could be compared against the current build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerUnavailable {
    /// Untrusted or read-only build intentionally isolated from the shared trusted ledger.
    Isolated,
    /// Prior ledger file existed on disk but could not be read or parsed safely.
    Unreadable(String),
}

impl LedgerUnavailable {
    pub fn detail(&self) -> &str {
        match self {
            Self::Isolated => "isolated",
            Self::Unreadable(reason) => reason.as_str(),
        }
    }
}

/// Upper bound on persisted Direct action breakdowns per repository family ledger.
pub const MAX_DIRECT_LEDGER_ACTIONS: usize = 4096;
/// Upper bound on on-disk Direct action ledger file size (16 MiB).
pub const MAX_DIRECT_LEDGER_BYTES: u64 = 16 * 1024 * 1024;
/// Upper bound on action diffs serialized into one `cache_report`.
const MAX_REPORT_ACTION_DIFFS: usize = 256;
/// Upper bound on characters in a `cache_explain.top_causes[].detail` summary.
const MAX_TOP_CAUSE_DETAIL_CHARS: usize = 300;

/// Structured field-level cause for a Direct Engine CAS miss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectMissField {
    FirstSeen,
    LedgerUnavailable,
    Evicted,
    ToolVer,
    NormalizedArgv,
    Env,
    SourceInputs,
    UpstreamAbi,
    PcmHash,
    DigestOnly,
}

impl DirectMissField {
    pub fn reason_code(self) -> &'static str {
        match self {
            Self::FirstSeen => REASON_FIRST_SEEN,
            Self::LedgerUnavailable => REASON_LEDGER_UNAVAILABLE,
            Self::Evicted => REASON_EVICTED,
            Self::ToolVer => REASON_TOOL_VER_CHANGED,
            Self::NormalizedArgv => REASON_NORMALIZED_ARGV_CHANGED,
            Self::Env => REASON_ENV_CHANGED,
            Self::SourceInputs => REASON_SOURCE_INPUTS_CHANGED,
            Self::UpstreamAbi => REASON_UPSTREAM_ABI_CHANGED,
            Self::PcmHash => REASON_PCM_HASH_CHANGED,
            Self::DigestOnly => REASON_UNKNOWN,
        }
    }

    pub fn field_name(self) -> &'static str {
        match self {
            Self::FirstSeen => "first_seen",
            Self::LedgerUnavailable => "ledger_unavailable",
            Self::Evicted => "evicted",
            Self::ToolVer => "tool_ver",
            Self::NormalizedArgv => "normalized_argv",
            Self::Env => "env",
            Self::SourceInputs => "source_inputs",
            Self::UpstreamAbi => "upstream_abi",
            Self::PcmHash => "pcm_hash",
            Self::DigestOnly => "digest_only",
        }
    }
}

/// Structured per-action diff comparing the current Direct [`ActionKeyBreakdown`] against the
/// prior recorded breakdown for the same `action_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectActionDiff {
    pub action_id: String,
    pub target_name: String,
    pub kind: ActionKind,
    pub outcome: ActionCacheOutcome,
    pub primary_reason: String,
    pub changed_fields: Vec<DirectMissField>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub field_details: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_digest: Option<String>,
    pub curr_digest: String,
}

/// Pure zero-I/O diff of a single key/value map (`source_inputs`, `upstream_abi`, or `env`).
fn summarize_map_diff(
    prev: &BTreeMap<String, String>,
    curr: &BTreeMap<String, String>,
) -> Option<String> {
    if prev == curr {
        return None;
    }
    let mut added: Vec<&str> = Vec::new();
    let mut removed: Vec<&str> = Vec::new();
    let mut changed: Vec<&str> = Vec::new();
    for (k, v) in curr {
        match prev.get(k) {
            None => added.push(k.as_str()),
            Some(pv) if pv != v => changed.push(k.as_str()),
            Some(_) => {}
        }
    }
    for k in prev.keys() {
        if !curr.contains_key(k) {
            removed.push(k.as_str());
        }
    }
    let mut samples: Vec<String> = Vec::new();
    for k in changed.iter().take(2) {
        samples.push(format!("~{k}"));
    }
    for k in added.iter().take(2usize.saturating_sub(samples.len())) {
        samples.push(format!("+{k}"));
    }
    for k in removed.iter().take(2usize.saturating_sub(samples.len())) {
        samples.push(format!("-{k}"));
    }
    let detail = if samples.is_empty() {
        format!("+{} -{} ~{}", added.len(), removed.len(), changed.len())
    } else {
        format!(
            "+{} -{} ~{} ({})",
            added.len(),
            removed.len(),
            changed.len(),
            samples.join(", ")
        )
    };
    Some(detail)
}

/// Pure zero-I/O diff of two normalized argv vectors.
fn summarize_argv_diff(prev: &[String], curr: &[String]) -> Option<String> {
    if prev == curr {
        return None;
    }
    let prev_set: BTreeSet<&str> = prev.iter().map(String::as_str).collect();
    let curr_set: BTreeSet<&str> = curr.iter().map(String::as_str).collect();
    let added: Vec<&str> = curr_set.difference(&prev_set).copied().collect();
    let removed: Vec<&str> = prev_set.difference(&curr_set).copied().collect();
    if added.is_empty() && removed.is_empty() {
        return Some(format!(
            "flag order changed ({} -> {} args)",
            prev.len(),
            curr.len()
        ));
    }
    let mut parts: Vec<String> = Vec::new();
    for a in added.iter().take(2) {
        parts.push(format!("+{a}"));
    }
    for r in removed.iter().take(2) {
        parts.push(format!("-{r}"));
    }
    Some(format!(
        "+{} -{} ({})",
        added.len(),
        removed.len(),
        parts.join(", ")
    ))
}

fn short_hash(h: &str) -> &str {
    h.get(..12).unwrap_or(h)
}

/// Pure zero-I/O comparison between a prior recorded breakdown and the current build's breakdown
/// for one Direct action, honoring an explicit unavailable-ledger state so isolated or unreadable
/// ledgers surface `ledger_unavailable` instead of falsely tagging misses as `first_seen`.
pub fn diff_single_direct_action_with_prior_status(
    prior: Option<&ActionKeyBreakdown>,
    prior_unavailable: Option<&LedgerUnavailable>,
    curr: &ActionKeyBreakdown,
) -> DirectActionDiff {
    let Some(prev) = prior else {
        if let Some(unavail) = prior_unavailable {
            let is_miss = curr.outcome == ActionCacheOutcome::Miss;
            let (primary, changed, mut details) = if is_miss {
                (
                    DirectMissField::LedgerUnavailable.reason_code().to_string(),
                    vec![DirectMissField::LedgerUnavailable],
                    BTreeMap::new(),
                )
            } else {
                ("hit".to_string(), Vec::new(), BTreeMap::new())
            };
            if is_miss {
                details.insert(
                    DirectMissField::LedgerUnavailable.field_name().to_string(),
                    unavail.detail().to_string(),
                );
            }
            return DirectActionDiff {
                action_id: curr.action_id.clone(),
                target_name: curr.target_name.clone(),
                kind: curr.kind,
                outcome: curr.outcome,
                primary_reason: primary,
                changed_fields: changed,
                field_details: details,
                prev_digest: None,
                curr_digest: curr.digest.clone(),
            };
        }
        return DirectActionDiff {
            action_id: curr.action_id.clone(),
            target_name: curr.target_name.clone(),
            kind: curr.kind,
            outcome: curr.outcome,
            primary_reason: DirectMissField::FirstSeen.reason_code().to_string(),
            changed_fields: vec![DirectMissField::FirstSeen],
            field_details: BTreeMap::new(),
            prev_digest: None,
            curr_digest: curr.digest.clone(),
        };
    };

    if prev.digest == curr.digest {
        let is_miss = curr.outcome == ActionCacheOutcome::Miss;
        let changed = if is_miss {
            vec![DirectMissField::Evicted]
        } else {
            Vec::new()
        };
        let primary = if is_miss {
            DirectMissField::Evicted.reason_code().to_string()
        } else {
            "hit".to_string()
        };
        return DirectActionDiff {
            action_id: curr.action_id.clone(),
            target_name: curr.target_name.clone(),
            kind: curr.kind,
            outcome: curr.outcome,
            primary_reason: primary,
            changed_fields: changed,
            field_details: BTreeMap::new(),
            prev_digest: Some(prev.digest.clone()),
            curr_digest: curr.digest.clone(),
        };
    }

    let mut changed_fields: Vec<DirectMissField> = Vec::new();
    let mut field_details: BTreeMap<String, String> = BTreeMap::new();

    if prev.tool_ver != curr.tool_ver {
        changed_fields.push(DirectMissField::ToolVer);
        field_details.insert(
            DirectMissField::ToolVer.field_name().to_string(),
            format!("{} -> {}", prev.tool_ver, curr.tool_ver),
        );
    }
    if let Some(d) = summarize_argv_diff(&prev.normalized_argv, &curr.normalized_argv) {
        changed_fields.push(DirectMissField::NormalizedArgv);
        field_details.insert(DirectMissField::NormalizedArgv.field_name().to_string(), d);
    }
    if let Some(d) = summarize_map_diff(&prev.env, &curr.env) {
        changed_fields.push(DirectMissField::Env);
        field_details.insert(DirectMissField::Env.field_name().to_string(), d);
    }
    if let Some(d) = summarize_map_diff(&prev.upstream_abi, &curr.upstream_abi) {
        changed_fields.push(DirectMissField::UpstreamAbi);
        field_details.insert(DirectMissField::UpstreamAbi.field_name().to_string(), d);
    }
    if let Some(d) = summarize_map_diff(&prev.source_inputs, &curr.source_inputs) {
        changed_fields.push(DirectMissField::SourceInputs);
        field_details.insert(DirectMissField::SourceInputs.field_name().to_string(), d);
    }
    // Check `pcm_hash` AFTER `upstream_abi` and `source_inputs` so a `None -> Some(_)` transition
    // (e.g. implicit hit -> explicit miss) never outranks an actual source or upstream ABI edit.
    if prev.pcm_hash != curr.pcm_hash {
        changed_fields.push(DirectMissField::PcmHash);
        let prev_s = prev.pcm_hash.as_deref().map(short_hash).unwrap_or("none");
        let curr_s = curr.pcm_hash.as_deref().map(short_hash).unwrap_or("none");
        field_details.insert(
            DirectMissField::PcmHash.field_name().to_string(),
            format!("{prev_s} -> {curr_s}"),
        );
    }

    if changed_fields.is_empty() {
        changed_fields.push(DirectMissField::DigestOnly);
    }
    let primary_reason = changed_fields[0].reason_code().to_string();

    DirectActionDiff {
        action_id: curr.action_id.clone(),
        target_name: curr.target_name.clone(),
        kind: curr.kind,
        outcome: curr.outcome,
        primary_reason,
        changed_fields,
        field_details,
        prev_digest: Some(prev.digest.clone()),
        curr_digest: curr.digest.clone(),
    }
}

/// Pure zero-I/O comparison between a prior recorded breakdown and the current build's breakdown
/// for one Direct action (assuming the prior ledger loaded cleanly or did not exist yet).
pub fn diff_single_direct_action(
    prior: Option<&ActionKeyBreakdown>,
    curr: &ActionKeyBreakdown,
) -> DirectActionDiff {
    diff_single_direct_action_with_prior_status(prior, None, curr)
}

/// Pure zero-I/O diff over all breakdowns emitted by a Direct Engine build.
pub fn diff_direct_action_breakdowns(
    prior: &BTreeMap<String, ActionKeyBreakdown>,
    current: &[ActionKeyBreakdown],
) -> Vec<DirectActionDiff> {
    current
        .iter()
        .map(|curr| diff_single_direct_action(prior.get(&curr.action_id), curr))
        .collect()
}

/// Pure structured attribution output ready to merge into `cache_report` and `cache_explain`.
#[derive(Debug, Clone)]
pub struct DirectBreakdownAttribution {
    pub reasons: Vec<Value>,
    pub by_target: Value,
    pub action_diffs: Vec<Value>,
    pub top_causes: Vec<Value>,
    pub keys_compared: u64,
    pub unknown_share: f64,
    pub attributed_misses: u64,
}

fn format_diff_example(diff: &DirectActionDiff) -> String {
    let primary_field = diff
        .changed_fields
        .first()
        .map(|f| f.field_name())
        .unwrap_or("unknown");
    if let Some(detail) = diff.field_details.get(primary_field) {
        format!("{} ({primary_field}: {detail})", diff.action_id)
    } else {
        diff.action_id.clone()
    }
}

/// Pure zero-I/O aggregation of Direct Engine `ActionKeyBreakdown` diffs into `cache_report`
/// (`reasons`, `by_target`, `action_diffs`, `keys_compared`, `unknown_share`) and
/// `cache_explain` (`top_causes`).
///
/// `truncated_count` is the number of miss breakdowns dropped when the per-build 2048-entry cap
/// was reached. `residual_reason` specifies the truthful fallback bucket (`"direct_cas_miss"` when
/// compile tasks ran outside the Swift/Clang/Link ActionPlan, or `"direct_non_compile_miss"` when
/// zero compile tasks ran). When `prior_unavailable` is `Some(_)`, misses are attributed to
/// `ledger_unavailable` rather than `first_seen`.
pub fn build_direct_breakdown_attribution_with_status(
    prior: &BTreeMap<String, ActionKeyBreakdown>,
    prior_unavailable: Option<&LedgerUnavailable>,
    current: &[ActionKeyBreakdown],
    total_misses: u64,
    truncated_count: u64,
    residual_reason: Option<&str>,
) -> DirectBreakdownAttribution {
    let diffs: Vec<DirectActionDiff> = current
        .iter()
        .map(|curr| {
            diff_single_direct_action_with_prior_status(
                prior.get(&curr.action_id),
                prior_unavailable,
                curr,
            )
        })
        .collect();

    #[derive(Default)]
    struct ReasonAgg {
        count: u64,
        examples: Vec<String>,
    }

    #[derive(Default)]
    struct TargetAgg {
        hits: u64,
        misses: u64,
        unknown_misses: u64,
        reasons: BTreeMap<String, ReasonAgg>,
    }

    let mut global_reasons: BTreeMap<String, ReasonAgg> = BTreeMap::new();
    let mut per_target: BTreeMap<String, TargetAgg> = BTreeMap::new();
    let mut miss_diffs_json: Vec<Value> = Vec::new();
    let mut keys_compared: u64 = 0;
    let mut attributed_misses: u64 = 0;
    let mut unknown_misses: u64 = 0;

    for diff in &diffs {
        if diff.prev_digest.is_some() {
            keys_compared += 1;
        }
        let t_agg = per_target.entry(diff.target_name.clone()).or_default();
        match diff.outcome {
            ActionCacheOutcome::Hit => {
                t_agg.hits += 1;
            }
            ActionCacheOutcome::Miss => {
                t_agg.misses += 1;
                attributed_misses += 1;
                if diff.primary_reason == REASON_UNKNOWN
                    || diff.primary_reason == REASON_LEDGER_UNAVAILABLE
                {
                    unknown_misses += 1;
                    t_agg.unknown_misses += 1;
                }
                let ex = format_diff_example(diff);
                let g_entry = global_reasons
                    .entry(diff.primary_reason.clone())
                    .or_default();
                g_entry.count += 1;
                if g_entry.examples.len() < 5 && !g_entry.examples.contains(&ex) {
                    g_entry.examples.push(ex.clone());
                }
                let t_reason = t_agg
                    .reasons
                    .entry(diff.primary_reason.clone())
                    .or_default();
                t_reason.count += 1;
                if t_reason.examples.len() < 5 && !t_reason.examples.contains(&ex) {
                    t_reason.examples.push(ex);
                }
                if miss_diffs_json.len() < MAX_REPORT_ACTION_DIFFS
                    && let Ok(v) = serde_json::to_value(diff)
                {
                    miss_diffs_json.push(v);
                }
            }
            ActionCacheOutcome::Planned => {}
        }
    }

    // Surface buffer truncation explicitly and preserve truthful residual miss buckets so the sum
    // of reason counts always matches `total_misses` without misattributing truncated compiles or
    // unrecorded targets to non-compile/resource actions.
    let remaining_after_attributed = total_misses.saturating_sub(attributed_misses);
    let truncated_unattributed = if truncated_count > 0 && remaining_after_attributed > 0 {
        let count = truncated_count.min(remaining_after_attributed);
        let entry = global_reasons
            .entry(REASON_ACTION_BREAKDOWNS_TRUNCATED.to_string())
            .or_default();
        entry.count += count;
        entry.examples.push(format!(
            "{truncated_count} action breakdown(s) omitted after reaching the 2048-action cap"
        ));
        count
    } else {
        0
    };
    let residual_misses = remaining_after_attributed.saturating_sub(truncated_unattributed);
    if residual_misses > 0 {
        let (code, example) = match residual_reason {
            Some("direct_cas_miss") => (
                "direct_cas_miss",
                format!(
                    "{residual_misses} direct CAS action(s) outside the Swift/Clang/Link ActionPlan missed local cache"
                ),
            ),
            _ => (
                "direct_non_compile_miss",
                format!(
                    "{residual_misses} non-compile/resource/signing action(s) missed direct CAS"
                ),
            ),
        };
        let entry = global_reasons.entry(code.to_string()).or_default();
        entry.count += residual_misses;
        entry.examples.push(example);
    }

    let mut ordered_reasons: Vec<(String, ReasonAgg)> = global_reasons.into_iter().collect();
    ordered_reasons.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));

    let reasons: Vec<Value> = ordered_reasons
        .iter()
        .map(|(reason, agg)| {
            json!({
                "reason": reason,
                "count": agg.count,
                "advice": advice_with_ledger_status(reason, prior_unavailable),
                "examples": agg.examples,
            })
        })
        .collect();

    let top_causes: Vec<Value> = ordered_reasons
        .iter()
        .map(|(reason, agg)| {
            let mut cause = json!({
                "reason": reason,
                "tasks": agg.count,
            });
            let detail: String = agg
                .examples
                .join("; ")
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_TOP_CAUSE_DETAIL_CHARS)
                .collect();
            if !detail.trim().is_empty() {
                cause["detail"] = json!(detail.trim());
            }
            cause
        })
        .collect();

    let mut by_target_map = serde_json::Map::new();
    for (target, agg) in per_target {
        let mut t_reasons: Vec<(String, ReasonAgg)> = agg.reasons.into_iter().collect();
        t_reasons.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));
        let t_reasons_json: Vec<Value> = t_reasons
            .into_iter()
            .map(|(r, ra)| {
                json!({
                    "reason": r,
                    "count": ra.count,
                    "advice": advice_with_ledger_status(&r, prior_unavailable),
                    "examples": ra.examples,
                })
            })
            .collect();
        let t_unknown = if agg.misses > 0 {
            agg.unknown_misses as f64 / agg.misses as f64
        } else {
            0.0
        };
        by_target_map.insert(
            target,
            json!({
                "engine": "direct",
                "hits": agg.hits,
                "misses": agg.misses,
                "cacheable_tasks": agg.hits + agg.misses,
                "unknown_share": t_unknown,
                "reasons": t_reasons_json,
            }),
        );
    }

    let denom = total_misses.max(attributed_misses);
    let unknown_share = if denom > 0 {
        unknown_misses as f64 / denom as f64
    } else {
        0.0
    };

    DirectBreakdownAttribution {
        reasons,
        by_target: Value::Object(by_target_map),
        action_diffs: miss_diffs_json,
        top_causes,
        keys_compared,
        unknown_share,
        attributed_misses,
    }
}

/// Convenience wrapper when prior ledger status is healthy or missing.
pub fn build_direct_breakdown_attribution_with_truncation(
    prior: &BTreeMap<String, ActionKeyBreakdown>,
    current: &[ActionKeyBreakdown],
    total_misses: u64,
    truncated_count: u64,
    residual_reason: Option<&str>,
) -> DirectBreakdownAttribution {
    build_direct_breakdown_attribution_with_status(
        prior,
        None,
        current,
        total_misses,
        truncated_count,
        residual_reason,
    )
}

/// Convenience wrapper for callers with zero breakdown truncation.
pub fn build_direct_breakdown_attribution(
    prior: &BTreeMap<String, ActionKeyBreakdown>,
    current: &[ActionKeyBreakdown],
    total_misses: u64,
) -> DirectBreakdownAttribution {
    build_direct_breakdown_attribution_with_truncation(prior, current, total_misses, 0, None)
}

/// Explicit load outcome for [`DirectActionLedger`] so callers distinguish a fresh absent ledger
/// (`Missing` -> `first_seen`) from an isolated (untrusted/read-only), unreadable, oversized,
/// symlinked, or corrupt ledger (`Unavailable` -> `ledger_unavailable`).
#[derive(Debug, Clone)]
pub enum DirectLedgerLoadStatus {
    Loaded(DirectActionLedger),
    Missing,
    Unavailable(LedgerUnavailable),
}

/// Bounded per-repository-family ledger storing the most recent Direct Engine
/// [`ActionKeyBreakdown`] per `action_id` for cross-worktree and consecutive-build miss diffing.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectActionLedger {
    #[serde(default)]
    pub actions: BTreeMap<String, ActionKeyBreakdown>,
}

impl DirectActionLedger {
    /// Load a Direct action ledger with a custom byte cap, returning an explicit
    /// [`DirectLedgerLoadStatus`] distinguishing absent files from symlinks, FIFOs, directories,
    /// oversized files (`> max_bytes`), and corrupt JSON.
    pub fn load_status_with_limit(path: &Path, max_bytes: u64) -> DirectLedgerLoadStatus {
        use xcloom_core::fs_safe::{read_bounded_regular_bytes, BoundedReadError};
        let unreadable =
            |msg: String| DirectLedgerLoadStatus::Unavailable(LedgerUnavailable::Unreadable(msg));
        match read_bounded_regular_bytes(path, max_bytes, None) {
            Ok(bytes) => match serde_json::from_slice::<Self>(&bytes) {
                Ok(ledger) => DirectLedgerLoadStatus::Loaded(ledger),
                Err(err) => unreadable(format!("corrupt JSON in direct action ledger: {err}")),
            },
            Err(BoundedReadError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                DirectLedgerLoadStatus::Missing
            }
            Err(BoundedReadError::TooLarge { observed, limit }) => {
                let obs = observed
                    .map(|n| format!("{n} bytes"))
                    .unwrap_or_else(|| "over limit".to_string());
                unreadable(format!(
                    "direct action ledger exceeds {limit}-byte limit ({obs})"
                ))
            }
            Err(BoundedReadError::Symlink) => {
                unreadable("direct action ledger is a symlink (refused)".to_string())
            }
            Err(BoundedReadError::Directory) => {
                unreadable("direct action ledger path is a directory (refused)".to_string())
            }
            Err(BoundedReadError::NotRegularFile) => {
                unreadable("direct action ledger is not a regular file (refused)".to_string())
            }
            Err(BoundedReadError::ChangedDuringRead) => {
                unreadable("direct action ledger changed concurrently while reading".to_string())
            }
            Err(BoundedReadError::OutsideRoot) => {
                unreadable("direct action ledger resolves outside allowed root".to_string())
            }
            Err(BoundedReadError::Io(err)) => {
                unreadable(format!("I/O error reading direct action ledger: {err}"))
            }
        }
    }

    pub fn load_status(path: &Path) -> DirectLedgerLoadStatus {
        Self::load_status_with_limit(path, MAX_DIRECT_LEDGER_BYTES)
    }

    /// Load a Direct action ledger with a custom byte cap, returning an empty ledger when absent
    /// or unreadable. Prefer [`Self::load_status_with_limit`] when attributing misses.
    pub fn load_with_limit(path: &Path, max_bytes: u64) -> Self {
        match Self::load_status_with_limit(path, max_bytes) {
            DirectLedgerLoadStatus::Loaded(ledger) => ledger,
            DirectLedgerLoadStatus::Missing | DirectLedgerLoadStatus::Unavailable(_) => {
                Self::default()
            }
        }
    }

    pub fn load(path: &Path) -> Self {
        Self::load_with_limit(path, MAX_DIRECT_LEDGER_BYTES)
    }

    /// Merge `breakdowns` into the on-disk ledger under an exclusive lock, preserving prior
    /// explicit-module `pcm_hash` across cache hits, enforcing BOTH `max_actions` and `max_bytes`
    /// symmetrically before persisting (evicting stale prior keys first, then non-miss entries,
    /// then remaining entries), and persisting atomically with durability sync.
    pub fn store_merged_with_limits(
        path: &Path,
        breakdowns: &[ActionKeyBreakdown],
        max_actions: usize,
        max_bytes: u64,
    ) -> Result<()> {
        if breakdowns.is_empty() {
            return Ok(());
        }
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to overwrite symlinked direct action ledger '{}'",
                    path.display()
                );
            }
            if !meta.file_type().is_file() {
                bail!(
                    "refusing to overwrite non-regular direct action ledger '{}'",
                    path.display()
                );
            }
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let lock_path = path.with_extension("lock");
        let Some(_lock) = crate::worktree_cache::ActivityLock::exclusive_blocking(&lock_path)
        else {
            bail!(
                "failed to acquire exclusive lock '{}' for direct action ledger",
                lock_path.display()
            );
        };
        let mut disk = Self::load_with_limit(path, max_bytes);
        for b in breakdowns {
            let mut merged = b.clone();
            // Whole-target CAS hits do not re-run `-scan-dependencies`, so their runtime breakdown
            // carries `pcm_hash = None`. Preserve the prior explicit-module `pcm_hash` when the
            // digest is unchanged so a subsequent source-edit miss is not misattributed to
            // `pcm_hash_changed`.
            if merged.outcome == ActionCacheOutcome::Hit
                && merged.pcm_hash.is_none()
                && let Some(prev) = disk.actions.get(&merged.action_id)
                && prev.digest == merged.digest
                && prev.pcm_hash.is_some()
            {
                merged.pcm_hash = prev.pcm_hash.clone();
            }
            disk.actions.insert(merged.action_id.clone(), merged);
        }
        let current_ids: BTreeSet<&str> = breakdowns.iter().map(|b| b.action_id.as_str()).collect();
        let evict_n = |disk: &mut DirectActionLedger, mut count: usize| {
            if count == 0 {
                return;
            }
            let stale_keys: Vec<String> = disk
                .actions
                .keys()
                .filter(|k| !current_ids.contains(k.as_str()))
                .take(count)
                .cloned()
                .collect();
            for k in stale_keys {
                disk.actions.remove(&k);
                count = count.saturating_sub(1);
            }
            if count > 0 {
                let non_miss_keys: Vec<String> = disk
                    .actions
                    .iter()
                    .filter(|(_, b)| b.outcome != ActionCacheOutcome::Miss)
                    .map(|(k, _)| k.clone())
                    .take(count)
                    .collect();
                for k in non_miss_keys {
                    disk.actions.remove(&k);
                    count = count.saturating_sub(1);
                }
            }
            while count > 0 {
                let Some(first_key) = disk.actions.keys().next().cloned() else {
                    break;
                };
                disk.actions.remove(&first_key);
                count -= 1;
            }
        };
        if disk.actions.len() > max_actions {
            let excess = disk.actions.len() - max_actions;
            evict_n(&mut disk, excess);
        }
        let mut payload = serde_json::to_vec(&disk)?;
        while payload.len() as u64 > max_bytes && !disk.actions.is_empty() {
            let excess_bytes = (payload.len() as u64 - max_bytes) as usize;
            let avg_entry_bytes = (payload.len() / disk.actions.len()).max(1);
            let to_drop = excess_bytes.div_ceil(avg_entry_bytes).max(1);
            evict_n(&mut disk, to_drop);
            payload = serde_json::to_vec(&disk)?;
        }
        if payload.len() as u64 > max_bytes {
            bail!(
                "direct action ledger empty payload ({} bytes) exceeds byte budget ({} bytes)",
                payload.len(),
                max_bytes
            );
        }
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.write_all(&payload)?;
        xcloom_core::fs_safe::sync_to_disk(tmp.as_file())?;
        tmp.persist(path).map_err(|e| e.error)?;
        Ok(())
    }

    pub fn store_merged(path: &Path, breakdowns: &[ActionKeyBreakdown]) -> Result<()> {
        Self::store_merged_with_limits(
            path,
            breakdowns,
            MAX_DIRECT_LEDGER_ACTIONS,
            MAX_DIRECT_LEDGER_BYTES,
        )
    }
}

pub fn direct_ledger_path(cache_base: &Path, family: &str) -> PathBuf {
    cache_base
        .join("cache-explain")
        .join(format!("{family}-direct.json"))
}

/// How [`enrich_direct_cache_report_and_explain_with_input`] interacts with
/// `<cache_base>/cache-explain/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectLedgerAccess {
    /// Trusted writable build: load prior entries and persist merged ledger updates.
    ReadWrite,
    /// Untrusted or read-only build: neither read nor write `<cache_base>/cache-explain/`,
    /// preventing trusted flags from leaking into untrusted reports and preventing untrusted
    /// mutations of the shared ledger. Misses are attributed to `ledger_unavailable` (`"isolated"`).
    Isolated,
}

/// Inputs for attributing Direct Engine cache misses against the repository's prior action ledger.
pub struct DirectCacheExplainInput<'a> {
    pub cache_base: &'a Path,
    pub worktree: &'a Path,
    pub breakdowns: &'a [ActionKeyBreakdown],
    pub total_misses: u64,
    pub truncated_count: u64,
    pub ledger_access: DirectLedgerAccess,
}

/// Attribute Direct Engine cache misses against the repository's prior action ledger, merge the
/// structured reasons, per-target breakdown, and top causes into `cache_report` / `cache_explain`,
/// and persist the updated ledger only when `inp.ledger_access == DirectLedgerAccess::ReadWrite`.
pub fn enrich_direct_cache_report_and_explain_with_input(
    inp: &DirectCacheExplainInput<'_>,
    cache_report: &mut Value,
    cache_explain: Option<&mut Value>,
) {
    if inp.breakdowns.is_empty() && inp.truncated_count == 0 {
        return;
    }
    let residual_reason = cache_report
        .get("reasons")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|r| r.get("reason"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            cache_report
                .get("tasks_compiled")
                .and_then(Value::as_u64)
                .map(|c| {
                    if c > 0 {
                        "direct_cas_miss".to_string()
                    } else {
                        "direct_non_compile_miss".to_string()
                    }
                })
        });
    let empty_actions = BTreeMap::new();
    let (lpath, load_status) = match inp.ledger_access {
        DirectLedgerAccess::ReadWrite => {
            let family = repo_family_id(inp.worktree);
            let path = direct_ledger_path(inp.cache_base, &family);
            let status = DirectActionLedger::load_status(&path);
            (Some(path), status)
        }
        DirectLedgerAccess::Isolated => (
            None,
            DirectLedgerLoadStatus::Unavailable(LedgerUnavailable::Isolated),
        ),
    };
    let (prior_actions, prior_unavailable) = match &load_status {
        DirectLedgerLoadStatus::Loaded(prior) => (&prior.actions, None),
        DirectLedgerLoadStatus::Missing => (&empty_actions, None),
        DirectLedgerLoadStatus::Unavailable(reason) => (&empty_actions, Some(reason)),
    };
    let attr = build_direct_breakdown_attribution_with_status(
        prior_actions,
        prior_unavailable,
        inp.breakdowns,
        inp.total_misses,
        inp.truncated_count,
        residual_reason.as_deref(),
    );

    if let Some(obj) = cache_report.as_object_mut() {
        obj.insert("reasons".into(), Value::Array(attr.reasons));
        obj.insert("by_target".into(), attr.by_target);
        obj.insert("action_diffs".into(), Value::Array(attr.action_diffs));
        obj.insert("keys_compared".into(), json!(attr.keys_compared));
        obj.insert("unknown_share".into(), json!(attr.unknown_share));
        obj.insert("attributed_misses".into(), json!(attr.attributed_misses));
        if inp.truncated_count > 0 {
            obj.insert(
                "action_breakdowns_truncated".into(),
                json!(inp.truncated_count),
            );
        }
    }
    if let Some(explain) = cache_explain
        && let Some(obj) = explain.as_object_mut()
        && !attr.top_causes.is_empty()
    {
        obj.insert("top_causes".into(), Value::Array(attr.top_causes));
    }
    if let Some(path) = lpath {
        let _ = DirectActionLedger::store_merged(&path, inp.breakdowns);
    }
}

/// Convenience wrapper for trusted callers with zero breakdown truncation.
pub fn enrich_direct_cache_report_and_explain(
    cache_base: &Path,
    worktree: &Path,
    breakdowns: &[ActionKeyBreakdown],
    total_misses: u64,
    cache_report: &mut Value,
    cache_explain: Option<&mut Value>,
) {
    enrich_direct_cache_report_and_explain_with_input(
        &DirectCacheExplainInput {
            cache_base,
            worktree,
            breakdowns,
            total_misses,
            truncated_count: 0,
            ledger_access: DirectLedgerAccess::ReadWrite,
        },
        cache_report,
        cache_explain,
    );
}
