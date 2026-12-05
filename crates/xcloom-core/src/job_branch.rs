//! Branch scope of a remote build, used to key per-branch caches (SwiftPM checkouts and bare
//! repositories) the same way on the worker and on the control plane.
//!
//! A remote job's `ref` is usually the commit SHA the CLI scanned, so a cache keyed on it gets a
//! new namespace on every commit and never hits. The branch name the CLI records in
//! `extra.branch` (from `git rev-parse --abbrev-ref HEAD`, `GITHUB_HEAD_REF`, or
//! `GITHUB_REF_NAME`) is stable across commits and is used instead.

use serde_json::Value;

/// Default-branch decision and stable scope key for one remote build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheBranchScope {
    /// True when the build may use the repository-wide `default` cache namespace.
    pub is_default_branch: bool,
    /// Value a non-default namespace is derived from: the branch name when known, else the raw
    /// `ref` (commit SHA, `HEAD`, `refs/pull/<n>/merge`), else `"branch"`.
    pub scope_ref: String,
}

/// Branch name for a job, from `extra.branch`, else from `git_ref` when it names a branch
/// (`main`, `refs/heads/feature`). Values that are not branch names are skipped in both places:
/// `HEAD`, commit SHAs, the CLI's synthetic `<sha>-dirty-<hash>` and `tree-<hash>` refs, and
/// non-branch refs such as `refs/pull/<n>/merge` or `refs/tags/<t>`.
pub fn job_branch_name(git_ref: &str, extra: &Value) -> Option<String> {
    extra
        .get("branch")
        .and_then(Value::as_str)
        .and_then(branch_from_ref)
        .or_else(|| branch_from_ref(git_ref))
}

fn branch_from_ref(raw: &str) -> Option<String> {
    let r = raw.trim();
    if r.is_empty()
        || r == "HEAD"
        || is_commit_or_synthetic_ref(r)
        || (r.starts_with("refs/") && !r.starts_with("refs/heads/"))
    {
        return None;
    }
    Some(normalize_branch(r)).filter(|b| !b.is_empty())
}

/// Resolve the cache branch scope for a job. `connected_default_branch` is the repository's
/// default branch when the control plane knows it (GitHub connected repo); it overrides
/// `extra.is_default_branch` and the `main`/`master` name heuristic.
pub fn cache_branch_scope(
    git_ref: &str,
    extra: &Value,
    connected_default_branch: Option<&str>,
) -> CacheBranchScope {
    let trimmed_ref = git_ref.trim();
    let is_pr_ref = trimmed_ref.starts_with("refs/pull/")
        || extra
            .get("branch")
            .and_then(Value::as_str)
            .is_some_and(|b| b.trim().starts_with("refs/pull/"))
        || extra
            .get("pr_number")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0);
    let branch = job_branch_name(git_ref, extra);
    let connected = connected_default_branch
        .map(normalize_branch)
        .filter(|s| !s.is_empty());
    let is_default_branch = if let Some(def) = connected {
        !is_pr_ref && branch.as_deref() == Some(def.as_str())
    } else if is_pr_ref {
        false
    } else if let Some(flag) = extra.get("is_default_branch").and_then(Value::as_bool) {
        flag
    } else {
        match branch.as_deref() {
            Some(b) => matches!(b, "main" | "master"),
            None => trimmed_ref.is_empty(),
        }
    };
    let scope_ref = branch.unwrap_or_else(|| {
        if trimmed_ref.is_empty() {
            "branch".to_string()
        } else {
            trimmed_ref.to_string()
        }
    });
    CacheBranchScope {
        is_default_branch,
        scope_ref,
    }
}

fn normalize_branch(raw: &str) -> String {
    let t = raw.trim();
    t.strip_prefix("refs/heads/")
        .unwrap_or(t)
        .trim()
        .to_string()
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Commit SHAs and the refs the CLI scanner synthesizes for uncommitted trees
/// (`<sha>-dirty-<tree hash>`, `tree-<tree hash>`).
fn is_commit_or_synthetic_ref(s: &str) -> bool {
    if (7..=64).contains(&s.len()) && is_hex(s) {
        return true;
    }
    if let Some(tree) = s.strip_prefix("tree-") {
        return is_hex(tree);
    }
    s.split_once("-dirty-")
        .is_some_and(|(sha, tree)| is_hex(sha) && is_hex(tree))
}

#[cfg(test)]
#[path = "job_branch_tests.rs"]
mod tests;
