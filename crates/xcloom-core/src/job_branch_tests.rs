use super::*;
use serde_json::json;

#[test]
fn commit_sha_ref_uses_extra_branch() {
    let extra = json!({ "branch": "main" });
    let a = cache_branch_scope("57d486c1ca5f", &extra, None);
    let b = cache_branch_scope("89bb06ddf881", &extra, None);
    assert!(a.is_default_branch);
    assert_eq!(a, b, "two commits on one branch share a scope");

    let extra = json!({ "branch": "refs/heads/feature/x" });
    let a = cache_branch_scope("57d486c1ca5f", &extra, None);
    let b = cache_branch_scope("89bb06ddf881", &extra, None);
    assert!(!a.is_default_branch);
    assert_eq!(a.scope_ref, "feature/x");
    assert_eq!(a, b);
}

#[test]
fn branch_named_ref_without_extra_branch() {
    assert_eq!(
        job_branch_name("refs/heads/main", &json!({})).as_deref(),
        Some("main")
    );
    assert_eq!(job_branch_name("dev", &json!({})).as_deref(), Some("dev"));
    for r in [
        "",
        "HEAD",
        "57d486c1ca5f",
        "refs/pull/7/merge",
        "refs/tags/v1",
    ] {
        assert_eq!(job_branch_name(r, &json!({})), None, "{r}");
    }
    assert!(cache_branch_scope("master", &json!({}), None).is_default_branch);
    assert!(cache_branch_scope("", &json!({}), None).is_default_branch);
    let sha_only = cache_branch_scope("57d486c1ca5f", &json!({}), None);
    assert!(
        !sha_only.is_default_branch,
        "unknown branch never writes default"
    );
    assert_eq!(sha_only.scope_ref, "57d486c1ca5f");
}

#[test]
fn explicit_flag_and_connected_default_branch() {
    let extra = json!({ "branch": "trunk", "is_default_branch": true });
    assert!(cache_branch_scope("abc1234", &extra, None).is_default_branch);
    let extra = json!({ "branch": "main", "is_default_branch": false });
    assert!(!cache_branch_scope("abc1234", &extra, None).is_default_branch);

    // A known repository default branch overrides the flag and the name heuristic.
    let extra = json!({ "branch": "trunk" });
    assert!(cache_branch_scope("abc1234", &extra, Some("trunk")).is_default_branch);
    let extra = json!({ "branch": "main", "is_default_branch": true });
    assert!(!cache_branch_scope("abc1234", &extra, Some("trunk")).is_default_branch);

    // Pull request refs are never the default branch.
    let extra = json!({ "branch": "main" });
    let pr = cache_branch_scope("refs/pull/9/merge", &extra, Some("main"));
    assert!(!pr.is_default_branch);
    assert!(!cache_branch_scope("refs/pull/9/merge", &json!({}), None).is_default_branch);
}

#[test]
fn non_branch_extra_branch_values_are_skipped() {
    for bad in [
        "HEAD",
        "57d486c1ca5f",
        "57d486c1c-dirty-a1b2c3",
        "tree-0123456789",
        "refs/pull/9/merge",
        "refs/tags/v1",
    ] {
        let extra = json!({ "branch": bad });
        assert_eq!(
            job_branch_name("refs/heads/dev", &extra).as_deref(),
            Some("dev"),
            "{bad}"
        );
        assert_eq!(job_branch_name("57d486c1ca5f", &extra), None, "{bad}");
    }
}

#[test]
fn synthetic_dirty_and_tree_refs_are_not_branches() {
    for r in ["57d486c1c-dirty-a1b2c3", "tree-0123456789"] {
        assert_eq!(job_branch_name(r, &json!({})), None, "{r}");
        let scope = cache_branch_scope(r, &json!({}), None);
        assert!(!scope.is_default_branch, "{r}");
        assert_eq!(scope.scope_ref, r);
    }
    // Branch names that only look similar stay branches.
    assert_eq!(
        job_branch_name("tree-house", &json!({})).as_deref(),
        Some("tree-house")
    );
    assert_eq!(
        job_branch_name("fix-dirty-cache", &json!({})).as_deref(),
        Some("fix-dirty-cache")
    );
}

#[test]
fn pull_request_markers_are_never_the_default_branch() {
    // A PR build carries `pr_number`; neither the flag nor the name heuristic makes it default.
    let extra = json!({ "branch": "main", "pr_number": 42, "is_default_branch": true });
    assert!(!cache_branch_scope("57d486c1ca5f", &extra, None).is_default_branch);
    assert!(!cache_branch_scope("57d486c1ca5f", &extra, Some("main")).is_default_branch);
    let extra = json!({ "branch": "refs/pull/42/head", "is_default_branch": true });
    assert!(!cache_branch_scope("main", &extra, None).is_default_branch);
    // `pr_number: 0` is not a PR.
    let extra = json!({ "branch": "main", "pr_number": 0 });
    assert!(cache_branch_scope("57d486c1ca5f", &extra, None).is_default_branch);
}
