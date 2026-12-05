//! Shapes a remote build request: GitHub Actions metadata, extra fields, the manifest body,
//! read-only capability checks, and App Store Connect write normalization.

use crate::args::BuildArgs;
use anyhow::{bail, Result};
use serde_json::{json, Value};

fn parse_positive_u64(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<u64>().ok().filter(|&n| n > 0)
}

fn parse_github_ref_pr_number(git_ref: &str) -> Option<u64> {
    let rest = git_ref.trim().strip_prefix("refs/pull/")?;
    let num_str = rest
        .strip_suffix("/merge")
        .or_else(|| rest.strip_suffix("/head"))?;
    parse_positive_u64(num_str)
}

fn is_hex_sha40(raw: &str) -> bool {
    raw.len() == 40 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Forward GitHub Actions repository, pull request, and commit metadata into a remote build's
/// `extra` JSON object when present and well-formed.
pub(crate) fn inject_github_actions_metadata<F>(extra: &mut Value, env_lookup: F)
where
    F: Fn(&str) -> Option<String>,
{
    let Some(obj) = extra.as_object_mut() else {
        return;
    };

    let github_repo_missing = obj
        .get("github_repo")
        .is_none_or(|v| v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty()));
    if github_repo_missing && let Some(raw_repo) = env_lookup("GITHUB_REPOSITORY") {
        let repo = raw_repo.trim();
        if crate::ci_cli::validate_github_repo_slug(repo).is_ok() {
            obj.insert("github_repo".into(), json!(repo));
        }
    }

    let pr_number_missing = obj.get("pr_number").is_none_or(Value::is_null);
    if pr_number_missing {
        let pr_number = env_lookup("XCLOOM_PR_NUMBER")
            .and_then(|v| parse_positive_u64(&v))
            .or_else(|| env_lookup("GITHUB_REF").and_then(|v| parse_github_ref_pr_number(&v)));
        if let Some(n) = pr_number {
            obj.insert("pr_number".into(), json!(n));
        }
    }

    let commit_sha_missing = obj
        .get("commit_sha")
        .is_none_or(|v| v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty()));
    if commit_sha_missing {
        let raw_sha = env_lookup("XCLOOM_COMMIT_SHA")
            .filter(|s| is_hex_sha40(s.trim()))
            .or_else(|| env_lookup("GITHUB_SHA"));
        if let Some(raw_sha) = raw_sha {
            let sha = raw_sha.trim();
            if is_hex_sha40(sha) {
                obj.insert("commit_sha".into(), json!(sha));
            }
        }
    }

    let base_branch_missing = obj
        .get("base_branch")
        .is_none_or(|v| v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty()));
    if base_branch_missing && let Some(raw_base) = env_lookup("GITHUB_BASE_REF") {
        let clean: String = raw_base
            .trim()
            .trim_start_matches("refs/heads/")
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        let clean = clean.trim();
        if !clean.is_empty() {
            obj.insert("base_branch".into(), json!(clean));
        }
    }

    let branch_missing = obj
        .get("branch")
        .is_none_or(|v| v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty()));
    if branch_missing
        && let Some(raw_branch) = env_lookup("GITHUB_HEAD_REF")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_lookup("GITHUB_REF_NAME").filter(|s| !s.trim().is_empty()))
    {
        let clean: String = raw_branch
            .trim()
            .trim_start_matches("refs/heads/")
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        let clean = clean.trim();
        if !clean.is_empty() {
            obj.insert("branch".into(), json!(clean));
        }
    }
}

pub(crate) fn apply_remote_build_extra_fields(extra: &mut Value, args: &BuildArgs) {
    extra["allow_asc_writes"] = json!(args.allow_asc_writes);
    if args.xcode_export {
        extra["xcode_export"] = json!(true);
    }
    if args.xcode_archive {
        extra["xcode_archive"] = json!(true);
    }
    if args.skip_preflight {
        extra["skip_preflight"] = json!(true);
    }
    if !args.build_number.trim().is_empty() {
        extra["build_number"] = json!(args.build_number.trim());
    }
    if !args.configuration.trim().is_empty() {
        extra["configuration"] = json!(args.configuration.trim());
    }
    if args.auto_bump_closed_train {
        extra["auto_bump_closed_train"] = json!(true);
    }
    if args.locked_packages {
        extra["locked_packages"] = json!(true);
    }
    if args.fresh_vm {
        extra["fresh_vm"] = json!(true);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_remote_manifest_body(
    repo_id: &str,
    mode: &str,
    effective_ref: &str,
    scheme: &str,
    team_id: &str,
    manifest: &[crate::scanner::ManifestEntry],
    mut extra: Value,
    required_xcode: Option<&str>,
    args: &BuildArgs,
) -> Value {
    apply_remote_build_extra_fields(&mut extra, args);
    if mode == "build" && args.download_app.is_some() {
        extra["return_unsigned_app"] = json!(true);
    }
    let mut mf_body = json!({
        "repo_id": repo_id,
        "mode": mode,
        "ref": effective_ref,
        "scheme": scheme,
        "team_id": team_id,
        "manifest": manifest,
        "extra": extra,
    });
    if let Some(rx) = required_xcode {
        mf_body["required_xcode"] = json!(rx);
    }
    mf_body
}

pub(crate) fn check_remote_read_only_capability(
    health: &Value,
    mode: &str,
    allow_asc_writes: bool,
) -> Result<()> {
    if allow_asc_writes || (mode != "archive" && mode != "testflight") {
        return Ok(());
    }
    let server_supports = health
        .get("supports_allow_asc_writes")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !server_supports {
        bail!(
            "remote server does not advertise supports_allow_asc_writes; refusing read-only remote {mode} to prevent legacy workers from writing App Store Connect (upgrade server/workers or pass --allow-asc-writes)"
        );
    }
    if let Some(workers) = health.get("workers").and_then(|v| v.as_array()) {
        let signing_workers: Vec<&Value> = workers
            .iter()
            .filter(|w| {
                w.get("has_asc_signing")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            })
            .collect();
        if !signing_workers.is_empty()
            && !signing_workers.iter().any(|w| {
                w.get("supports_allow_asc_writes")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            })
        {
            bail!(
                "no online signing worker advertises supports_allow_asc_writes; refusing read-only remote {mode} to prevent legacy workers from writing App Store Connect (upgrade workers or pass --allow-asc-writes)"
            );
        }
    }
    Ok(())
}

pub(crate) fn normalize_remote_build_asc_writes(build: &mut Value, mode: &str) -> Option<String> {
    if mode != "archive" && mode != "testflight" {
        return None;
    }
    let is_reported_array = build
        .get("asc_write_calls")
        .map(|v| v.is_array())
        .unwrap_or(false);
    if !is_reported_array {
        build["asc_write_calls"] = json!("unknown");
        return Some(
            "xcloom: warning: remote server/worker did not report asc_write_calls; ASC write activity is unknown"
                .to_string(),
        );
    }
    None
}
