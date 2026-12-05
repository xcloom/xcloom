//! Concrete gate/report step runners composed by `verify_pr::execute_verify_pr`.

use super::{
    elapsed_ms_since, non_empty_trimmed, VerifyPrOptions, VerifyPrStepKind, VerifyPrStepResult,
};
use crate::args::BuildArgs;
use crate::build_flow::{build_status_is_success_for_wait, run_build_flow};
use crate::cloud_cli::{
    detect_git_context, require_cloud_credentials, resolve_upload_build_id, upload_build_xray,
    upload_cloud_audit, CloudAuditUploadRequest,
};
use crate::devux::{
    execute_test_suite, preflight_artifact_with_options, PreflightOptions, TestArgs,
};
use crate::diff_ui_cli::{execute_diff_ui, DiffUiCommandOutput, DiffUiOptions};
use crate::matrix_cli::{execute_standalone_matrix, MatrixCommandReport, MatrixOptions};
use crate::verify_cli::{evaluate_checklist_with_options, parse_porcelain_path, run_git_checked};
use anyhow::Result;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_canvas::diff_ui::DiffUiVerdict;
use xcloom_core::config::is_ignored_workspace_rel_path;
use xcloom_xray::{
    analyze_target_with_inputs, report::build_compact_summary_json, XrayInputs, XrayReport,
};

fn missing_app_step(kind: VerifyPrStepKind, t0: Instant) -> VerifyPrStepResult {
    VerifyPrStepResult::unavailable(
        kind,
        elapsed_ms_since(t0),
        "artifact_unavailable",
        format!(
            "cannot run {}: build step did not produce a local .app bundle",
            kind.as_str()
        ),
        None,
    )
}

/// Return modified/staged tracked paths and non-ignored untracked paths relative to `HEAD`.
///
/// Tracked entries (`status != "??"`) are always treated as dirty — including tracked edits inside
/// `.xcodeproj/` or `.xcworkspace/` containers — so `--diff-ui` never compares stale `HEAD` against
/// uncommitted project changes. Workspace noise filtering (`is_ignored_workspace_rel_path`) applies
/// only to untracked (`"??"`) entries.
pub(crate) fn working_tree_dirty_files(repo: &Path) -> Result<Vec<String>> {
    let porcelain = run_git_checked(repo, &["status", "--porcelain"], "status --porcelain")?;
    Ok(porcelain
        .lines()
        .filter_map(parse_porcelain_path)
        .filter_map(|(status, path)| {
            let trimmed = path.trim_end_matches('/');
            if trimmed.is_empty() || status == "!!" {
                return None;
            }
            if status == "??" && is_ignored_workspace_rel_path(trimmed) {
                return None;
            }
            Some(trimmed.to_string())
        })
        .collect())
}

pub(super) fn run_checklist_step(
    repo: &Path,
    merge_base_commit: &str,
    allow_local_rules: bool,
) -> VerifyPrStepResult {
    let t0 = Instant::now();
    match evaluate_checklist_with_options(repo, merge_base_commit, allow_local_rules, true) {
        Ok(rep) if rep.passed => VerifyPrStepResult::passed(
            VerifyPrStepKind::Checklist,
            elapsed_ms_since(t0),
            format!(
                "{} changed file(s), {} triggered rule(s), 0 gaming findings ({})",
                rep.changed_files.len(),
                rep.triggered_count,
                rep.rules_source
            ),
            serde_json::to_value(&rep).ok(),
        ),
        Ok(rep) => {
            let error = rep
                .gaming_findings
                .iter()
                .map(|g| format!("[{}] {}: {}", g.kind, g.file, g.detail))
                .collect::<Vec<_>>()
                .join("; ");
            VerifyPrStepResult::failed(
                VerifyPrStepKind::Checklist,
                elapsed_ms_since(t0),
                format!(
                    "blocked by {} governance/test-gaming finding(s)",
                    rep.gaming_findings.len()
                ),
                "checklist_blocked",
                error,
                serde_json::to_value(&rep).ok(),
            )
        }
        Err(err) => {
            VerifyPrStepResult::from_error(VerifyPrStepKind::Checklist, elapsed_ms_since(t0), &err)
        }
    }
}

pub(super) struct BuildStepOutcome {
    pub(super) step: VerifyPrStepResult,
    pub(super) app_path: Option<PathBuf>,
    pub(super) build_id: Option<String>,
}

pub(super) async fn run_build_step(
    repo: &Path,
    opts: &VerifyPrOptions,
    scheme: Option<&str>,
) -> BuildStepOutcome {
    let t0 = Instant::now();
    let download_dir = (opts.remote && (opts.xray || opts.matrix || opts.preflight))
        .then(|| repo.join(".xcloom").join("verify-pr").join("remote-app"));
    let build_args = BuildArgs {
        repo: repo.display().to_string(),
        git_ref: "HEAD".to_string(),
        scheme: scheme.unwrap_or("").to_string(),
        local: !opts.remote,
        remote: opts.remote,
        dirty: opts.remote,
        download_app: download_dir,
        json: true,
        ..BuildArgs::default()
    };

    let doc = match Box::pin(run_build_flow(&build_args, "build")).await {
        Ok(doc) => doc,
        Err(err) => {
            return BuildStepOutcome {
                step: VerifyPrStepResult::from_error(
                    VerifyPrStepKind::Build,
                    elapsed_ms_since(t0),
                    &err,
                ),
                app_path: None,
                build_id: None,
            };
        }
    };

    let duration_ms = elapsed_ms_since(t0);
    let status_str = doc["status"].as_str().unwrap_or("");
    let succeeded =
        build_status_is_success_for_wait(status_str, false) && doc["ok"].as_bool() != Some(false);
    let app_path = non_empty_trimmed(
        doc["downloaded_app_path"]
            .as_str()
            .or(doc["app_path"].as_str()),
    )
    .map(PathBuf::from);
    let build_id = non_empty_trimmed(
        doc["build_id"]
            .as_str()
            .or(doc["cloud_record"]["cloud_build_id"].as_str()),
    );
    let platform = non_empty_trimmed(doc["platform"].as_str());
    let engine = doc["engine"]
        .as_str()
        .unwrap_or(if opts.remote { "remote" } else { "local" });
    let details = Some(json!({
        "status": status_str,
        "engine": engine,
        "scheme": doc.get("scheme").cloned().unwrap_or(Value::Null),
        "platform": platform,
        "app_path": app_path.as_ref().map(|p| p.display().to_string()),
        "build_id": build_id,
    }));
    let step = if succeeded {
        let summary = match &app_path {
            Some(p) => format!("succeeded ({engine}, {})", p.display()),
            None => format!("succeeded ({engine})"),
        };
        VerifyPrStepResult::passed(VerifyPrStepKind::Build, duration_ms, summary, details)
    } else {
        let reason = doc["error_summary"]
            .as_str()
            .or_else(|| doc["error"]["message"].as_str())
            .unwrap_or(status_str);
        let summary = format!("build failed ({engine}): {reason}");
        VerifyPrStepResult::failed(
            VerifyPrStepKind::Build,
            duration_ms,
            summary.clone(),
            "build_failed",
            summary,
            details,
        )
    };
    BuildStepOutcome {
        step,
        app_path,
        build_id,
    }
}

pub(super) async fn run_test_step(
    repo: &Path,
    remote: bool,
    scheme: Option<&str>,
    udid: Option<&str>,
) -> VerifyPrStepResult {
    let t0 = Instant::now();
    if remote {
        return VerifyPrStepResult::unavailable(
            VerifyPrStepKind::Test,
            elapsed_ms_since(t0),
            "remote_tests_unavailable",
            "remote cloud builds do not run unit tests automatically; pass --no-test to opt out or run local tests".to_string(),
            None,
        );
    }
    let test_args = TestArgs {
        repo: repo.to_path_buf(),
        scheme: scheme.unwrap_or("").to_string(),
        local: true,
        udid: udid.unwrap_or("").to_string(),
        shutdown_after: true,
        json: true,
        ..TestArgs::default()
    };
    match Box::pin(execute_test_suite(&test_args)).await {
        Ok(rep) => {
            let duration_ms = elapsed_ms_since(t0);
            let summary = format!(
                "{} passed, {} failed, {} skipped (executed {}, runner={})",
                rep.passed, rep.failed, rep.skipped, rep.executed, rep.runner
            );
            let details = Some(json!({
                "runner": rep.runner,
                "engine": rep.engine,
                "passed": rep.passed,
                "failed": rep.failed,
                "skipped": rep.skipped,
                "flaky": rep.flaky,
                "executed": rep.executed,
                "duration_secs": rep.duration_secs,
                "simulator": rep.simulator,
            }));
            if rep.ok {
                VerifyPrStepResult::passed(VerifyPrStepKind::Test, duration_ms, summary, details)
            } else {
                let error = if !rep.failures.is_empty() {
                    rep.failures
                        .iter()
                        .take(5)
                        .map(|f| format!("{}: {}", f.test_case, f.message))
                        .collect::<Vec<_>>()
                        .join("; ")
                } else {
                    format!("test suite did not pass ({summary})")
                };
                VerifyPrStepResult::failed(
                    VerifyPrStepKind::Test,
                    duration_ms,
                    summary,
                    "test_failed",
                    error,
                    details,
                )
            }
        }
        Err(err) => {
            VerifyPrStepResult::from_error(VerifyPrStepKind::Test, elapsed_ms_since(t0), &err)
        }
    }
}

pub(super) fn run_xray_step(app_path: Option<&Path>) -> (VerifyPrStepResult, Option<XrayReport>) {
    let t0 = Instant::now();
    let Some(app) = app_path.filter(|p| p.exists()) else {
        return (missing_app_step(VerifyPrStepKind::Xray, t0), None);
    };
    match analyze_target_with_inputs(app, &XrayInputs::default()) {
        Ok(rep) => {
            let total_bytes = rep.total_bytes.max(rep.uncompressed_bytes);
            let summary = format!(
                "size/dead-code report (no budget gate configured): {} bytes uncompressed, {} dead-code candidate(s) ({} bytes), {} duplicate group(s)",
                total_bytes,
                rep.dead_strip.dead_function_count,
                rep.dead_strip.estimated_reclaimable_code_bytes,
                rep.duplicates.len()
            );
            let details = json!({
                "informational_only": true,
                "budget_checked": false,
                "summary": build_compact_summary_json(&rep),
            });
            (
                VerifyPrStepResult::passed(
                    VerifyPrStepKind::Xray,
                    elapsed_ms_since(t0),
                    summary,
                    Some(details),
                ),
                Some(rep),
            )
        }
        Err(err) => (
            VerifyPrStepResult::from_error(VerifyPrStepKind::Xray, elapsed_ms_since(t0), &err),
            None,
        ),
    }
}

pub(super) async fn run_matrix_step(
    repo: &Path,
    scheme: Option<&str>,
    udid: Option<&str>,
    app_path: Option<&Path>,
) -> (VerifyPrStepResult, Option<MatrixCommandReport>) {
    let t0 = Instant::now();
    let Some(app) = app_path.filter(|p| p.exists()) else {
        return (missing_app_step(VerifyPrStepKind::Matrix, t0), None);
    };
    let opts = MatrixOptions {
        repo: repo.to_path_buf(),
        scheme: scheme.map(str::to_string),
        app: Some(app.to_path_buf()),
        udid: udid.map(str::to_string),
        upload: false,
        json: true,
        ..MatrixOptions::default()
    };
    match Box::pin(execute_standalone_matrix(&opts)).await {
        Ok(rep) => {
            let duration_ms = elapsed_ms_since(t0);
            let summary = format!(
                "{} cell(s), {} finding(s), composite={}",
                rep.cells.len(),
                rep.findings_count,
                rep.composite_png.display()
            );
            let details = Some(json!({
                "composite_png": rep.composite_png,
                "manifest_json": rep.manifest_json,
                "findings_count": rep.findings_count,
                "cells": rep.cells.len(),
                "simulator": rep.simulator,
            }));
            let step = if rep.ok {
                VerifyPrStepResult::passed(VerifyPrStepKind::Matrix, duration_ms, summary, details)
            } else {
                VerifyPrStepResult::failed(
                    VerifyPrStepKind::Matrix,
                    duration_ms,
                    summary,
                    "matrix_layout_errors",
                    format!(
                        "matrix capture detected error-severity layout findings ({} total findings)",
                        rep.findings_count
                    ),
                    details,
                )
            };
            (step, Some(rep))
        }
        Err(err) => (
            VerifyPrStepResult::from_error(VerifyPrStepKind::Matrix, elapsed_ms_since(t0), &err),
            None,
        ),
    }
}

pub(super) async fn run_diff_ui_step(
    repo: &Path,
    merge_base_commit: &str,
    scheme: Option<&str>,
    udid: Option<&str>,
) -> (VerifyPrStepResult, Option<DiffUiCommandOutput>) {
    let t0 = Instant::now();
    match working_tree_dirty_files(repo) {
        Ok(dirty) if !dirty.is_empty() => {
            let preview: Vec<&str> = dirty.iter().take(5).map(String::as_str).collect();
            let suffix = if dirty.len() > 5 {
                format!(" (+{} more)", dirty.len() - 5)
            } else {
                String::new()
            };
            let msg = format!(
                "working tree has uncommitted changes ({}{suffix}); commit changes before running --diff-ui so HEAD matches the built app",
                preview.join(", ")
            );
            return (
                VerifyPrStepResult::unavailable(
                    VerifyPrStepKind::DiffUi,
                    elapsed_ms_since(t0),
                    "dirty_working_tree",
                    msg,
                    Some(json!({"dirty_files": dirty})),
                ),
                None,
            );
        }
        Err(err) => {
            return (
                VerifyPrStepResult::from_error(
                    VerifyPrStepKind::DiffUi,
                    elapsed_ms_since(t0),
                    &err,
                ),
                None,
            );
        }
        Ok(_) => {}
    }

    let opts = DiffUiOptions {
        range: Some(format!("{merge_base_commit}..HEAD")),
        repo: repo.to_path_buf(),
        scheme: scheme.map(str::to_string),
        udid: udid.map(str::to_string),
        upload: false,
        json: true,
        ..DiffUiOptions::default()
    };
    match Box::pin(execute_diff_ui(&opts)).await {
        Ok(out) => {
            let duration_ms = elapsed_ms_since(t0);
            let passed = out.ok && out.verdict != DiffUiVerdict::Fail;
            let details = Some(json!({
                "verdict": out.verdict,
                "matrix_png": out.matrix_png,
                "report_json": out.report_json,
                "fail_reasons": out.report.fail_reasons,
            }));
            let step = if passed {
                VerifyPrStepResult::passed(
                    VerifyPrStepKind::DiffUi,
                    duration_ms,
                    format!(
                        "verdict={:?}, matrix={}",
                        out.verdict,
                        out.matrix_png.display()
                    ),
                    details,
                )
            } else {
                let msg = format!("diff-ui failed: {}", out.report.fail_reasons.join("; "));
                VerifyPrStepResult::failed(
                    VerifyPrStepKind::DiffUi,
                    duration_ms,
                    msg.clone(),
                    "diff_ui_regression",
                    msg,
                    details,
                )
            };
            (step, Some(out))
        }
        Err(err) => (
            VerifyPrStepResult::from_error(VerifyPrStepKind::DiffUi, elapsed_ms_since(t0), &err),
            None,
        ),
    }
}

pub(super) fn run_preflight_step(app_path: Option<&Path>) -> (VerifyPrStepResult, Option<String>) {
    let t0 = Instant::now();
    let Some(app) = app_path.filter(|p| p.exists()) else {
        return (missing_app_step(VerifyPrStepKind::Preflight, t0), None);
    };
    // A simulator build (read from LC_BUILD_VERSION) gets the simulator precheck, anything else
    // the full App Store rules.
    let res = preflight_artifact_with_options(
        app,
        "app-store",
        PreflightOptions {
            simulator_precheck: false,
            auto_simulator_precheck: true,
        },
    );

    let duration_ms = elapsed_ms_since(t0);
    match res {
        Ok(rep) => {
            let errs = rep.issues.iter().filter(|i| i.severity == "error").count();
            let warns = rep
                .issues
                .iter()
                .filter(|i| i.severity == "warning")
                .count();
            let deferred = rep
                .issues
                .iter()
                .filter(|i| i.severity == "deferred")
                .count();
            let warning = rep.simulator_precheck.then(|| {
                format!(
                    "preflight ran in simulator-precheck mode; {deferred} device signing, profile, and entitlement check(s) are deferred until a signed device archive is verified"
                )
            });
            let summary = if rep.simulator_precheck {
                if rep.ok {
                    format!(
                        "simulator precheck passed ({warns} warning(s); {deferred} device signing/entitlement check(s) deferred until device archive)"
                    )
                } else {
                    format!(
                        "simulator precheck failed ({errs} error(s), {warns} warning(s), {deferred} device signing/entitlement check(s) deferred)"
                    )
                }
            } else {
                format!(
                    "app-store preflight {} ({errs} error(s), {warns} warning(s))",
                    if rep.ok { "passed" } else { "failed" }
                )
            };
            let details = Some(json!({
                "simulator_precheck": rep.simulator_precheck,
                "device_signing_checks_deferred": rep.simulator_precheck,
                "deferred_count": deferred,
                "report": rep,
            }));
            let step = if rep.ok {
                VerifyPrStepResult::passed(
                    VerifyPrStepKind::Preflight,
                    duration_ms,
                    summary,
                    details,
                )
            } else {
                let error = rep
                    .issues
                    .iter()
                    .filter(|i| i.severity == "error")
                    .take(5)
                    .map(|i| format!("[{}] {}", i.code, i.message))
                    .collect::<Vec<_>>()
                    .join("; ");
                VerifyPrStepResult::failed(
                    VerifyPrStepKind::Preflight,
                    duration_ms,
                    summary,
                    "preflight_failed",
                    error,
                    details,
                )
            };
            (step, warning)
        }
        Err(err) => (
            VerifyPrStepResult::from_error(VerifyPrStepKind::Preflight, duration_ms, &err),
            None,
        ),
    }
}

fn sanitize_asset_token(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() {
        "state".to_string()
    } else {
        s
    }
}

async fn record_audit_upload(
    req: CloudAuditUploadRequest<'_>,
    label: &str,
    urls: &mut Vec<String>,
    records: &mut Vec<Value>,
    errors: &mut Vec<String>,
) {
    match upload_cloud_audit(req).await {
        Ok(resp) => {
            if let Some(u) = resp["url"].as_str() {
                urls.push(u.to_string());
            }
            records.push(json!({"kind": label, "response": resp}));
        }
        Err(err) => errors.push(format!("{label} upload failed: {err:#}")),
    }
}

pub(super) async fn run_upload_step(
    repo: &Path,
    base_ref: &str,
    build_id: Option<&str>,
    xray_report: Option<&XrayReport>,
    matrix_report: Option<&MatrixCommandReport>,
    diff_ui_output: Option<&DiffUiCommandOutput>,
) -> (VerifyPrStepResult, Vec<String>) {
    let t0 = Instant::now();
    if let Err(err) = require_cloud_credentials(None, None) {
        let msg = format!("{err:#}");
        return (
            VerifyPrStepResult::failed(
                VerifyPrStepKind::Upload,
                elapsed_ms_since(t0),
                format!("cloud upload requires authentication: {msg}"),
                xcloom_core::config::LOGIN_REQUIRED_CODE,
                msg,
                None,
            ),
            Vec::new(),
        );
    }

    let (repo_slug, branch, commit_sha) = detect_git_context(repo);
    let effective_build_id = resolve_upload_build_id(build_id);
    let mut urls = Vec::new();
    let mut uploaded_records: Vec<Value> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    if let Some(out) = diff_ui_output {
        let first_state = out
            .state_diff_pngs
            .keys()
            .next()
            .or_else(|| out.state_head_pngs.keys().next())
            .cloned();
        let base_png = first_state
            .as_deref()
            .and_then(|k| out.state_base_pngs.get(k))
            .map(PathBuf::as_path);
        let head_png = first_state
            .as_deref()
            .and_then(|k| out.state_head_pngs.get(k))
            .map(PathBuf::as_path);
        let diff_png = first_state
            .as_deref()
            .and_then(|k| out.state_diff_pngs.get(k))
            .map(PathBuf::as_path);
        let asset_name = |suffix: &str, has: bool| {
            first_state
                .as_deref()
                .filter(|_| has)
                .map(|s| format!("{}_{suffix}.png", sanitize_asset_token(s)))
        };
        record_audit_upload(
            CloudAuditUploadRequest {
                kind: "diff-ui",
                repo: &repo_slug,
                pr_number: None,
                build_id: effective_build_id.as_deref(),
                branch: &branch,
                commit_sha: &commit_sha,
                verdict: if out.ok && out.verdict != DiffUiVerdict::Fail {
                    "pass"
                } else {
                    "fail"
                },
                findings_count: out.report.fail_reasons.len(),
                report_json: serde_json::to_string(&out.report)
                    .unwrap_or_else(|_| "{}".to_string()),
                composite_png: Some(&out.matrix_png),
                base_png,
                base_png_name: asset_name("base", base_png.is_some()),
                head_png,
                head_png_name: asset_name("head", head_png.is_some()),
                diff_png,
                diff_png_name: asset_name("diff", diff_png.is_some()),
                extra_assets: Vec::new(),
            },
            "diff-ui",
            &mut urls,
            &mut uploaded_records,
            &mut errors,
        )
        .await;
    }

    if let Some(rep) = matrix_report {
        record_audit_upload(
            CloudAuditUploadRequest {
                kind: "matrix",
                repo: &repo_slug,
                pr_number: None,
                build_id: effective_build_id.as_deref(),
                branch: &branch,
                commit_sha: &commit_sha,
                verdict: if rep.ok { "pass" } else { "fail" },
                findings_count: rep.findings_count,
                report_json: serde_json::to_string(rep).unwrap_or_else(|_| "{}".to_string()),
                composite_png: Some(&rep.composite_png),
                base_png: None,
                base_png_name: None,
                head_png: None,
                head_png_name: None,
                diff_png: None,
                diff_png_name: None,
                extra_assets: Vec::new(),
            },
            "matrix",
            &mut urls,
            &mut uploaded_records,
            &mut errors,
        )
        .await;
    }

    if let Some(rep) = xray_report {
        match effective_build_id.as_deref() {
            Some(bid) => match upload_build_xray(bid, None, None, rep, Some(base_ref)).await {
                Ok(resp) => {
                    if let Some(u) = resp["url"].as_str() {
                        urls.push(u.to_string());
                    }
                    uploaded_records
                        .push(json!({"kind": "xray", "build_id": bid, "response": resp}));
                }
                Err(err) => errors.push(format!("xray upload failed: {err:#}")),
            },
            None => errors.push(
                "xray upload requires a remote build (`--remote`) or `XCLOOM_BUILD_ID` in the environment"
                    .to_string(),
            ),
        }
    }

    let duration_ms = elapsed_ms_since(t0);
    if uploaded_records.is_empty() && errors.is_empty() {
        return (
            VerifyPrStepResult::unavailable(
                VerifyPrStepKind::Upload,
                duration_ms,
                "upload_unavailable",
                "no uploadable artifacts produced (enable `--matrix`, `--diff-ui`, or `--xray` with `--remote` / `XCLOOM_BUILD_ID`)".to_string(),
                None,
            ),
            Vec::new(),
        );
    }

    let details = Some(json!({ "uploads": uploaded_records, "artifact_urls": urls }));
    if !errors.is_empty() {
        let joined = errors.join("; ");
        return (
            VerifyPrStepResult::failed(
                VerifyPrStepKind::Upload,
                duration_ms,
                format!("upload failed: {joined}"),
                "upload_failed",
                joined,
                details,
            ),
            urls,
        );
    }
    let summary = if urls.is_empty() {
        format!("uploaded {} artifact(s)", uploaded_records.len())
    } else {
        format!(
            "uploaded {} artifact(s): {}",
            uploaded_records.len(),
            urls.join(", ")
        )
    };
    (
        VerifyPrStepResult::passed(VerifyPrStepKind::Upload, duration_ms, summary, details),
        urls,
    )
}
