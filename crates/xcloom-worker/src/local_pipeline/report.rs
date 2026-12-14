//! JSON result assembly and finalization helpers for local build pipelines.

use crate::local_pipeline::{attach_framework_env_warnings, LocalBuildEngine};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use xcloom_asc::PostUploadSummary;

pub(super) fn collect_dsym_bundles(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("dSYM"))
        .collect();
    out.sort();
    out
}
use xcloom_cas::DirectCasSyncStats;
use xcloom_core::diagnostics::CompilerDiagnostic;
use xcloom_direct::MacosDirectBuildResult;

/// Compiler warnings among `diags` (severity `"warning"` with a non-empty source `file`), one
/// `file:line:col: message` line each. Fileless runner and filter notes are left out.
pub fn compiler_warning_lines(diags: &[CompilerDiagnostic]) -> Vec<String> {
    diags
        .iter()
        .filter(|d| {
            d.severity.eq_ignore_ascii_case("warning")
                && d.file.as_deref().is_some_and(|f| !f.trim().is_empty())
        })
        .map(|w| {
            let loc = match (&w.file, w.line, w.column) {
                (Some(f), Some(l), Some(c)) => format!("{f}:{l}:{c}: "),
                (Some(f), Some(l), None) => format!("{f}:{l}: "),
                (Some(f), None, _) => format!("{f}: "),
                _ => String::new(),
            };
            format!("{loc}{}", w.message.trim())
        })
        .collect()
}

/// Format [`compiler_warning_lines`] for stderr on successful builds and test runs, without
/// polluting JSON stdout.
pub fn format_compiler_warnings_human(diags: &[CompilerDiagnostic], max_items: usize) -> String {
    let warnings = compiler_warning_lines(diags);
    if warnings.is_empty() {
        return String::new();
    }
    let cap = max_items.max(1);
    let mut out = String::new();
    for w in warnings.iter().take(cap) {
        out.push_str(&format!("  [WARN] {w}\n"));
    }
    if warnings.len() > cap {
        out.push_str(&format!(
            "  ... and {} more compiler warning(s)\n",
            warnings.len() - cap
        ));
    }
    out
}

/// Add the compiler warnings in a build document's `diagnostics` to its `warnings` list (kept
/// for engine and environment notes), so `warnings` never omits a warning `diagnostics`
/// reports.
pub fn sync_build_warnings(doc: &mut Value) {
    let Some(diags) = doc
        .get("diagnostics")
        .and_then(|d| serde_json::from_value::<Vec<CompilerDiagnostic>>(d.clone()).ok())
    else {
        return;
    };
    let lines = compiler_warning_lines(&diags);
    if lines.is_empty() {
        return;
    }
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    let warnings = obj.entry("warnings").or_insert_with(|| json!([]));
    if !warnings.is_array() {
        *warnings = json!([]);
    }
    let list = warnings.as_array_mut().expect("set to an array above");
    for line in lines {
        if !list.iter().any(|w| w.as_str() == Some(line.as_str())) {
            list.push(Value::String(line));
        }
    }
}

/// Append `incoming` compiler diagnostics to `dest`, preserving order while deduplicating by
/// `(severity, file, line, column, message)`.
pub fn merge_dedup_diagnostics(
    dest: &mut Vec<CompilerDiagnostic>,
    incoming: impl IntoIterator<Item = CompilerDiagnostic>,
) {
    let mut seen = std::collections::BTreeSet::new();
    for d in dest.iter() {
        seen.insert((
            d.severity.clone(),
            d.file.clone(),
            d.line,
            d.column,
            d.message.clone(),
        ));
    }
    for d in incoming {
        if seen.insert((
            d.severity.clone(),
            d.file.clone(),
            d.line,
            d.column,
            d.message.clone(),
        )) {
            dest.push(d);
        }
    }
}

/// A runner can fail even after individual tests have reported success.
/// Prefer the runner's explanation over a trailing suite summary.
pub fn runner_failure_diagnostics(raw: &str) -> Vec<CompilerDiagnostic> {
    let error = |message: String| CompilerDiagnostic {
        severity: "error".to_string(),
        file: None,
        line: None,
        column: None,
        message,
        snippet: None,
    };
    let mut out = Vec::new();
    let mut lines = raw.lines();
    while let Some(line) = lines.next() {
        if line.starts_with("xcloom: hosted ") {
            out.push(error(line.to_owned()));
        } else if line.trim() == "Testing failed:" {
            for detail in lines.by_ref() {
                if !detail.starts_with(['\t', ' ']) || detail.trim().is_empty() {
                    break;
                }
                out.push(error(detail.trim().to_string()));
            }
        }
    }
    if out.is_empty()
        && let Some(last) = raw.lines().rev().map(str::trim).find(|l| !l.is_empty())
    {
        let hint = xcloom_core::explain::explain_error_text(last, None)
            .diagnoses
            .first()
            .map(|d| format!(" ({}: {}; run `xcloom explain \"{last}\"`)", d.id, d.title))
            .unwrap_or_default();
        out.push(error(format!(
            "test runner failed, last output: {last}{hint}"
        )));
    }
    out
}

pub(super) fn assemble_always_run_scripts_report(
    phases: &[xcloom_direct::DirectAlwaysRunScriptPhase],
) -> Value {
    let total_ms = phases
        .iter()
        .fold(0u64, |acc, p| acc.saturating_add(p.duration_ms));
    let mut names: Vec<&str> = Vec::with_capacity(phases.len());
    for p in phases {
        if !names.contains(&p.name.as_str()) {
            names.push(p.name.as_str());
        }
    }
    json!({
        "count": phases.len(),
        "total_ms": total_ms,
        "names": names,
        "phases": phases,
    })
}

#[derive(Clone, Copy, Default)]
pub(super) struct DirectPipelineWallInput {
    pub(super) pre_direct_wall_ms: u64,
    pub(super) post_direct_wall_ms: u64,
    /// Host-stage hydration wall ms executed inside `t_start..t_direct_call` (`0` when prewarmed
    /// before `t_start`).
    pub(super) stage_hydrate_in_branch_ms: u64,
    /// Remote CAS pull wall ms executed inside `t_start..t_direct_call` (`0` when prewarmed before
    /// `t_start`).
    pub(super) pull_in_branch_ms: u64,
    /// Non-overlapped wait time blocked on `wait_for_cas_push` (`0` when deferred/overlapped or
    /// already finished while outbox/export ran).
    pub(super) push_wait_ms: u64,
    /// Host outbox staging wall ms executed inside `t_post_direct..total_seconds`.
    pub(super) host_outbox_ms: u64,
    /// Archive IPA export wall ms executed inside `t_post_direct..total_seconds`.
    pub(super) export_ms: u64,
}

/// Split pre/post-direct worker wall time into `(pipeline_ms, extra_attributed_ms)` without
/// over-subtracting work that happened before `t_start` or double-counting background CAS pushes
/// that overlapped with outbox staging or archive export.
pub(super) fn compute_direct_pipeline_and_extra_ms(inp: &DirectPipelineWallInput) -> (u64, u64) {
    let pre_extra = inp
        .pull_in_branch_ms
        .saturating_add(inp.stage_hydrate_in_branch_ms)
        .min(inp.pre_direct_wall_ms);
    let post_extra = inp
        .push_wait_ms
        .saturating_add(inp.host_outbox_ms)
        .saturating_add(inp.export_ms)
        .min(inp.post_direct_wall_ms);
    let pipeline_ms = inp
        .pre_direct_wall_ms
        .saturating_sub(pre_extra)
        .saturating_add(inp.post_direct_wall_ms.saturating_sub(post_extra));
    (pipeline_ms, pre_extra.saturating_add(post_extra))
}

pub(super) fn attach_direct_pipeline_timings(
    out: &mut Value,
    res: &MacosDirectBuildResult,
    total_seconds: f64,
    wall: &DirectPipelineWallInput,
) {
    // Only subtract CAS push wait time from `pipeline_ms` when a non-deferred push recorded
    // `remote_cas_push_ms > 0`; if the push failed (`remote_cas_push_ms == 0`) or was deferred
    // (`null`), keep any blocking wait inside `pipeline_ms` so it never vanishes from every bucket.
    let push_ms = out.get("remote_cas_push_ms").and_then(Value::as_u64);
    let effective_push_wait_ms = match push_ms {
        Some(p) if p > 0 => wall.push_wait_ms.min(p),
        _ => 0,
    };
    let effective_wall = DirectPipelineWallInput {
        push_wait_ms: effective_push_wait_ms,
        ..*wall
    };
    let (pipeline_ms, extra_attributed_ms) = compute_direct_pipeline_and_extra_ms(&effective_wall);
    let total_ms = if total_seconds.is_finite() && total_seconds >= 0.0 {
        (total_seconds * 1000.0).round() as u64
    } else {
        0
    };
    let direct_attributed = res.phase_timings_ms.attributed_ms();
    // Cap `pipeline_ms` so the sum of additive phases plus external transfer/export work never
    // exceeds `total_ms` due to millisecond rounding across adjacent `Instant` reads.
    let max_pipeline = total_ms
        .saturating_sub(direct_attributed)
        .saturating_sub(extra_attributed_ms);
    let pipeline_ms = pipeline_ms.min(max_pipeline);
    let attributed_total = direct_attributed
        .saturating_add(pipeline_ms)
        .saturating_add(extra_attributed_ms);
    let unattributed_ms = total_ms.saturating_sub(attributed_total);
    if let Some(obj) = out
        .get_mut("phase_timings_ms")
        .and_then(Value::as_object_mut)
    {
        obj.insert("pipeline_ms".to_string(), json!(pipeline_ms));
        obj.insert("unattributed_ms".to_string(), json!(unattributed_ms));
    }
    // Preserve non-overlapped CAS push wait time alongside total background `remote_cas_push_ms`
    // so additive phase views (`build_local_cloud_phases`) do not double-count pushes that ran in
    // parallel with archive assembly, IPA export, or host outbox staging.
    if let Some(p) = push_ms
        && p > 0
    {
        out["remote_cas_push_wait_ms"] = json!(effective_push_wait_ms);
    }
}

fn attach_direct_scripts_and_receipt_fields(out: &mut Value, res: &MacosDirectBuildResult) {
    if let Some(ref vid) = res.variant_id {
        out["variant_id"] = json!(vid);
    }
    if res.transformed_swift_files > 0 || res.source_tagged_sites > 0 {
        out["transformed_swift_files"] = json!(res.transformed_swift_files);
        out["source_tagged_sites"] = json!(res.source_tagged_sites);
    }
    if !res.always_run_scripts.is_empty() {
        out["always_run_scripts"] = assemble_always_run_scripts_report(&res.always_run_scripts);
    }
    out["receipt_hit"] = json!(res.receipt_hit);
    if let Some(reason) = res.receipt_skip_reason {
        out["receipt_skip_reason"] = json!(reason);
    }
    if let Some(ref path) = res.receipt_skip_path {
        out["receipt_skip_path"] = json!(path);
    }
}

pub(super) struct DirectBuildReportInput<'a> {
    pub(super) engine_requested: LocalBuildEngine,
    pub(super) mode: &'a str,
    pub(super) scheme: Option<&'a str>,
    pub(super) configuration: &'a str,
    pub(super) res: &'a MacosDirectBuildResult,
    pub(super) total_seconds: f64,
    pub(super) pull_stats: &'a DirectCasSyncStats,
    pub(super) push_stats: &'a DirectCasSyncStats,
}

pub(super) fn assemble_direct_build_report(inp: &DirectBuildReportInput<'_>) -> Value {
    let res = inp.res;
    let effective_scheme = inp
        .scheme
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&res.target_name);
    let total_cas = res.cas_hits + res.cas_misses;
    let hit_rate = if total_cas > 0 {
        json!(res.cas_hits as f64 / total_cas as f64)
    } else {
        Value::Null
    };
    let mut out = json!({
        "build_id": "local_direct",
            "status": "succeeded",
            "engine": "direct",
            "engine_requested": inp.engine_requested.as_str(),
        "engine_fallback_reason": Value::Null,
        "mode": inp.mode,
        "scheme": effective_scheme,
        "configuration": inp.configuration,
        "platform": res.platform,
        "bundle_id": res.bundle_id,
        "app_path": res.app_path,
        "dsym_paths": res.dsym_paths,
        "ipa_path": res.ipa_path,
        "ipa_bytes": res.ipa_bytes,
        "embedded_profile_bundle_ids": res.embedded_profile_bundle_ids,
        "total_seconds": inp.total_seconds,
        "export_seconds": Value::Null,
        "upload_seconds": Value::Null,
        "cas_hits": res.cas_hits,
        "cas_misses": res.cas_misses,
        "cas_quarantined": res.cas_quarantined,
        "cache_hits": res.cas_hits,
        "cache_misses": res.cas_misses,
        "cache_hit_rate": hit_rate,
        "phase_timings_ms": res.phase_timings_ms,
        "compiled_swift_targets": res.compiled_swift_targets,
        "cached_swift_targets": res.cached_swift_targets,
        "compiled_spm_targets": res.compiled_spm_targets,
        "cached_spm_targets": res.cached_spm_targets,
        "compiled_actool_catalogs": res.compiled_actool_catalogs,
        "cached_actool_catalogs": res.cached_actool_catalogs,
        "build_number": res.build_number,
        "diagnostics": res.diagnostics,
        "warnings": res.warnings,
        "post_upload": Value::Null,
        "xcodebuild_log": Value::Null,
        "cache_setup": Value::Null,
        "cache_report": Value::Null,
    });
    out["cas_entries_reused"] = json!(res.cas_entries_reused);
    out["cas_hits_with_cost"] = json!(res.cas_hits_with_cost);
    out["cas_saved_recompute_ms"] = json!(res.cas_saved_recompute_ms);
    out["explicit_module_hits"] = json!(res.explicit_module_hits);
    out["explicit_module_misses"] = json!(res.explicit_module_misses);
    out["explicit_scan_cache_hits"] = json!(res.explicit_scan_cache_hits);
    out["explicit_module_fallback"] = json!(res.explicit_module_fallback);
    // Targets this run built a slower way (explicit modules, host macros, delegation), with the
    // reason; always present so an empty list means none did.
    out["fallbacks"] = json!(res.perf_audit.direct_fallbacks);
    if inp.mode != "build" {
        out["archive_seconds"] = json!(res.total_seconds);
    }
    if !res.delegated_targets.is_empty() {
        out["delegated_targets"] = json!(res.delegated_targets);
    }
    out["remote_cas_pulled"] = json!(inp.pull_stats.remote_cas_pulled);
    out["remote_cas_pull_ms"] = json!(inp.pull_stats.remote_cas_pull_ms);
    out["remote_cas_pushed"] = json!(inp.push_stats.remote_cas_pushed);
    out["remote_cas_push_ms"] = json!(inp.push_stats.remote_cas_push_ms);
    attach_direct_scripts_and_receipt_fields(&mut out, res);
    out
}

pub(super) struct DirectArchiveReportInput<'a> {
    pub(super) engine_requested: LocalBuildEngine,
    pub(super) mode: &'a str,
    pub(super) scheme: Option<&'a str>,
    pub(super) configuration: &'a str,
    pub(super) build_num: &'a str,
    pub(super) res: &'a MacosDirectBuildResult,
    pub(super) archived_app_path: PathBuf,
    pub(super) final_archive_path: PathBuf,
    pub(super) archived_dsyms: Vec<PathBuf>,
    pub(super) ipa_path_out: Option<PathBuf>,
    pub(super) ipa_bytes_out: Option<u64>,
    pub(super) export_sec: Option<f64>,
    pub(super) total_seconds: f64,
    pub(super) pull_stats: &'a DirectCasSyncStats,
    pub(super) push_stats: &'a DirectCasSyncStats,
}

pub(super) fn assemble_direct_archive_report(inp: DirectArchiveReportInput<'_>) -> Value {
    let res = inp.res;
    let effective_scheme = inp
        .scheme
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&res.target_name);
    let total_cas = res.cas_hits + res.cas_misses;
    let hit_rate = if total_cas > 0 {
        json!(res.cas_hits as f64 / total_cas as f64)
    } else {
        Value::Null
    };
    let mut out = json!({
        "build_id": local_build_id("local_direct_", inp.build_num),
        "status": "succeeded",
            "engine": "direct",
            "engine_requested": inp.engine_requested.as_str(),
        "engine_fallback_reason": Value::Null,
        "mode": inp.mode,
        "scheme": effective_scheme,
        "configuration": inp.configuration,
        "platform": res.platform,
        "bundle_id": res.bundle_id,
        "app_path": inp.archived_app_path,
        "archive_path": inp.final_archive_path,
        "dsym_paths": inp.archived_dsyms,
        "ipa_path": inp.ipa_path_out,
        "ipa_bytes": inp.ipa_bytes_out,
        "embedded_profile_bundle_ids": res.embedded_profile_bundle_ids,
        "total_seconds": inp.total_seconds,
        "archive_seconds": res.total_seconds,
        "export_seconds": inp.export_sec,
        "upload_seconds": Value::Null,
        "cas_hits": res.cas_hits,
        "cas_misses": res.cas_misses,
        "cas_quarantined": res.cas_quarantined,
        "cache_hits": res.cas_hits,
        "cache_misses": res.cas_misses,
        "cache_hit_rate": hit_rate,
        "phase_timings_ms": res.phase_timings_ms,
        "compiled_swift_targets": res.compiled_swift_targets,
        "cached_swift_targets": res.cached_swift_targets,
        "compiled_spm_targets": res.compiled_spm_targets,
        "cached_spm_targets": res.cached_spm_targets,
        "compiled_actool_catalogs": res.compiled_actool_catalogs,
        "cached_actool_catalogs": res.cached_actool_catalogs,
        "build_number": inp.build_num,
        "asc_write_calls": [],
        "diagnostics": res.diagnostics,
        "warnings": res.warnings,
        "post_upload": Value::Null,
        "xcodebuild_log": Value::Null,
        "cache_setup": Value::Null,
        "cache_report": Value::Null,
    });
    out["cas_entries_reused"] = json!(res.cas_entries_reused);
    out["cas_hits_with_cost"] = json!(res.cas_hits_with_cost);
    out["cas_saved_recompute_ms"] = json!(res.cas_saved_recompute_ms);
    out["explicit_module_hits"] = json!(res.explicit_module_hits);
    out["explicit_module_misses"] = json!(res.explicit_module_misses);
    out["explicit_scan_cache_hits"] = json!(res.explicit_scan_cache_hits);
    out["explicit_module_fallback"] = json!(res.explicit_module_fallback);
    // Targets this run built a slower way (explicit modules, host macros, delegation), with the
    // reason; always present so an empty list means none did.
    out["fallbacks"] = json!(res.perf_audit.direct_fallbacks);
    if !res.delegated_targets.is_empty() {
        out["delegated_targets"] = json!(res.delegated_targets);
    }
    out["remote_cas_pulled"] = json!(inp.pull_stats.remote_cas_pulled);
    out["remote_cas_pull_ms"] = json!(inp.pull_stats.remote_cas_pull_ms);
    out["remote_cas_pushed"] = json!(inp.push_stats.remote_cas_pushed);
    out["remote_cas_push_ms"] = json!(inp.push_stats.remote_cas_push_ms);
    attach_direct_scripts_and_receipt_fields(&mut out, res);
    out
}

pub(super) struct XcodebuildReportInput<'a> {
    pub(super) build_num: &'a str,
    pub(super) mode: &'a str,
    pub(super) scheme: &'a str,
    pub(super) configuration: &'a str,
    pub(super) platform_str: &'a str,
    pub(super) built_app_path: Option<String>,
    pub(super) dsym_paths: Vec<PathBuf>,
    pub(super) archive_path: PathBuf,
    pub(super) kept_ipa_path: Option<PathBuf>,
    pub(super) archive_sec: f64,
    pub(super) export_sec: Option<f64>,
    pub(super) upload_sec: Option<f64>,
    pub(super) total_sec: f64,
    pub(super) hits: u64,
    pub(super) misses: u64,
    pub(super) rate: Option<f64>,
    pub(super) ipa_bytes: Option<u64>,
    pub(super) asc_write_calls: Vec<String>,
    pub(super) diagnostics: Vec<CompilerDiagnostic>,
    pub(super) post_upload: Option<PostUploadSummary>,
    pub(super) xcodebuild_log: Value,
    pub(super) cache_setup: Value,
    pub(super) cache_report: Value,
    pub(super) product_reuse: Value,
    pub(super) phase_timings_ms: Value,
    pub(super) framework_env_warnings: &'a [String],
    pub(super) auto_bumped_short_version: Option<String>,
    pub(super) warm_slot: Option<&'a super::warm_slots::WarmSlotReport>,
}

pub(super) fn read_app_bundle_version(app_path: Option<&str>) -> Option<String> {
    read_app_info_string(app_path, "CFBundleVersion")
}

/// Set a missing or null `bundle_id` from the `CFBundleIdentifier` of the built `app_path`, so
/// every engine reports it.
pub(super) fn fill_bundle_id_from_app(report: &mut Value) {
    if report.get("bundle_id").is_some_and(|v| !v.is_null()) {
        return;
    }
    let Some(obj) = report.as_object_mut() else {
        return;
    };
    let bundle_id = read_app_info_string(
        obj.get("app_path").and_then(Value::as_str),
        "CFBundleIdentifier",
    );
    if let Some(bid) = bundle_id {
        obj.insert("bundle_id".to_string(), json!(bid));
    }
}

/// A non-empty string value of `key` in the Info.plist of the `.app` at `app_path` (iOS layout
/// or macOS `Contents/Info.plist`).
fn read_app_info_string(app_path: Option<&str>, key: &str) -> Option<String> {
    let raw = app_path?.trim();
    if raw.is_empty() {
        return None;
    }
    let app = Path::new(raw);
    let plist_path = if app.join("Info.plist").is_file() {
        app.join("Info.plist")
    } else if app.join("Contents/Info.plist").is_file() {
        app.join("Contents/Info.plist")
    } else {
        return None;
    };
    let val = plist::Value::from_file(&plist_path).ok()?;
    let s = val.as_dictionary()?.get(key)?.as_string()?.trim();
    (!s.is_empty()).then(|| s.to_string())
}

pub(super) fn build_direct_cache_setup_and_report(
    res: &MacosDirectBuildResult,
    cache_dir: &Path,
    pull_stats: &DirectCasSyncStats,
    push_stats: &DirectCasSyncStats,
) -> (Value, Value) {
    let hits = res.cas_hits as u64;
    let misses = res.cas_misses as u64;
    let total = hits + misses;
    let hit_rate = if total > 0 {
        json!(hits as f64 / total as f64)
    } else {
        Value::Null
    };
    let mut decisions = vec![format!("direct local CAS: {}", cache_dir.display())];
    if pull_stats.remote_cas_pulled > 0 {
        decisions.push(format!(
            "remote direct CAS pulled {} entry(s) in {} ms",
            pull_stats.remote_cas_pulled, pull_stats.remote_cas_pull_ms
        ));
    }
    if push_stats.remote_cas_pushed > 0 {
        decisions.push(format!(
            "remote direct CAS pushed {} entry(s) in {} ms",
            push_stats.remote_cas_pushed, push_stats.remote_cas_push_ms
        ));
    }
    let compiled_tasks = (res.compiled_swift_targets
        + res.compiled_spm_targets
        + res.compiled_actool_catalogs
        + res.compiled_clang_units
        + res.compiled_resources
        + res.compiled_delegated_targets) as u64;
    let mut reasons: Vec<Value> = Vec::new();
    if misses > 0 {
        let mut examples: Vec<String> = Vec::new();
        let mut push_example = |s: String| {
            if !s.is_empty() && !examples.contains(&s) {
                examples.push(s);
            }
        };
        for ex in &res.cas_miss_examples {
            push_example(ex.clone());
        }
        let has_specific_link = res
            .cas_miss_examples
            .iter()
            .any(|e| e.starts_with("link '") || e.starts_with("archive '") || e.contains("lipo"));
        let has_specific_sign = res
            .cas_miss_examples
            .iter()
            .any(|e| e.starts_with("sign '"));
        let has_specific_delegated = res
            .cas_miss_examples
            .iter()
            .any(|e| e.starts_with("delegated target '"));
        if res.compiled_swift_targets > 0 {
            push_example(format!(
                "{} Swift target(s) compiled",
                res.compiled_swift_targets
            ));
        }
        if res.compiled_spm_targets > 0 {
            push_example(format!(
                "{} SwiftPM target(s) compiled",
                res.compiled_spm_targets
            ));
        }
        if res.compiled_clang_units > 0 {
            push_example(format!(
                "{} Clang/ObjC unit(s) compiled",
                res.compiled_clang_units
            ));
        }
        if res.compiled_actool_catalogs > 0 {
            push_example(format!(
                "{} asset catalog(s) compiled",
                res.compiled_actool_catalogs
            ));
        }
        if res.compiled_resources > 0 {
            push_example(format!(
                "{} resource/metadata step(s) compiled",
                res.compiled_resources
            ));
        }
        if res.compiled_delegated_targets > 0 && !has_specific_delegated {
            if res.compiled_delegated_targets == res.delegated_targets.len()
                && !res.delegated_targets.is_empty()
            {
                push_example(format!(
                    "{} delegated target(s) built via xcodebuild ({})",
                    res.compiled_delegated_targets,
                    res.delegated_targets.join(", ")
                ));
            } else {
                push_example(format!(
                    "{} delegated target(s) built via xcodebuild",
                    res.compiled_delegated_targets
                ));
            }
        }
        if res.linked_targets > 0 && !has_specific_link {
            push_example(format!("{} target(s) linked", res.linked_targets));
        }
        if res.signed_bundles > 0 && !has_specific_sign {
            push_example(format!("{} bundle(s) signed", res.signed_bundles));
        }
        if examples.is_empty() {
            examples.push(format!(
                "{misses} non-compile build action(s) missed local direct-cas (0 targets compiled; e.g. link, bundle signing, or dSYM generation)"
            ));
        }
        let (reason_code, advice) = if compiled_tasks > 0 {
            (
                "direct_cas_miss",
                "Cold or edited build actions compiled directly and committed to local direct-cas.",
            )
        } else {
            (
                "direct_non_compile_miss",
                "No Swift/Clang/asset/delegated targets compiled; cache miss came from non-compile actions (such as link, bundle signing, or dSYM generation).",
            )
        };
        reasons.push(json!({
            "reason": reason_code,
            "count": misses,
            "advice": advice,
            "examples": examples,
        }));
    }
    let cache_setup = json!({
        "engine": "direct",
        "cache_dir": cache_dir,
        "decisions": decisions,
    });
    let cache_report = json!({
        "engine": "direct",
        "hits": hits,
        "misses": misses,
        "receipt_hit": res.receipt_hit,
        "cacheable_tasks": total,
        "tasks_total": total,
        "tasks_cached": hits,
        "tasks_executed": misses,
        "tasks_compiled": compiled_tasks,
        "hit_rate": hit_rate,
        "reasons": reasons,
        "compiled_swift_targets": res.compiled_swift_targets,
        "cached_swift_targets": res.cached_swift_targets,
        "compiled_spm_targets": res.compiled_spm_targets,
        "cached_spm_targets": res.cached_spm_targets,
        "compiled_actool_catalogs": res.compiled_actool_catalogs,
        "cached_actool_catalogs": res.cached_actool_catalogs,
        "compiled_clang_units": res.compiled_clang_units,
        "compiled_resources": res.compiled_resources,
        "compiled_delegated_targets": res.compiled_delegated_targets,
        "linked_targets": res.linked_targets,
        "signed_bundles": res.signed_bundles,
        "explicit_module_hits": res.explicit_module_hits,
        "explicit_module_misses": res.explicit_module_misses,
    });
    (cache_setup, cache_report)
}

/// Targets kept in `cache_explain.by_target`, most measured miss time first.
const MAX_CACHE_EXPLAIN_TARGETS: usize = 32;
/// Characters of miss examples kept in the one `top_causes` entry.
const MAX_CACHE_EXPLAIN_DETAIL_CHARS: usize = 300;

/// The control plane's `cache_explain` shape (`hits`, `misses`, `by_target`, `top_causes`) built
/// only from what this Direct build measured, or `None` when it measured no cache lookups.
///
/// - `hits` / `misses`: the engine's CAS lookup counters.
/// - `by_target`: per target, the build actions recorded as trace spans: replayed from cache
///   (`hits`) or executed (`misses`), with the measured wall time of the executed ones (`miss_ms`).
/// - `top_causes`: the engine records which entries missed but not why, so every miss is one
///   `unknown` cause carrying the recorded miss examples.
pub(super) fn build_direct_cache_explain(res: &MacosDirectBuildResult) -> Option<Value> {
    let hits = res.cas_hits as u64;
    let misses = res.cas_misses as u64;
    if hits + misses == 0 {
        return None;
    }
    let mut per_target: std::collections::BTreeMap<&str, (u64, u64, f64)> = Default::default();
    for span in &res.trace_spans {
        let target = span.target.trim();
        if target.is_empty() {
            continue;
        }
        let entry = per_target.entry(target).or_default();
        if span.cached {
            entry.0 += 1;
        } else {
            entry.1 += 1;
            if span.duration_ms.is_finite() && span.duration_ms > 0.0 {
                entry.2 += span.duration_ms;
            }
        }
    }
    let mut by_target: Vec<(&str, u64, u64, u64)> = per_target
        .into_iter()
        .map(|(t, (h, m, ms))| (t, h, m, ms.round() as u64))
        .collect();
    by_target.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.0.cmp(b.0)));
    by_target.truncate(MAX_CACHE_EXPLAIN_TARGETS);
    let by_target: Vec<Value> = by_target
        .into_iter()
        .map(|(target, h, m, miss_ms)| {
            json!({ "target": target, "hits": h, "misses": m, "miss_ms": miss_ms })
        })
        .collect();
    let mut top_causes = Vec::new();
    if misses > 0 {
        let mut cause = json!({ "reason": "unknown", "tasks": misses });
        let detail: String = res
            .cas_miss_examples
            .join("; ")
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_CACHE_EXPLAIN_DETAIL_CHARS)
            .collect();
        if !detail.trim().is_empty() {
            cause["detail"] = json!(detail.trim());
        }
        top_causes.push(cause);
    }
    Some(json!({
        "hits": hits,
        "misses": misses,
        "by_target": by_target,
        "top_causes": top_causes,
    }))
}

pub(super) fn assemble_xcodebuild_report(inp: XcodebuildReportInput<'_>) -> Value {
    let is_archive_mode = inp.mode == "archive" || inp.mode == "testflight";
    let effective_build_number: String = if is_archive_mode {
        inp.build_num.to_string()
    } else {
        read_app_bundle_version(inp.built_app_path.as_deref())
            .or_else(|| {
                let b = inp.build_num.trim();
                (!b.is_empty()).then(|| b.to_string())
            })
            .unwrap_or_default()
    };
    let mut out = json!({
        "build_id": local_build_id("local_", inp.build_num),
        "status": "succeeded",
        "mode": inp.mode,
        "scheme": inp.scheme,
        "configuration": inp.configuration,
        "platform": inp.platform_str,
        "app_path": inp.built_app_path,
        "dsym_paths": inp.dsym_paths,
        "archive_path": if is_archive_mode {
            json!(inp.archive_path.to_string_lossy())
        } else {
            Value::Null
        },
        "ipa_path": inp.kept_ipa_path
            .as_ref()
            .map(|p| json!(p.to_string_lossy()))
            .unwrap_or(Value::Null),
        "export_seconds": inp.export_sec,
        "upload_seconds": inp.upload_sec,
        "total_seconds": inp.total_sec,
        "cas_hits": inp.hits,
        "cas_misses": inp.misses,
        "cache_hits": inp.hits,
        "cache_misses": inp.misses,
        "cache_hit_rate": inp.rate,
        "ipa_bytes": inp.ipa_bytes,
        "build_number": effective_build_number,
        "asc_write_calls": inp.asc_write_calls,
        "diagnostics": inp.diagnostics,
        "warnings": inp.framework_env_warnings,
        "post_upload": inp.post_upload,
        "xcodebuild_log": inp.xcodebuild_log,
        "cache_setup": inp.cache_setup,
        "cache_report": inp.cache_report,
        "product_reuse": inp.product_reuse,
        "phase_timings_ms": inp.phase_timings_ms,
    });
    if is_archive_mode {
        out["archive_seconds"] = json!(inp.archive_sec);
    }
    if let Some(bumped) = inp.auto_bumped_short_version {
        out["auto_bumped_short_version"] = json!(bumped);
    }
    if let Some(ws) = inp.warm_slot {
        out["warm_slot"] = json!(ws);
    }
    attach_framework_env_warnings(&mut out, inp.framework_env_warnings);
    out
}

pub(super) fn finalize_xcodebuild_pipeline_json(
    val: &mut Value,
    engine_requested: LocalBuildEngine,
    engine_fallback_reason: Option<&str>,
    cas_shutdown_ms: f64,
    pipeline_total_ms: f64,
) {
    if let Some(obj) = val.as_object_mut() {
        obj.entry("engine".to_string())
            .or_insert_with(|| json!("xcodebuild"));
        obj.entry("engine_requested".to_string())
            .or_insert_with(|| json!(engine_requested.as_str()));
        if let Some(reason) = engine_fallback_reason {
            obj.insert("engine_fallback_reason".to_string(), json!(reason));
        }
    }
    if let Some(pt) = val
        .get_mut("phase_timings_ms")
        .and_then(|v| v.as_object_mut())
    {
        pt.insert("cas_shutdown_ms".into(), json!(cas_shutdown_ms));
        pt.insert("pipeline_total_ms".into(), json!(pipeline_total_ms));
    }
}

/// `build_id` of a local build: `prefix` plus the build number and `Z`, because build numbers
/// are UTC minutes (`YYYYMMDDHHMM`, see `next_monotonic_build_number`), not local time.
pub(crate) fn local_build_id(prefix: &str, build_num: &str) -> String {
    let num = build_num.trim();
    if num.is_empty() {
        prefix.trim_end_matches('_').to_string()
    } else {
        format!("{prefix}{num}Z")
    }
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
