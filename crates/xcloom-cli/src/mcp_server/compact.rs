//! Context-budget compaction and diagnostic enrichment for MCP tool responses.
//!
//! Prevents failing builds or verbose tool outputs from flooding an LLM's context window with
//! tens of kilobytes of raw compiler logs:
//! - On failed `xcloom_build` / `xcloom_testflight` calls, attaches top `xcloom explain`
//!   root-cause diagnoses plus compiler errors enriched with `+/- 3` surrounding source lines
//!   and Swift/Clang Fix-It hints while linking to the full `xcodebuild_log` path on disk.
//! - Drops `null`, `""`, `[]` and `{}` members from JSON results and writes them without
//!   indentation ([`prune_empty`]); CLI `--json` output is not affected.
//! - Enforces a configurable byte ceiling (`XCLOOM_MCP_MAX_OUTPUT_BYTES`, default `16_384`) on
//!   compact tool outputs unless the caller explicitly requests `full_output: true`.

use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use xcloom_core::diagnostics::{
    enrich_diagnostics_with_context_and_fix_its, parse_xcode_diagnostics, CompilerDiagnostic,
};
use xcloom_core::explain::explain_error_text;

pub(super) const DEFAULT_MCP_MAX_OUTPUT_BYTES: usize = 16_384;
const MAX_LOG_TAIL_READ_BYTES: u64 = 512 * 1024;
const MAX_COMPACT_ERRORS: usize = 8;
const MAX_COMPACT_WARNINGS: usize = 5;
const SOURCE_CONTEXT_RADIUS: usize = 3;

pub(super) fn mcp_max_output_bytes() -> usize {
    std::env::var("XCLOOM_MCP_MAX_OUTPUT_BYTES")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1024)
        .unwrap_or(DEFAULT_MCP_MAX_OUTPUT_BYTES)
}

fn read_log_tail_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len > max_bytes {
        let _ = file.seek(SeekFrom::Start(len - max_bytes));
    }
    let mut buf = Vec::with_capacity(len.min(max_bytes) as usize);
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn compact_build_failure_payload(args: &Value, body: &str, doc: &mut Value) {
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    let status = obj.get("status").and_then(Value::as_str).unwrap_or("");
    if crate::build_flow::build_status_is_success(status) {
        return;
    }

    fn path(value: &Value) -> Option<&Path> {
        let value = value.as_str()?.trim();
        (!value.is_empty()).then(|| Path::new(value))
    }
    let repo_dir = path(&args["repo_dir"]);
    let log_path = obj.get("xcodebuild_log").and_then(path);
    let raw_log = log_path.and_then(|p| read_log_tail_bounded(p, MAX_LOG_TAIL_READ_BYTES));

    let mut diags: Vec<CompilerDiagnostic> = obj
        .get("diagnostics")
        .and_then(|v| serde_json::from_value::<Vec<CompilerDiagnostic>>(v.clone()).ok())
        .unwrap_or_default();
    if diags.is_empty()
        && let Some(ref log_txt) = raw_log
    {
        diags = parse_xcode_diagnostics(log_txt, repo_dir, MAX_COMPACT_ERRORS + 4);
    }
    let error_diags: Vec<CompilerDiagnostic> = diags
        .into_iter()
        .filter(|d| d.severity == "error")
        .take(MAX_COMPACT_ERRORS)
        .collect();
    let enriched = enrich_diagnostics_with_context_and_fix_its(
        &error_diags,
        raw_log.as_deref(),
        repo_dir,
        SOURCE_CONTEXT_RADIUS,
    );

    let explain_input = raw_log.as_deref().unwrap_or(body);
    let explain_rep = explain_error_text(explain_input, repo_dir);
    let top_explain: Vec<Value> = explain_rep
        .diagnoses
        .into_iter()
        .take(3)
        .map(|d| {
            json!({
                "id": d.id,
                "severity": d.severity,
                "title": d.title,
                "root_cause": d.root_cause,
                "suggested_commands": d.suggested_commands,
            })
        })
        .collect();

    const FIELDS: &[&str] = &[
        "ok",
        "build_id",
        "status",
        "mode",
        "scheme",
        "platform",
        "engine",
        "engine_requested",
        "engine_fallback_reason",
        "total_seconds",
        "xcodebuild_log",
        "phase_timings_ms",
        "device_feedback",
    ];
    let has_verbose_fields = obj
        .keys()
        .any(|k| !matches!(k.as_str(), "error" | "detail") && !FIELDS.contains(&k.as_str()));
    if enriched.is_empty() && top_explain.is_empty() && !has_verbose_fields {
        return;
    }

    if let Some(detail) = obj.remove("detail") {
        obj.entry("error").or_insert(detail);
    }
    obj.retain(|key, _| {
        matches!(key.as_str(), "error" | "warnings") || FIELDS.contains(&key.as_str())
    });
    if let Some(warnings) = obj.get_mut("warnings").and_then(Value::as_array_mut) {
        warnings.truncate(MAX_COMPACT_WARNINGS);
    }
    obj.insert("compact".into(), json!(true));
    obj.insert("diagnostics".into(), json!(enriched));
    obj.insert("explain".into(), Value::Array(top_explain));
}

/// Lists of side effects. Empty, they state that nothing outside the result changed (a dry-run
/// plan with no external changes, a build that made no App Store Connect writes, a prune that
/// deleted nothing), so [`prune_empty`] keeps them.
const SIDE_EFFECT_LISTS: &[&str] = &[
    "external_changes",
    "asc_write_calls",
    "deleted_paths",
    "removed_paths",
    "removed_files",
];

/// Removes object members that carry no information: `null`, `""`, `[]` and `{}`, including
/// objects and arrays that become empty once their own members are removed. `false`, `0`,
/// array items (an item's position can matter) and [`SIDE_EFFECT_LISTS`] are kept.
pub(super) fn prune_empty(v: &mut Value) {
    fn is_empty(v: &Value) -> bool {
        match v {
            Value::Null => true,
            Value::String(s) => s.is_empty(),
            Value::Array(a) => a.is_empty(),
            Value::Object(m) => m.is_empty(),
            Value::Bool(_) | Value::Number(_) => false,
        }
    }
    match v {
        Value::Object(m) => {
            m.values_mut().for_each(prune_empty);
            m.retain(|k, child| !is_empty(child) || SIDE_EFFECT_LISTS.contains(&k.as_str()));
        }
        Value::Array(items) => items.iter_mut().for_each(prune_empty),
        _ => {}
    }
}

/// Errors before a report carry the same redacted diagnostic twice. Share the budget,
/// reserving room for the machine-readable error even for a large compiler log.
pub(super) fn error_items(doc: Value, args: &Value, budget: usize) -> (String, String) {
    let error = &doc["error"];
    let message = error["message"].as_str().unwrap_or_default();
    if args["full_output"] == true {
        return (message.to_owned(), doc.to_string());
    }
    let text = if message.len() > budget / 2 {
        let line = error["summary"].as_str().unwrap_or(message);
        &line[..line.floor_char_boundary(budget / 4)]
    } else {
        message
    };
    let remaining = budget - text.len();
    (text.to_owned(), fit_json(doc, remaining))
}

/// Work on one document. Shorten diagnostics only when the compact result exceeds the
/// budget. Identifiers and feedback events must remain whole for retries and delivery.
fn fit_json(mut doc: Value, budget: usize) -> String {
    fn cap(v: &mut Value, keep: usize, limit: usize, omitted: &mut usize, clipped: &mut bool) {
        match v {
            Value::Array(items) => {
                *omitted += items.len().saturating_sub(keep);
                items.truncate(keep);
                for child in items {
                    cap(child, keep, limit, omitted, clipped);
                }
            }
            Value::Object(map) => {
                for (key, child) in map {
                    if key == "device_feedback" {
                        crate::preview_live::feedback_inbox::cap_feedback(child, keep, omitted);
                    } else if matches!(key.as_str(), "message" | "last_failure_message")
                        && let Value::String(text) = child
                        && text.len() > limit
                    {
                        text.truncate(text.floor_char_boundary(limit - 3));
                        text.push_str("...");
                        *clipped = true;
                    } else {
                        cap(child, keep, limit, omitted, clipped);
                    }
                }
            }
            _ => {}
        }
    }

    prune_empty(&mut doc);
    let text = doc.to_string();
    if text.len() <= budget {
        return text;
    }
    // An all-tests plan can repeat the same fallback once per target.
    if let Some(plan) = doc.get_mut("affected_tests")
        && plan["mode"] == "all_tests"
        && let Some(reason) = plan["fallback_reason"].as_str()
    {
        let shared = json!([reason]);
        if let Some(map) = plan.as_object_mut()
            && let Some(reasons) = map.get_mut("reasons").and_then(Value::as_object_mut)
        {
            reasons.retain(|_, value| *value != shared);
            if reasons.is_empty() {
                map.remove("reasons");
            }
        }
    }
    let mut omitted = 0;
    let mut clipped = false;
    let hint = "Use full_output: true if safe to repeat";
    let limit = (budget / 8).max(4);
    for keep in [usize::MAX, 50, 20, 10, 5, 3, 1] {
        // A bare array cannot carry a notice that some rows are missing.
        if doc.is_array() {
            break;
        }
        let before = omitted;
        cap(&mut doc, keep, limit, &mut omitted, &mut clipped);
        if keep != usize::MAX && omitted == before {
            continue;
        }
        if (omitted > 0 || clipped)
            && let Some(obj) = doc.as_object_mut()
        {
            let mut note = json!({"items_omitted": omitted, "hint": hint});
            if omitted > 0 {
                note["arrays_capped_at"] = json!(keep);
            }
            if clipped {
                note["messages_clipped"] = json!(true);
            }
            obj.insert("mcp_truncated".into(), note);
        }
        let text = doc.to_string();
        if text.len() <= budget {
            return text;
        }
    }
    // Keep the tool result if just one indivisible feedback event exceeds the budget.
    if let Some(obj) = doc.as_object_mut()
        && obj.remove("device_feedback").is_some()
    {
        let note = obj
            .entry("mcp_truncated")
            .or_insert_with(|| json!({"hint":hint}));
        if let Some(note) = note.as_object_mut() {
            note.insert("feedback_omitted".into(), json!(true));
        }
        let text = doc.to_string();
        if text.len() <= budget {
            return text;
        }
    }
    // An identifier or unbounded map may still not fit. Never send a JSON fragment.
    let mut summary = json!({"mcp_truncated":{"result_omitted":true,"hint":hint}});
    if let Some(ok) = doc["ok"].as_bool() {
        summary["ok"] = json!(ok);
    }
    if let Some(code) = doc["error"]["code"].as_str().filter(|s| s.len() <= 100) {
        summary["error"] = json!({"code":code});
        if code == "test_failed" && doc["error"]["stage"] == "build" {
            summary["error"]["stage"] = json!("build");
        }
        if let Some(exit) = doc["error"]["exit_code"].as_i64() {
            summary["error"]["exit_code"] = json!(exit);
        }
    }
    for k in ["executed", "passed", "failed"] {
        if let Some(count) = doc[k].as_u64() {
            summary[k] = json!(count);
        }
    }
    if let Some(id) = doc["failures"][0]["test_case"]
        .as_str()
        .filter(|s| s.len() < budget)
    {
        let mut with_id = summary.clone();
        with_id["failures"] = json!([{"test_case":id}]);
        let text = with_id.to_string();
        if text.len() <= budget {
            return text;
        }
    }
    summary.to_string()
}

/// Apply compact error enrichment, empty-field pruning and context-budget capping to an MCP tool
/// output payload. `full_output: true` returns the tool's text unchanged.
pub(super) fn apply_mcp_context_budget(
    name: &str,
    args: &Value,
    mut out: String,
    max_bytes: usize,
) -> String {
    if args["full_output"].as_bool() == Some(true) {
        return out;
    }
    if let Ok(mut doc @ (Value::Object(_) | Value::Array(_))) =
        serde_json::from_str::<Value>(out.trim())
    {
        if super::registry::compacts_build_failure(name)
            && args["action"].as_str() != Some("bisect")
        {
            compact_build_failure_payload(args, out.trim(), &mut doc);
        }
        return fit_json(doc, max_bytes);
    }
    if out.len() <= max_bytes {
        return out;
    }
    let total_bytes = out.len();
    let footer = format!(
        "\n... [xcloom mcp compact: truncated {} of {} bytes; pass full_output: true to retrieve full output]",
        total_bytes.saturating_sub(max_bytes),
        total_bytes
    );
    let keep = max_bytes.saturating_sub(footer.len()).max(256);
    let prefix = &out[..out.floor_char_boundary(keep)];
    let cut_at_nl = prefix.rfind('\n').unwrap_or(prefix.len());
    out.truncate(cut_at_nl);
    out.push_str(&footer);
    out
}

#[cfg(test)]
#[path = "compact_tests.rs"]
mod tests;
