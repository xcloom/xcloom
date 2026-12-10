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

fn wants_full_output(args: &Value) -> bool {
    args["full_output"].as_bool() == Some(true)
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

fn compact_build_failure_payload(args: &Value, text: &str) -> Option<String> {
    let body = text.trim();
    let mut val: Value = serde_json::from_str(body).ok()?;
    let obj = val.as_object_mut()?;
    let status = obj.get("status").and_then(Value::as_str).unwrap_or("");
    if crate::build_flow::build_status_is_success(status) {
        return None;
    }

    let repo_dir = args["repo_dir"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Path::new);
    let log_path = obj
        .get("xcodebuild_log")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Path::new);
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

    let warnings: Vec<Value> = obj
        .get("warnings")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().take(MAX_COMPACT_WARNINGS).cloned().collect())
        .unwrap_or_default();

    let has_verbose_fields = obj.keys().any(|k| {
        !matches!(
            k.as_str(),
            "ok" | "build_id"
                | "status"
                | "mode"
                | "scheme"
                | "platform"
                | "engine"
                | "engine_requested"
                | "engine_fallback_reason"
                | "total_seconds"
                | "xcodebuild_log"
                | "phase_timings_ms"
                | "error"
                | "detail"
                | "device_feedback"
        )
    });
    if enriched.is_empty() && top_explain.is_empty() && !has_verbose_fields {
        return None;
    }

    let mut compact_obj = serde_json::Map::new();
    for key in [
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
    ] {
        if let Some(v) = obj.get(key)
            && !v.is_null()
        {
            compact_obj.insert(key.to_string(), v.clone());
        }
    }
    compact_obj.insert("compact".to_string(), json!(true));
    if !enriched.is_empty() {
        compact_obj.insert(
            "diagnostics".to_string(),
            serde_json::to_value(&enriched).ok()?,
        );
    }
    if !top_explain.is_empty() {
        compact_obj.insert("explain".to_string(), Value::Array(top_explain));
    }
    if !warnings.is_empty() {
        compact_obj.insert("warnings".to_string(), Value::Array(warnings));
    }
    if let Some(err_str) = obj.get("error").or_else(|| obj.get("detail")) {
        compact_obj.insert("error".to_string(), err_str.clone());
    }
    // Feedback from the user's iPhone is never compacted away: its cursor moves only when the
    // agent gets it.
    if let Some(fb) = obj.get("device_feedback") {
        compact_obj.insert("device_feedback".to_string(), fb.clone());
    }

    serde_json::to_string(&Value::Object(compact_obj)).ok()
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

/// A JSON object or array result, pruned and written on one line; any other text unchanged.
fn compact_json_text(text: String) -> String {
    match serde_json::from_str::<Value>(text.trim()) {
        Ok(mut doc @ (Value::Object(_) | Value::Array(_))) => {
            prune_empty(&mut doc);
            serde_json::to_string(&doc).unwrap_or(text)
        }
        _ => text,
    }
}

/// Fits a JSON document into `max_bytes` while keeping it valid JSON: long arrays keep their
/// first items (50, then 20, 10, 5, 3, 1) and `mcp_truncated` says how many were left out.
/// `None` when even one item per array does not fit.
fn cap_json_arrays(doc: &Value, max_bytes: usize) -> Option<String> {
    fn cap(v: &Value, keep: usize, omitted: &mut usize) -> Value {
        match v {
            Value::Array(items) => {
                *omitted += items.len().saturating_sub(keep);
                Value::Array(
                    items
                        .iter()
                        .take(keep)
                        .map(|i| cap(i, keep, omitted))
                        .collect(),
                )
            }
            Value::Object(m) => Value::Object(
                m.iter()
                    .map(|(k, v)| (k.clone(), cap(v, keep, omitted)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    for keep in [50usize, 20, 10, 5, 3, 1] {
        let mut omitted = 0usize;
        let mut capped = cap(doc, keep, &mut omitted);
        if let Some(obj) = capped.as_object_mut() {
            obj.insert(
                "mcp_truncated".into(),
                json!({
                    "arrays_capped_at": keep,
                    "items_omitted": omitted,
                    "hint": "pass full_output: true for the whole result",
                }),
            );
        }
        let text = serde_json::to_string(&capped).ok()?;
        if text.len() <= max_bytes {
            return Some(text);
        }
    }
    None
}

fn truncate_utf8_on_char_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Apply compact error enrichment, empty-field pruning and context-budget capping to an MCP tool
/// output payload. `full_output: true` returns the tool's text unchanged.
pub(super) fn apply_mcp_context_budget(
    name: &str,
    args: &Value,
    text: String,
    max_bytes: usize,
) -> String {
    if wants_full_output(args) {
        return text;
    }
    let out = if matches!(name, "xcloom_build" | "xcloom_testflight")
        && args["action"].as_str() != Some("bisect")
    {
        compact_build_failure_payload(args, &text).unwrap_or(text)
    } else {
        text
    };
    let mut out = compact_json_text(out);

    if out.len() <= max_bytes {
        return out;
    }
    if let Some(capped) = serde_json::from_str::<Value>(out.trim())
        .ok()
        .and_then(|doc| cap_json_arrays(&doc, max_bytes))
    {
        return capped;
    }
    let total_bytes = out.len();
    let footer = format!(
        "\n... [xcloom mcp compact: truncated {} of {} bytes; pass full_output: true to retrieve full output]",
        total_bytes.saturating_sub(max_bytes),
        total_bytes
    );
    let keep = max_bytes.saturating_sub(footer.len()).max(256);
    let prefix = truncate_utf8_on_char_boundary(&out, keep);
    let cut_at_nl = prefix.rfind('\n').unwrap_or(prefix.len());
    out.truncate(cut_at_nl);
    out.push_str(&footer);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed build is compacted, but the iPhone feedback attached to it stays whole: a
    /// minimal failure (only status fields) with feedback is compacted rather than passed
    /// through, and the feedback survives either way.
    #[test]
    fn compaction_keeps_device_feedback() {
        let fb = json!([{
            "artifacts_dir": "/cache/preview-artifacts/repos/p-1a2b3c4d",
            "seen_through": 7,
            "events": [{"seq": 7, "kind": "pin", "summary": "pin at A.swift:3: bigger"}],
            "not_shown": 1,
        }]);
        let payload = serde_json::to_string(&json!({
            "build_id": "local-2",
            "status": "failed",
            "error": "Command failed",
            "device_feedback": fb,
        }))
        .unwrap();
        let out = apply_mcp_context_budget("xcloom_build", &json!({}), payload, 16_384);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["device_feedback"], fb, "{out}");
        assert_eq!(v["status"], "failed");
    }

    #[test]
    fn compact_build_failure_attaches_source_context_fix_its_and_explain_within_budget() {
        let td = tempfile::tempdir().unwrap();
        let src_dir = td.path().join("Sources/App");
        fs::create_dir_all(&src_dir).unwrap();
        let swift_file = src_dir.join("Checkout.swift");
        fs::write(
            &swift_file,
            "import Foundation\n\nstruct Checkout {\n    let totalCount = 5\n    func compute() -> Int {\n        return totalCont + 1\n    }\n    func helper() {}\n}\n",
        )
        .unwrap();

        let log_path = td.path().join("build.log");
        let mut raw_log = String::new();
        for i in 0..400 {
            raw_log.push_str(&format!(
                "CompileSwift normal arm64 /tmp/Noise{i}.swift — verbose compiler trace line padding\n"
            ));
        }
        raw_log.push_str(&format!(
            "{}:6:16: error: cannot find 'totalCont' in scope\n\
                     return totalCont + 1\n\
                            ^~~~~~~~~\n\
             {}:4:9: note: did you mean 'totalCount'?\n\
                 let totalCount = 5\n\
                     ^~~~~~~~~~\n\
             ** BUILD FAILED **\n",
            swift_file.display(),
            swift_file.display()
        ));
        fs::write(&log_path, &raw_log).unwrap();

        let payload = serde_json::to_string_pretty(&json!({
            "build_id": "local-1",
            "status": "failed",
            "engine": "direct",
            "scheme": "Demo",
            "platform": "ios-simulator",
            "xcodebuild_log": log_path.display().to_string(),
            "warnings": (0..30).map(|i| format!("deprecated API warning #{i}")).collect::<Vec<_>>(),
            "device_feedback": [{"artifacts_dir": "/p/a", "seen_through": 3, "not_shown": 1}],
        }))
        .unwrap();
        let args = json!({ "repo_dir": td.path().display().to_string() });
        let compacted = apply_mcp_context_budget("xcloom_build", &args, payload.clone(), 16_384);
        assert!(
            compacted.len() < 4096,
            "expected compact payload, got {} bytes",
            compacted.len()
        );
        let v: Value = serde_json::from_str(&compacted).unwrap();
        assert_eq!(v["compact"], true);
        assert_eq!(
            v["device_feedback"][0]["seen_through"], 3,
            "feedback survives compaction"
        );
        assert_eq!(
            v["warnings"].as_array().unwrap().len(),
            MAX_COMPACT_WARNINGS
        );
        let d0 = &v["diagnostics"][0];
        assert_eq!(d0["file"], "Sources/App/Checkout.swift");
        assert_eq!(d0["line"], 6);
        let ctx = d0["source_context"]
            .as_str()
            .expect("source_context missing");
        assert!(ctx.contains("3 | struct Checkout"), "got ctx:\n{ctx}");
        assert!(
            ctx.contains(">    6 |         return totalCont + 1"),
            "got ctx:\n{ctx}"
        );
        assert!(ctx.contains("8 |     func helper()"), "got ctx:\n{ctx}");
        let fix_its = d0["fix_its"].as_array().expect("fix_its missing");
        assert!(
            fix_its
                .iter()
                .any(|f| f.as_str().is_some_and(|s| s.contains("totalCount"))),
            "expected Swift did-you-mean Fix-It, got: {fix_its:?}"
        );

        // Opting into full_output bypasses compaction.
        let full = apply_mcp_context_budget(
            "xcloom_build",
            &json!({ "repo_dir": td.path().display().to_string(), "full_output": true }),
            payload.clone(),
            512,
        );
        assert_eq!(full, payload);
    }

    /// Before/after table for the empty-field pruning every MCP JSON result goes through.
    #[test]
    fn mcp_results_drop_null_and_empty_fields_but_keep_false_and_zero() {
        let cases: &[(&str, &str)] = &[
            (
                r#"{"ok": true, "error": null, "warnings": [], "note": "", "meta": {}, "passed": false, "failed": 0}"#,
                r#"{"failed":0,"ok":true,"passed":false}"#,
            ),
            // Objects and arrays emptied by pruning go too, at any depth.
            (
                r#"{"ok": true, "report": {"a": null, "b": [], "c": {"d": ""}}, "n": 0.0}"#,
                r#"{"n":0.0,"ok":true}"#,
            ),
            // Array items keep their positions; objects inside them are pruned.
            (
                r#"{"items": [null, "", {}, 0, false, {"x": null, "y": 1}]}"#,
                r#"{"items":[null,"",{},0,false,{"y":1}]}"#,
            ),
            // An empty side-effect list is an answer: nothing changed.
            (
                r#"{"status": "dry_run", "external_changes": [], "asc_write_calls": [], "deleted_paths": [], "skipped": []}"#,
                r#"{"asc_write_calls":[],"deleted_paths":[],"external_changes":[],"status":"dry_run"}"#,
            ),
            // Whitespace is text, not an empty string.
            (r#"{"sep": " ", "tab": "\t"}"#, r#"{"sep":" ","tab":"\t"}"#),
            (r#"[{"a": null}, {"b": 2}]"#, r#"[{},{"b":2}]"#),
            (r#"{}"#, r#"{}"#),
            // Not a JSON object or array: left as it is.
            ("plain text\n  indented\n", "plain text\n  indented\n"),
            ("42", "42"),
            ("null", "null"),
        ];
        for (before, after) in cases {
            let got =
                apply_mcp_context_budget("xcloom_xray", &json!({}), before.to_string(), 16_384);
            match serde_json::from_str::<Value>(after) {
                Ok(want @ (Value::Object(_) | Value::Array(_))) => {
                    assert_eq!(
                        serde_json::from_str::<Value>(&got).unwrap(),
                        want,
                        "{before}"
                    );
                    assert_eq!(got.len(), after.len(), "not written compactly: {got}");
                }
                _ => assert_eq!(got, *after, "before: {before}"),
            }
        }
        // Indented results come back on one line.
        let pretty = serde_json::to_string_pretty(&json!({"ok": true, "a": [1, 2]})).unwrap();
        let got = apply_mcp_context_budget("xcloom_xray", &json!({}), pretty, 16_384);
        assert!(!got.contains('\n') && !got.contains(": "), "{got}");
        // `full_output: true` returns the tool's text unchanged.
        let raw = r#"{"ok": true, "error": null}"#.to_string();
        assert_eq!(
            apply_mcp_context_budget(
                "xcloom_xray",
                &json!({"full_output": true}),
                raw.clone(),
                16
            ),
            raw
        );
    }

    #[test]
    fn oversized_json_stays_valid_json_with_capped_arrays() {
        let doc = json!({
            "ok": true,
            "report": {"top_files": (0..400).map(|i| format!("Payload/App.app/file-{i}.png")).collect::<Vec<_>>()},
        });
        let text = serde_json::to_string_pretty(&doc).unwrap();
        let capped = apply_mcp_context_budget("xcloom_xray", &json!({}), text, 2048);
        assert!(capped.len() <= 2048, "{} bytes", capped.len());
        let v: Value = serde_json::from_str(&capped).expect("capped output is JSON");
        assert_eq!(v["ok"], true);
        let kept = v["report"]["top_files"].as_array().unwrap().len();
        assert!((1..400).contains(&kept), "{kept}");
        assert_eq!(v["mcp_truncated"]["items_omitted"], 400 - kept);
    }

    #[test]
    fn generic_context_budget_caps_oversized_tool_text_cleanly() {
        let huge = "log line\n".repeat(4000);
        let capped = apply_mcp_context_budget("xcloom_logs", &json!({}), huge.clone(), 2048);
        assert!(capped.len() <= 2048);
        assert!(capped.contains("full_output: true"));
        let bypassed = apply_mcp_context_budget(
            "xcloom_logs",
            &json!({"full_output": true}),
            huge.clone(),
            2048,
        );
        assert_eq!(bypassed.len(), huge.len());
    }
}
