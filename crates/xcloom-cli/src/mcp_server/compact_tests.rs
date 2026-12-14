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
        let got = apply_mcp_context_budget("xcloom_xray", &json!({}), before.to_string(), 16_384);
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
fn large_test_plans_keep_targets_and_distinct_reasons() {
    let targets: Vec<_> = (0..97).map(|i| format!("Feature{i}Tests")).collect();
    let reason = "Unresolved package manifest. ".repeat(10);
    let mut reasons = json!({});
    for target in &targets {
        reasons[target] = json!([reason]);
    }
    reasons[&targets[0]] = json!([reason, "Changed file"]);
    let original = json!({
        "dry_run": true, "executed": 0,
        "affected_tests": {"mode": "all_tests", "fallback_reason": reason,
                           "affected_targets": targets, "reasons": reasons}
    });
    let raw = original.to_string();
    let compact = apply_mcp_context_budget(
        "xcloom_test",
        &json!({}),
        raw.clone(),
        DEFAULT_MCP_MAX_OUTPUT_BYTES,
    );
    assert!(compact.len() <= DEFAULT_MCP_MAX_OUTPUT_BYTES);
    let result: Value = serde_json::from_str(&compact).expect("large test plan is JSON");
    assert_eq!(result["executed"], 0);
    let plan = &result["affected_tests"];
    assert_eq!(plan["affected_targets"], json!(targets));
    assert_eq!(plan["fallback_reason"], reason);
    assert_eq!(
        plan["reasons"],
        json!({(targets[0].clone()): [reason, "Changed file"]})
    );
    assert_eq!(
        apply_mcp_context_budget(
            "xcloom_test",
            &json!({"full_output":true}),
            raw.clone(),
            DEFAULT_MCP_MAX_OUTPUT_BYTES,
        ),
        raw
    );
}

#[test]
fn large_failure_text_preserves_the_retry_id_and_outcome() {
    let id = "UnitTests/Strings/roundTrip()";
    let message = "failed \n\"\u{1f4a1}".repeat(3000);
    let raw = json!({
        "ok": false, "executed": 1, "failed": 1,
        "error": {"code":"test_failed","message":"1 of 1 failed"},
        "failures": [{"test_case":id, "message":message}],
        "flake_report":{"outcomes":[{"last_failure_message":message}]}
    })
    .to_string();
    for limit in [1024, DEFAULT_MCP_MAX_OUTPUT_BYTES] {
        let text = apply_mcp_context_budget("xcloom_test", &json!({}), raw.clone(), limit);
        assert!(text.len() <= limit);
        let result: Value = serde_json::from_str(&text).expect("machine-readable failure");
        assert_eq!(result["ok"], false);
        assert_eq!(result["failed"], 1);
        assert_eq!(result["executed"], 1);
        assert_eq!(result["error"]["code"], "test_failed");
        assert_eq!(result["failures"][0]["test_case"], id);
        let detail = &result["failures"][0]["message"];
        assert!(detail.as_str().unwrap().starts_with("failed \n\"\u{1f4a1}"));
        assert_eq!(
            result["flake_report"]["outcomes"][0]["last_failure_message"],
            *detail
        );
        assert_eq!(result["mcp_truncated"]["messages_clipped"], true);
    }
    assert_eq!(
        apply_mcp_context_budget(
            "xcloom_test",
            &json!({"full_output":true}),
            raw.clone(),
            1024
        ),
        raw
    );
}

#[test]
fn unfit_feedback_is_omitted_without_acknowledging_a_partial_event() {
    let doc = json!({"ok":true,"device_feedback":[{"artifacts_dir":"job","seen_through":7,
        "events":[{"seq":7,"message":"x".repeat(20000)}]}]});
    let text = apply_mcp_context_budget("xcloom_hot", &json!({}), doc.to_string(), 1024);
    assert!(text.len() <= 1024);
    let result: Value = serde_json::from_str(&text).expect("machine-readable overflow");
    assert_eq!(result["ok"], true);
    assert_eq!(result["mcp_truncated"]["feedback_omitted"], true);
    assert!(result.get("device_feedback").is_none());
}

#[test]
fn indivisible_values_leave_an_explicit_omission_and_whole_error_code() {
    let id = "segment/".repeat(1024);
    let payload = json!({"ok":false, "error":{"code":"test_failed"}, "log_path":id,
        "executed": 3, "passed": 1, "failed": 2, "failures":[{"test_case":"Tests/A/x()"},{"test_case":id}]});
    let text = apply_mcp_context_budget("xcloom_test", &json!({}), payload.to_string(), 1024);
    let reply: Value = serde_json::from_str(&text).unwrap();
    assert!(text.len() <= 1024);
    assert_eq!(reply["ok"], false);
    assert_eq!(reply["error"]["code"], "test_failed");
    assert!(reply.get("log_path").is_none());
    assert_eq!(reply["executed"], 3);
    assert_eq!(reply["passed"], 1);
    assert_eq!(reply["failed"], 2);
    assert_eq!(reply["failures"], json!([{"test_case":"Tests/A/x()"}]));
    assert_eq!(reply["mcp_truncated"]["result_omitted"], true);
    let text = apply_mcp_context_budget("xcloom_test", &json!({}), json!([id]).to_string(), 1024);
    let reply: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(reply["mcp_truncated"]["result_omitted"], true);
    assert!(reply.get("ok").is_none());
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

#[test]
fn capped_feedback_keeps_whole_events_and_resumes_at_the_displayed_cursor() {
    let shots = ["a.png", "b.png", "c.png", "d.png", "e.png", "f.png"];
    let events: Vec<_> = (1..=5)
        .map(|n| {
            json!({
                "seq": n * 10, "note": "a".repeat(700), "screenshot_paths": shots
            })
        })
        .collect();
    let payload = json!({"ok":true, "device_feedback":[{
        "artifacts_dir":"/cache/test", "events":events, "not_shown":2,
        "seen_through":50, "wait_command":"xcloom tunnel wait --since-seq 50 --json"
    }]});
    let text = apply_mcp_context_budget("xcloom_hot", &json!({}), payload.to_string(), 3_000);
    assert!(text.len() <= 3_000);
    let reply: Value = serde_json::from_str(&text).unwrap();
    let group = &reply["device_feedback"][0];
    assert_eq!(group["events"], json!(events[..3]));
    assert_eq!(group["seen_through"], 30);
    assert_eq!(group["not_shown"], 4);
    assert!(group["wait_command"]
        .as_str()
        .unwrap()
        .ends_with("--since-seq 30 --json"));
    assert_eq!(reply["mcp_truncated"]["items_omitted"], 2);
}

#[test]
fn pre_report_error_bounds_both_items_without_inventing_test_results() {
    let reason = "sandbox_apply: Operation not permitted";
    let msg = format!(
        "swiftc failed:\n{reason}\nhttps://user:private-part@example.invalid/log\n{}end",
        "log \"\u{1f4a1}\"\n".repeat(5000)
    );
    let doc = crate::output::render_cli_error_json(&anyhow::anyhow!("{msg}"), 1);
    let (brief, report) = error_items(doc, &json!({}), 1024);
    assert!(brief.len() + report.len() <= 1024);
    assert!(brief.contains(reason));
    assert!(!brief.contains("private-part") && !report.contains("private-part"));
    let compact: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(compact["error"]["exit_code"], 1);
    assert_eq!(compact["error"]["code"], "runtime_error");
    for full in [false, true] {
        let result = crate::mcp_server::tool_call_result(
            "xcloom_test",
            &json!({"full_output":full}),
            Err(anyhow::anyhow!("{msg}")),
        );
        assert_eq!(result["isError"], true);
        let text = result["content"][0]["text"].as_str().unwrap();
        let json = result["content"][1]["text"].as_str().unwrap();
        assert!(text.contains(reason) && !text.contains("private-part"));
        assert!(!json.contains("private-part"));
        let doc: Value = serde_json::from_str(json).unwrap();
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["error"]["code"], "runtime_error");
        assert_eq!(doc["error"]["exit_code"], 1);
        assert!(doc.get("executed").is_none());
        let message = doc["error"]["message"].as_str().unwrap();
        assert!(message.contains(reason));
        if full {
            assert!(text.ends_with("end") && message.ends_with("end"));
            assert!(doc.get("mcp_truncated").is_none());
        } else {
            assert!(text.len() + json.len() <= mcp_max_output_bytes());
            assert_eq!(doc["mcp_truncated"]["messages_clipped"], true);
        }
    }
}

#[test]
fn omitted_build_failure_keeps_the_xcode_stage_and_zero_count() {
    let payload = json!({"ok":false, "error":{"code":"test_failed","stage":"build","exit_code":1},
        "executed":0, "failed":0, "diagnostics":[{"file":"long_name".repeat(2048)}]});
    let text = apply_mcp_context_budget("xcloom_test", &json!({}), payload.to_string(), 1024);
    assert!(text.len() <= 1024);
    let summary: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(summary["mcp_truncated"]["result_omitted"], true);
    assert_eq!(summary["error"], payload["error"]);
    assert_eq!(summary["executed"], 0);
    assert_eq!(summary["failed"], 0);
}
