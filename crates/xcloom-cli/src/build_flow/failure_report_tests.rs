use super::*;
use crate::output::{error_code, error_exit_code, finish_json_text, render_cli_error_json};
use serde_json::json;

/// A failed local build report as the pipeline returns it for a SwiftPM compile error (the shape
/// of `xcloom build --json` on a package whose `main.swift` assigns a String to an Int).
fn failed_compile_report() -> Value {
    json!({
        "ok": false,
        "build_id": "local_direct",
        "status": "failed",
        "mode": "build",
        "engine": "direct",
        "engine_requested": "auto",
        "engine_fallback_reason": null,
        "scheme": "Hello",
        "platform": "macos",
        "total_seconds": 0.2,
        "diagnostics": [{
            "severity": "error",
            "file": "Sources/Hello/main.swift",
            "line": 1,
            "column": 14,
            "message": "cannot convert value of type 'String' to specified type 'Int'"
        }],
        "warnings": [],
        "error": "building Hello: swiftc (spm Hello) failed (exit 1):\n/work/spm/Sources/Hello/main.swift:1:14: error: cannot convert value of type 'String' to specified type 'Int'"
    })
}

/// The document as printed for `command` (guidance fields completed).
fn printed(doc: &Value, command: &str) -> Value {
    serde_json::from_str(&finish_json_text(
        serde_json::to_string_pretty(doc).unwrap(),
        Some(command),
    ))
    .unwrap()
}

#[test]
fn run_and_dev_compile_failures_get_the_build_failed_document_build_gives() {
    let mut build_doc = failed_compile_report();
    normalize_local_build_failure_json(&mut build_doc, "build_failed");
    let build = printed(&build_doc, "build");

    let run = printed(
        &failed_build_document(
            failed_compile_report(),
            Some("xcloom run --device macos".into()),
        ),
        "run",
    );
    let dev = printed(&failed_build_document(failed_compile_report(), None), "dev");

    for (name, doc) in [("build", &build), ("run", &run), ("dev", &dev)] {
        assert_eq!(doc["ok"], false, "{name}");
        assert_eq!(doc["error"]["code"], "build_failed", "{name}");
        assert_eq!(doc["error"]["exit_code"], 1, "{name}");
        assert_eq!(
            doc["error"]["likely_cause"], "1 compile error; first at Sources/Hello/main.swift:1:14",
            "{name}"
        );
        assert_eq!(doc["diagnostics"], build["diagnostics"], "{name}");
        assert_eq!(doc["scheme"], "Hello", "{name}");
    }
    assert_eq!(build["error"]["next_command"], "xcloom build");
    // `run` repeats itself with its flags (`xcloom run` alone would target a simulator).
    assert_eq!(run["error"]["next_command"], "xcloom run --device macos");
    assert_eq!(dev["error"]["next_command"], "xcloom build");
}

#[test]
fn text_mode_failure_error_is_the_line_the_diagnostics_do_not_show() {
    let err = local_build_failure(
        failed_compile_report(),
        false,
        Some("xcloom run --device macos".into()),
    );
    assert_eq!(error_code(&err), "build_failed");
    assert_eq!(error_exit_code(&err), 1);
    assert_eq!(
        err.to_string(),
        "building Hello: swiftc (spm Hello) failed (exit 1)"
    );
    let printed = render_cli_error_json(&err, 1);
    assert_eq!(
        printed["error"]["next_command"],
        "xcloom run --device macos"
    );

    // Without diagnostics (a link or script failure) the whole error is the message, and the
    // shared guidance picks the next step instead of a rerun of the same failure.
    let mut report = failed_compile_report();
    report["diagnostics"] = json!([]);
    report["error"] =
        json!("ld: symbol(s) not found for architecture arm64\n  _missing referenced from main.o");
    let err = local_build_failure(report, false, Some("xcloom run --device macos".into()));
    assert_eq!(error_code(&err), "build_failed");
    assert!(
        err.to_string().contains("_missing referenced from main.o"),
        "{err}"
    );
    let printed = render_cli_error_json(&err, 1);
    assert_ne!(
        printed["error"]["next_command"],
        "xcloom run --device macos"
    );
}

#[test]
fn pipeline_errors_of_run_and_dev_are_coded_like_build() {
    // A failure nothing more specific names is `build_failed`, not `runtime_error` / `doctor`.
    let err = build_failure_error(anyhow::anyhow!("swift-frontend terminated by signal 9"));
    assert_eq!(error_code(&err), "build_failed");
    assert_eq!(err.to_string(), "swift-frontend terminated by signal 9");

    // Typed failures keep their own code.
    let unknown = build_failure_error(anyhow::Error::new(
        xcloom_direct::DirectInvalidInputError::unknown_scheme("unknown scheme 'Nope'"),
    ));
    assert_ne!(error_code(&unknown), "build_failed");
    assert_ne!(error_code(&unknown), "runtime_error");
}

fn generator_failure() -> anyhow::Error {
    anyhow::Error::new(xcloom_worker::ProjectGeneratorFailed {
        command: "xcodegen generate".into(),
        status: "exit 1".into(),
        stderr_head: "Parsing project spec failed: 7:1: error: parser: while parsing a flow sequence in line 6, column 14\ndid not find expected ',' or ']':\n    sources: [Sources".into(),
    })
    .context("preparing the project")
}

#[test]
fn generator_failure_reports_its_stderr_and_the_generator_as_next_step() {
    for command in ["build", "run", "dev"] {
        let err = build_failure_error(generator_failure());
        assert_eq!(error_code(&err), "generator_failed", "{command}");
        let printed = printed(&render_cli_error_json(&err, error_exit_code(&err)), command);
        let error = &printed["error"];
        assert_eq!(error["next_command"], "xcodegen generate", "{command}");
        let summary = error["summary"].as_str().unwrap();
        assert!(
            summary.contains("Parsing project spec failed: 7:1"),
            "{summary}"
        );
        let cause = error["likely_cause"].as_str().unwrap();
        assert!(
            cause.contains("It reported \"Parsing project spec failed: 7:1"),
            "{cause}"
        );
        let text = error.to_string();
        assert!(!text.contains("--engine xcodebuild"), "{text}");
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("sources: [Sources"),
            "{error}"
        );
    }

    // The MCP error result carries the same fields.
    let result =
        crate::mcp_server::tool_call_result("xcloom_build", &json!({}), Err(generator_failure()));
    let doc = result["content"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["text"].as_str())
        .find_map(|t| serde_json::from_str::<Value>(t).ok())
        .unwrap();
    assert_eq!(doc["error"]["code"], "generator_failed");
    assert_eq!(doc["error"]["next_command"], "xcodegen generate");
    assert!(
        doc["error"]["summary"]
            .as_str()
            .unwrap()
            .contains("Parsing project spec failed"),
        "{doc}"
    );
}

#[test]
fn compile_guidance_skips_driver_errors_without_a_file() {
    // `swift build` (the `dev` path for a package) reports driver lines around the compiler's
    // error; the guidance points at the compiler's.
    let report = json!({
        "status": "failed",
        "engine": "swift build",
        "scheme": "",
        "diagnostics": [
            {"severity": "error", "message": "SwiftCompile normal arm64 failed with a nonzero exit code."},
            {"severity": "error", "file": "Sources/Hello/main.swift", "line": 1, "column": 14,
             "message": "cannot convert value of type 'String' to specified type 'Int'"},
            {"severity": "error", "message": "Build failed"}
        ],
        "error": "initial `swift build` failed:\nerror: SwiftCompile normal arm64 failed"
    });
    let dev = printed(&failed_build_document(report, None), "dev");
    assert_eq!(dev["error"]["code"], "build_failed");
    assert_eq!(
        dev["error"]["likely_cause"],
        "1 compile error; first at Sources/Hello/main.swift:1:14"
    );
    assert_eq!(dev["error"]["next_command"], "xcloom build");
}

#[test]
fn generator_failure_document_has_no_compiler_diagnostics() {
    let err = generator_failure();
    let message = format!("{err:#}");
    // What `parse_xcode_diagnostics` makes of XcodeGen's parser error.
    let parsed = xcloom_core::diagnostics::parse_xcode_diagnostics(&message, None, 50);
    assert!(
        !parsed.is_empty(),
        "the line looks like a compiler diagnostic"
    );
    let mut doc = json!({"ok": false, "status": "failed", "diagnostics": parsed,
        "error": {"code": "generator_failed", "message": message, "exit_code": 1}});
    drop_pre_build_diagnostics(&mut doc, &err);
    assert_eq!(doc["diagnostics"], json!([]));

    // A compile failure keeps its diagnostics.
    let mut doc = failed_compile_report();
    drop_pre_build_diagnostics(&mut doc, &anyhow::anyhow!("swiftc failed"));
    assert_eq!(doc["diagnostics"].as_array().unwrap().len(), 1);
}
